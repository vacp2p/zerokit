#![cfg(not(target_arch = "wasm32"))]

use std::{
    collections::HashMap, fmt::Debug, path::PathBuf, str::FromStr, sync::Arc, thread,
    time::Duration,
};

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use bon::bon;
use pmtree::{
    DBKey, Database, Hasher as PmTreeHasher, MerkleTree, PmtreeError, PmtreeResult, MAX_DEPTH,
};
use serde::Deserialize;
use sled::{Config, Db, Mode};
use tempfile::{Builder, TempDir};
use zerokit_utils::{
    hasher::ZerokitHasher,
    merkle_tree::{FromConfigError, ZerokitMerkleProof, ZerokitMerkleTree, ZerokitMerkleTreeError},
};

use crate::hashers::{Hasher, Poseidon2Hash, PoseidonHash};

/// The key used to store the metadata in database.
const METADATA_KEY: [u8; 8] = *b"metadata";

/// How many times a database held by another handle is opened before giving up.
const MAX_OPEN_TRIES: u32 = 5;

/// The sled database mode used by the [`PmTreeSledConfig`] backend.
pub type PmTreeMode = Mode;

impl PmTreeHasher for PoseidonHash {
    type Scalar = <PoseidonHash as ZerokitHasher>::Scalar;

    fn serialize(value: Self::Scalar) -> PmtreeResult<pmtree::Value> {
        let mut bytes = Vec::with_capacity(value.compressed_size());
        value
            .serialize_compressed(&mut bytes)
            .map_err(|err| PmtreeError::Hasher(format!("Cannot serialize Scalar: {err}")))?;
        Ok(bytes)
    }

    fn deserialize(bytes: &[u8]) -> PmtreeResult<Self::Scalar> {
        let value = Self::Scalar::deserialize_compressed(bytes)
            .map_err(|err| PmtreeError::Hasher(format!("Cannot deserialize Scalar: {err}")))?;
        Ok(value)
    }

    fn hash_pair(left: Self::Scalar, right: Self::Scalar) -> Self::Scalar {
        Hasher::<PoseidonHash>::hash_pair(left, right)
    }
}

impl PmTreeHasher for Poseidon2Hash {
    type Scalar = <Poseidon2Hash as ZerokitHasher>::Scalar;

    fn serialize(value: Self::Scalar) -> PmtreeResult<pmtree::Value> {
        let mut bytes = Vec::with_capacity(value.compressed_size());
        value
            .serialize_compressed(&mut bytes)
            .map_err(|err| PmtreeError::Hasher(format!("Cannot serialize Scalar: {err}")))?;
        Ok(bytes)
    }

    fn deserialize(bytes: &[u8]) -> PmtreeResult<Self::Scalar> {
        let value = Self::Scalar::deserialize_compressed(bytes)
            .map_err(|err| PmtreeError::Hasher(format!("Cannot deserialize Scalar: {err}")))?;
        Ok(value)
    }

    fn hash_pair(left: Self::Scalar, right: Self::Scalar) -> Self::Scalar {
        Hasher::<Poseidon2Hash>::hash_pair(left, right)
    }
}

/// A trait for the configuration of [`PmTree`] backends.
///
/// `Default` must give a config that opens a new, disposable store (the sled one uses a
/// temporary directory): [`ZerokitMerkleTree::reset`] opens such a store and drops it.
pub trait PmTreeBackendConfig: Clone + Default + FromStr {
    /// The tree depth this config expects; rechecked against the requested depth on reload.
    fn tree_depth(&self) -> Option<usize>;

    /// Returns `true` when no persisted tree exists, so a new one is initialized; `false`
    /// loads the existing tree and propagates load errors. In-memory backends return `true`.
    fn is_fresh(&self) -> bool;
}

/// A persistent Merkle tree over a [`pmtree::Database`] backend (sled by default).
/// Generic over the backend `D`: adding one is just `impl pmtree::Database` with a
/// `type Config:` [`PmTreeBackendConfig`], and all tree logic here is reused.
///
/// The backend's `put_batch` method must be atomic for crash-safety.
pub struct PmTree<D: Database, H: PmTreeHasher> {
    /// The underlying Merkle tree from the pmtree crate
    tree: MerkleTree<D, H>,
    /// The backend config, kept to create the tree again on the same database in `reset`
    config: D::Config,
    /// The indices of leaves which are set into zero upto `next_index`.
    /// Set to 0 if the leaf is empty and set to 1 in otherwise.
    ///
    /// A leaf written with the default value counts as empty, so the cache matches the one rebuilt
    /// from stored values on reload (sled keeps only values).
    cached_leaves_indices: Vec<u8>,
    /// Metadata that an application may use to store additional information
    metadata: Vec<u8>,
    /// Set when a failed `reset` left the tree without its database; writes then fail.
    is_detached: bool,
}

impl<D, H> PmTree<D, H>
where
    D: Database,
    H: PmTreeHasher,
{
    /// Returns an error while the tree is detached from its database.
    fn ensure_attached(&self) -> Result<(), PmTreeError> {
        if self.is_detached {
            return Err(PmtreeError::Database(
                "The tree lost its database in a failed reset: reset it again or open it again"
                    .to_string(),
            )
            .into());
        }
        Ok(())
    }
}

/// A Merkle proof produced by [`PmTree`].
pub struct PmTreeProof<H: PmTreeHasher> {
    proof: pmtree::tree::MerkleProof<H>,
}

/// Errors that can occur while operating a [`PmTree`].
#[derive(Debug, thiserror::Error)]
pub enum PmTreeError {
    /// A Merkle tree validation error shared by all backends.
    #[error(transparent)]
    MerkleTree(#[from] ZerokitMerkleTreeError),
    /// A genuine backend fault from the underlying database or hasher.
    #[error(transparent)]
    Backend(#[from] PmtreeError),
    /// The default leaf given to `new` is not the default leaf of the tree's hash.
    #[error("PmTree supports the default leaf of its hash only")]
    UnsupportedDefaultLeaf,
    /// The stored tree was built with another hash.
    #[error("Stored tree was not built with this hash")]
    HashMismatch,
}

const DEFAULT_CACHE_CAPACITY: u64 = 1073741824; // 1 Gigabyte
const DEFAULT_FLUSH_EVERY_MS: u64 = 500; // 500 Milliseconds
const DEFAULT_MODE: PmTreeMode = PmTreeMode::HighThroughput;
const DEFAULT_USE_COMPRESSION: bool = false;

/// Configuration for the sled-backed [`PmTree`] database.
#[derive(Debug, Clone)]
pub struct PmTreeSledConfig {
    path: PathBuf,
    temporary: bool,
    cache_capacity: u64,
    flush_every_ms: u64,
    mode: PmTreeMode,
    use_compression: bool,
    tree_depth: Option<usize>,
    /// Keeps the default temporary directory alive: it is removed when the last clone drops.
    temp_dir: Option<Arc<TempDir>>,
}

/// JSON representation of a [`PmTreeSledConfig`], with optional keys and unknown keys rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PmTreeSledConfigJson {
    path: Option<PathBuf>,
    temporary: Option<bool>,
    cache_capacity: Option<u64>,
    flush_every_ms: Option<u64>,
    mode: Option<PmTreeModeJson>,
    use_compression: Option<bool>,
    tree_depth: Option<usize>,
}

/// JSON representation of a [`PmTreeMode`].
#[derive(Deserialize)]
enum PmTreeModeJson {
    HighThroughput,
    LowSpace,
}

fn default_tmp_dir() -> Result<TempDir, std::io::Error> {
    Builder::new().prefix("pmtree-").tempdir()
}

fn resolve_path(
    temporary: bool,
    path: Option<PathBuf>,
) -> Result<(PathBuf, Option<Arc<TempDir>>), FromConfigError> {
    match (temporary, path) {
        (true, None) => {
            let temp_dir = default_tmp_dir()?;
            Ok((temp_dir.path().to_path_buf(), Some(Arc::new(temp_dir))))
        }
        (false, None) => Err(FromConfigError::MissingPath),
        (true, Some(path)) if path.exists() => Err(FromConfigError::PathExists),
        (_, Some(path)) => Ok((path, None)),
    }
}

#[bon]
impl PmTreeSledConfig {
    /// Starts building a [`PmTreeSledConfig`]; call `build` to construct it.
    ///
    /// When `temporary` is not set, it defaults to `true` without a `path` and to `false` with one.
    #[allow(clippy::new_ret_no_self)]
    #[builder(start_fn = new, finish_fn = build)]
    pub fn create(
        tree_depth: Option<usize>,
        #[builder(into)] path: Option<PathBuf>,
        temporary: Option<bool>,
        #[builder(default = DEFAULT_CACHE_CAPACITY)] cache_capacity: u64,
        #[builder(default = DEFAULT_FLUSH_EVERY_MS)] flush_every_ms: u64,
        #[builder(default = DEFAULT_MODE)] mode: PmTreeMode,
        #[builder(default = DEFAULT_USE_COMPRESSION)] use_compression: bool,
    ) -> Result<Self, FromConfigError> {
        let temporary = temporary.unwrap_or(path.is_none());
        let (path, temp_dir) = resolve_path(temporary, path)?;
        Ok(Self {
            tree_depth,
            path,
            temporary,
            cache_capacity,
            flush_every_ms,
            mode,
            use_compression,
            temp_dir,
        })
    }
}

impl From<&PmTreeSledConfig> for Config {
    fn from(config: &PmTreeSledConfig) -> Self {
        Config::new()
            .temporary(config.temporary)
            .path(config.path.clone())
            .cache_capacity(config.cache_capacity)
            .flush_every_ms(Some(config.flush_every_ms))
            .mode(config.mode)
            .use_compression(config.use_compression)
    }
}

impl FromStr for PmTreeSledConfig {
    type Err = FromConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let config: PmTreeSledConfigJson = serde_json::from_str(s)?;
        let mode = config.mode.map(|mode| match mode {
            PmTreeModeJson::HighThroughput => PmTreeMode::HighThroughput,
            PmTreeModeJson::LowSpace => PmTreeMode::LowSpace,
        });

        PmTreeSledConfig::new()
            .maybe_tree_depth(config.tree_depth)
            .maybe_path(config.path)
            .maybe_temporary(config.temporary)
            .maybe_cache_capacity(config.cache_capacity)
            .maybe_flush_every_ms(config.flush_every_ms)
            .maybe_mode(mode)
            .maybe_use_compression(config.use_compression)
            .build()
    }
}

impl Default for PmTreeSledConfig {
    fn default() -> Self {
        PmTreeSledConfig::new()
            .build()
            .expect("Default PmTreeSledConfig must be valid")
    }
}

impl PmTreeBackendConfig for PmTreeSledConfig {
    fn tree_depth(&self) -> Option<usize> {
        self.tree_depth
    }

    fn is_fresh(&self) -> bool {
        // Fresh when the path does not exist yet or is an empty directory.
        !self.path.exists()
            || self
                .path
                .read_dir()
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(false)
    }
}

impl<D, H> ZerokitMerkleTree for PmTree<D, H>
where
    D: Database,
    D::Config: PmTreeBackendConfig,
    H: ZerokitHasher + PmTreeHasher<Scalar = <H as ZerokitHasher>::Scalar>,
    <H as ZerokitHasher>::Scalar: Debug + Copy + PartialEq + Default + Send + Sync,
{
    type Proof = PmTreeProof<H>;
    type Hasher = H;
    type Config = D::Config;
    type Error = PmTreeError;

    const MAX_DEPTH: usize = MAX_DEPTH;

    fn default(depth: usize) -> Result<Self, Self::Error> {
        let default_config = Self::Config::default();
        Self::new(depth, Self::Hasher::default_leaf(), default_config)
    }

    /// Creates a new tree, loading the existing one when the config is not fresh.
    fn new(
        depth: usize,
        default_leaf: <H as ZerokitHasher>::Scalar,
        config: Self::Config,
    ) -> Result<Self, Self::Error> {
        if depth > Self::MAX_DEPTH {
            return Err(ZerokitMerkleTreeError::DepthTooLarge.into());
        }
        // `pmtree` always uses the default leaf of its hash, so another one cannot be applied
        if default_leaf != Self::Hasher::default_leaf() {
            return Err(PmTreeError::UnsupportedDefaultLeaf);
        }
        if let Some(config_depth) = config.tree_depth() {
            if config_depth != depth {
                return Err(ZerokitMerkleTreeError::DepthMismatch.into());
            }
        }
        let tree = if config.is_fresh() {
            MerkleTree::new(depth, config.clone())?
        } else {
            let tree = MerkleTree::load(config.clone())?;
            if tree.depth() != depth {
                return Err(ZerokitMerkleTreeError::DepthMismatch.into());
            }
            tree
        };

        let capacity = 1usize
            .checked_shl(depth as u32)
            .ok_or(ZerokitMerkleTreeError::DepthTooLarge)?;

        let mut cached_leaves_indices = vec![0u8; capacity];
        let default_leaf = Self::Hasher::default_leaf();
        for (index, cached) in cached_leaves_indices
            .iter_mut()
            .enumerate()
            .take(tree.leaves_set())
        {
            if tree.get(index)? != default_leaf {
                *cached = 1;
            }
        }
        // Built with another hash, the stored leaf 0 does not verify against the stored root
        if tree.leaves_set() > 0 && !tree.verify(&tree.get(0)?, &tree.proof(0)?) {
            return Err(PmTreeError::HashMismatch);
        }

        Ok(PmTree {
            tree,
            config,
            cached_leaves_indices,
            metadata: Vec::new(),
            is_detached: false,
        })
    }

    /// Returns the depth of the tree
    fn depth(&self) -> usize {
        self.tree.depth()
    }

    /// Returns the capacity of the tree, i.e. the maximum number of accumulatable leaves
    fn capacity(&self) -> usize {
        self.tree.capacity()
    }

    /// Returns the total number of leaves set
    fn leaves_set(&self) -> usize {
        self.tree.leaves_set()
    }

    /// Returns the root of the tree
    fn root(&self) -> <H as ZerokitHasher>::Scalar {
        self.tree.root()
    }

    /// Returns the root of the subtree at `level` (`0` = root, `depth` = leaf) on the path to
    /// leaf `index`.
    fn get_subtree_root(
        &self,
        level: usize,
        index: usize,
    ) -> Result<<H as ZerokitHasher>::Scalar, Self::Error> {
        if level > self.depth() {
            return Err(ZerokitMerkleTreeError::LevelOutOfBounds.into());
        }
        if index >= self.capacity() {
            return Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds.into());
        }
        self.tree.subtree_root(level, index).map_err(Into::into)
    }

    /// Sets a leaf at the specified tree index
    fn set(&mut self, index: usize, leaf: <H as ZerokitHasher>::Scalar) -> Result<(), Self::Error> {
        self.ensure_attached()?;
        if index >= self.capacity() {
            return Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds.into());
        }
        self.tree.set(index, leaf)?;
        self.cached_leaves_indices[index] = u8::from(leaf != H::default_leaf());
        Ok(())
    }

    /// Sets multiple leaves from the specified tree index
    fn set_range<I: IntoIterator<Item = <H as ZerokitHasher>::Scalar>>(
        &mut self,
        start: usize,
        values: I,
    ) -> Result<(), Self::Error> {
        self.ensure_attached()?;
        let v = values.into_iter().collect::<Vec<_>>();
        let end = start
            .checked_add(v.len())
            .ok_or(ZerokitMerkleTreeError::RangeTooLarge)?;
        if end > self.capacity() {
            return Err(ZerokitMerkleTreeError::RangeTooLarge.into());
        }
        self.tree.set_range(start, &v)?;
        let default_leaf = H::default_leaf();
        for (offset, leaf) in v.iter().enumerate() {
            self.cached_leaves_indices[start + offset] = u8::from(*leaf != default_leaf);
        }
        Ok(())
    }

    /// Get a leaf from the specified tree index
    fn get(&self, index: usize) -> Result<<H as ZerokitHasher>::Scalar, Self::Error> {
        if index >= self.capacity() {
            return Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds.into());
        }
        self.tree.get(index).map_err(Into::into)
    }

    /// Returns the indices of the leaves that are empty
    fn get_empty_leaves_indices(&self) -> Vec<usize> {
        let next_idx = self.leaves_set();
        self.cached_leaves_indices
            .iter()
            .take(next_idx)
            .enumerate()
            .filter(|&(_, &v)| v == 0u8)
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Overrides a range atomically, reusing the shared [`Self::validate_override_range`].
    ///
    /// The resets and contiguous writes commit in one `pmtree` `batch_set`, so a persistent tree
    /// stays crash-safe.
    fn override_range<
        I: IntoIterator<Item = <H as ZerokitHasher>::Scalar>,
        J: IntoIterator<Item = usize>,
    >(
        &mut self,
        start: usize,
        leaves: I,
        indices: J,
    ) -> Result<(), Self::Error> {
        self.ensure_attached()?;
        let leaves = leaves.into_iter().collect::<Vec<_>>();
        let to_remove = indices.into_iter().collect::<Vec<_>>();

        let deletes = self.validate_override_range(start, leaves.len(), &to_remove)?;

        // Build scattered (index, value) pairs (non-overlapping deletes as the default leaf, then
        // the contiguous writes) and commit them in ONE atomic batch.
        let default_leaf = H::default_leaf();
        let mut pairs = Vec::with_capacity(deletes.len() + leaves.len());
        for &index in &deletes {
            pairs.push((index, default_leaf));
        }
        for (offset, &leaf) in leaves.iter().enumerate() {
            pairs.push((start + offset, leaf));
        }
        self.tree.batch_set(&pairs)?;

        // Mirror the writes in the empty-leaves cache: deletes -> 0, non-default writes -> 1.
        for &index in &deletes {
            self.cached_leaves_indices[index] = 0;
        }
        for (offset, leaf) in leaves.iter().enumerate() {
            self.cached_leaves_indices[start + offset] = u8::from(*leaf != default_leaf);
        }
        Ok(())
    }

    /// Sets a leaf at the next available index
    fn update_next(&mut self, leaf: <H as ZerokitHasher>::Scalar) -> Result<(), Self::Error> {
        self.ensure_attached()?;
        if self.leaves_set() >= self.capacity() {
            return Err(ZerokitMerkleTreeError::RangeTooLarge.into());
        }
        let index = self.tree.leaves_set();
        self.tree.update_next(leaf)?;
        self.cached_leaves_indices[index] = u8::from(leaf != H::default_leaf());
        Ok(())
    }

    /// Deletes a leaf at a certain index by setting it to its default value (`next_index` is not
    /// updated)
    fn delete(&mut self, index: usize) -> Result<(), Self::Error> {
        self.ensure_attached()?;
        if index >= self.leaves_set() {
            return Err(ZerokitMerkleTreeError::DeleteUnsetLeaf.into());
        }
        self.tree.delete(index)?;
        self.cached_leaves_indices[index] = 0;
        Ok(())
    }

    fn reset(&mut self) -> Result<(), Self::Error> {
        if !self.is_detached {
            // Created first: a failure here leaves the tree untouched
            let throwaway = MerkleTree::default(self.depth())?;

            // Set every non-empty leaf back to the default leaf in a single atomic batch
            let default_leaf = H::default_leaf();
            let pairs = self
                .cached_leaves_indices
                .iter()
                .enumerate()
                .filter_map(|(index, &cached)| (cached == 1).then_some((index, default_leaf)))
                .collect::<Vec<_>>();
            self.tree.batch_set(&pairs)?;
            self.cached_leaves_indices.fill(0);

            // `pmtree` cannot rewind `next_index`, so the tree is created again on the same
            // database. The throwaway tree takes its place first, to release the database handle
            self.metadata = self.metadata()?;
            self.tree.close()?;
            drop(std::mem::replace(&mut self.tree, throwaway));
            self.is_detached = true;
        }

        // Reopens the database; on failure the tree stays detached and a later `reset` retries here
        self.tree = MerkleTree::new(self.depth(), self.config.clone())?;
        self.is_detached = false;
        if !self.metadata.is_empty() {
            let metadata = self.metadata.clone();
            self.set_metadata(&metadata)?;
        }
        Ok(())
    }

    /// Computes a merkle proof the leaf at the specified index
    fn proof(&self, index: usize) -> Result<Self::Proof, Self::Error> {
        if index >= self.capacity() {
            return Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds.into());
        }
        let proof = self.tree.proof(index)?;
        Ok(PmTreeProof { proof })
    }

    /// Verifies a Merkle proof with respect to the input leaf and the tree root
    fn verify(
        &self,
        leaf: &<H as ZerokitHasher>::Scalar,
        merkle_proof: &Self::Proof,
    ) -> Result<bool, Self::Error> {
        if merkle_proof.length() != self.depth() {
            return Err(ZerokitMerkleTreeError::InvalidMerkleProof.into());
        }
        Ok(self.tree.verify(leaf, &merkle_proof.proof))
    }

    fn set_metadata(&mut self, metadata: &[u8]) -> Result<(), Self::Error> {
        self.ensure_attached()?;
        self.tree.db.put(METADATA_KEY, metadata.to_vec())?;
        self.metadata = metadata.to_vec();
        Ok(())
    }

    fn metadata(&self) -> Result<Vec<u8>, Self::Error> {
        if !self.metadata.is_empty() {
            return Ok(self.metadata.clone());
        }
        // if empty, try searching the db
        let data = self.tree.db.get(METADATA_KEY)?;

        // Return empty metadata if not found, otherwise return the data
        Ok(data.unwrap_or_default())
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        self.tree.db.close().map_err(Into::into)
    }
}

impl<H> ZerokitMerkleProof for PmTreeProof<H>
where
    H: ZerokitHasher + PmTreeHasher<Scalar = <H as ZerokitHasher>::Scalar>,
    <H as ZerokitHasher>::Scalar: Debug + Copy + PartialEq + Default + Send + Sync,
{
    type Index = u8;
    type Hasher = H;

    fn length(&self) -> usize {
        self.proof.length()
    }

    fn leaf_index(&self) -> usize {
        self.proof.leaf_index()
    }

    fn get_path_elements(&self) -> Vec<<H as ZerokitHasher>::Scalar> {
        self.proof.get_path_elements()
    }

    fn get_path_index(&self) -> Vec<Self::Index> {
        self.proof.get_path_index()
    }

    fn compute_root_from(
        &self,
        leaf: &<H as ZerokitHasher>::Scalar,
    ) -> <H as ZerokitHasher>::Scalar {
        self.proof.compute_root_from(leaf)
    }
}

/// A wrapper around sled::Db to implement the Database trait for pmtree.
pub struct SledDB {
    db: Db,
    /// Declared after `db` so it drops last: the files close before the directory is removed.
    _temp_dir: Option<Arc<TempDir>>,
}

impl SledDB {
    fn open_with_tries(config: Config, tries: u32) -> PmtreeResult<Db> {
        match config.open() {
            Ok(db) => Ok(db),
            // The fd is not freed yet: wait 10^tries ms (1 ms, 10 ms, 100 ms, 1 s) and try again
            Err(err) if err.to_string().contains("WouldBlock") && tries + 1 < MAX_OPEN_TRIES => {
                thread::sleep(Duration::from_millis(10u64.pow(tries)));
                Self::open_with_tries(config, tries + 1)
            }
            // Any other error, or the last try still blocked: no wait, the error is returned
            Err(err) => Err(PmtreeError::Database(format!(
                "Cannot create database: {err} {config:#?}"
            ))),
        }
    }
}

impl Database for SledDB {
    type Config = PmTreeSledConfig;

    fn new(config: Self::Config) -> PmtreeResult<Self> {
        let db = Self::open_with_tries(Config::from(&config), 0)?;
        Ok(SledDB {
            db,
            _temp_dir: config.temp_dir,
        })
    }

    fn load(config: Self::Config) -> PmtreeResult<Self> {
        let sled_config = Config::from(&config);
        let path = sled_config.path.clone();
        let db = Self::open_with_tries(sled_config, 0)?;

        if !db.was_recovered() {
            return Err(PmtreeError::Database(format!(
                "Database was not recovered: {}",
                path.display()
            )));
        }

        Ok(SledDB {
            db,
            _temp_dir: config.temp_dir,
        })
    }

    fn close(&mut self) -> PmtreeResult<()> {
        self.db
            .flush()
            .map_err(|err| PmtreeError::Database(format!("Cannot flush database: {err}")))?;
        Ok(())
    }

    fn get(&self, key: DBKey) -> PmtreeResult<Option<pmtree::Value>> {
        match self.db.get(key) {
            Ok(value) => Ok(value.map(|val| val.to_vec())),
            Err(err) => Err(PmtreeError::Database(format!(
                "Cannot read from database: {err}"
            ))),
        }
    }

    fn put(&mut self, key: DBKey, value: pmtree::Value) -> PmtreeResult<()> {
        match self.db.insert(key, value) {
            Ok(_) => Ok(()),
            Err(err) => Err(PmtreeError::Database(format!(
                "Cannot write to database: {err}"
            ))),
        }
    }

    fn put_batch(&mut self, subtree: HashMap<DBKey, pmtree::Value>) -> PmtreeResult<()> {
        let mut batch = sled::Batch::default();

        for (key, value) in subtree {
            batch.insert(&key, value);
        }

        self.db
            .apply_batch(batch)
            .map_err(|err| PmtreeError::Database(format!("Cannot apply database batch: {err}")))?;
        Ok(())
    }
}
