#![cfg(not(target_arch = "wasm32"))]

#[cfg(test)]
mod test {
    use std::{
        collections::HashMap,
        path::PathBuf,
        str::FromStr,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
        time::{Duration, Instant},
    };

    use ark_ff::AdditiveGroup;
    use pmtree::{DBKey, Database, PmtreeError, PmtreeResult};
    use rln::prelude::*;
    use tempfile::TempDir;
    use zerokit_utils::merkle_tree::{
        FullMerkleTree, OptimalMerkleTree, ZerokitMerkleProof, ZerokitMerkleTree,
        ZerokitMerkleTreeError,
    };

    const TEST_DEPTH: usize = 10;

    fn temp_config() -> PmTreeSledConfig {
        PmTreeSledConfig::new().temporary(true).build().unwrap()
    }

    fn persistent_config(path: PathBuf) -> PmTreeSledConfig {
        PmTreeSledConfig::new()
            .path(path)
            .temporary(false)
            .build()
            .unwrap()
    }

    // A simple in-memory backend for testing the generic PmTree over any Database.
    #[derive(Clone, Default)]
    struct MemConfig;
    impl FromStr for MemConfig {
        type Err = std::convert::Infallible;
        fn from_str(_: &str) -> Result<Self, Self::Err> {
            Ok(Self)
        }
    }
    impl PmTreeBackendConfig for MemConfig {
        fn tree_depth(&self) -> Option<usize> {
            None
        }

        fn is_fresh(&self) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct MemDB(HashMap<DBKey, pmtree::Value>);
    impl Database for MemDB {
        type Config = MemConfig;
        fn new(_config: Self::Config) -> PmtreeResult<Self> {
            Ok(Self::default())
        }
        fn load(_config: Self::Config) -> PmtreeResult<Self> {
            Err(PmtreeError::Database("MemDB is not persistent".into()))
        }
        fn get(&self, key: DBKey) -> PmtreeResult<Option<pmtree::Value>> {
            Ok(self.0.get(&key).cloned())
        }
        fn put(&mut self, key: DBKey, value: pmtree::Value) -> PmtreeResult<()> {
            self.0.insert(key, value);
            Ok(())
        }
        fn put_batch(&mut self, subtree: HashMap<DBKey, pmtree::Value>) -> PmtreeResult<()> {
            self.0.extend(subtree);
            Ok(())
        }
        fn close(&mut self) -> PmtreeResult<()> {
            Ok(())
        }
    }

    #[test]
    fn test_pmtree_generic_over_backend() {
        let mut tree = PmTree::<MemDB, PoseidonHash>::new(2, Fr::from(0u64), MemConfig).unwrap();
        let leaf = Fr::from(7u64);
        tree.set(0, leaf).unwrap();
        assert_eq!(tree.get(0).unwrap(), leaf);
        assert_eq!(tree.leaves_set(), 1);
        let proof = tree.proof(0).unwrap();
        assert!(tree.verify(&leaf, &proof).unwrap());
    }

    #[test]
    fn test_pmtree_config_builder() {
        let config = PmTreeSledConfig::new()
            .temporary(true)
            .cache_capacity(1 << 30)
            .flush_every_ms(1000)
            .mode(PmTreeMode::LowSpace)
            .use_compression(false)
            .build()
            .unwrap();

        // Indirect confirmation: create a tree with the config and verify operations work
        let mut tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        let leaf = Fr::from(42);
        tree.set(0, leaf).unwrap();
        assert_eq!(tree.get(0).unwrap(), leaf);
        assert_eq!(tree.leaves_set(), 1);
        let root = tree.root();
        assert_ne!(root, Fr::ZERO);
    }

    #[test]
    fn test_pmtree_config_from_str() {
        let temp_dir = TempDir::new().unwrap();
        let json = format!(
            r#"
        {{
            "path": "{}",
            "temporary": false,
            "cache_capacity": 1073741824,
            "flush_every_ms": 500,
            "mode": "HighThroughput",
            "use_compression": false
        }}"#,
            temp_dir.path().display()
        );

        let config: PmTreeSledConfig = json.parse().unwrap();

        // Verify the config by creating a persistent tree
        let mut tree1 =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
        let leaf = Fr::from(42);
        tree1.set(0, leaf).unwrap();
        let root1 = tree1.root();
        tree1.close().unwrap();
        drop(tree1);

        // Reopen and verify persistence
        let tree2 = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree2.get(0).unwrap(), leaf);
        assert_eq!(tree2.root(), root1);
    }

    #[test]
    fn test_pmtree_config_from_str_invalid() {
        let temp_dir = TempDir::new().unwrap();
        let existing_path = temp_dir.path().to_str().unwrap();
        let invalid_json = format!(r#"{{"temporary": true, "path": "{}"}}"#, existing_path);
        let result: Result<PmTreeSledConfig, _> = invalid_json.parse();
        assert!(result.is_err());

        // Unknown key, unknown mode and wrong value type fail
        for invalid_json in [
            r#"{"temporay": false}"#,
            r#"{"mode": "Fast"}"#,
            r#"{"temporary": "false"}"#,
        ] {
            assert!(invalid_json.parse::<PmTreeSledConfig>().is_err());
        }
    }

    #[test]
    fn test_pmtree_config_path_is_persistent() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db");
        // Encoded as JSON, so the separators of a Windows path are escaped
        let json = serde_json::json!({ "path": db_path }).to_string();

        for config in [
            json.parse::<PmTreeSledConfig>().unwrap(),
            PmTreeSledConfig::new().path(db_path).build().unwrap(),
        ] {
            let mut tree =
                PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
            tree.update_next(Fr::from(1)).unwrap();
            tree.close().unwrap();
            drop(tree);

            let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
            assert_ne!(tree.leaves_set(), 0);
        }
    }

    #[test]
    fn test_pmtree_tree_creation_default() {
        let tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        assert_eq!(tree.depth(), TEST_DEPTH);
        assert_eq!(tree.capacity(), 1 << TEST_DEPTH);
        assert_eq!(tree.leaves_set(), 0);
    }

    #[test]
    fn test_pmtree_tree_creation_new() {
        let config = temp_config();
        let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::from(0), config).unwrap();
        assert_eq!(tree.depth(), TEST_DEPTH);
    }

    #[test]
    fn test_pmtree_persistence() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db");
        let config = persistent_config(db_path.clone());

        // Create and populate
        let mut tree1 =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
        let leaf = Fr::from(42);
        tree1.update_next(leaf).unwrap();
        let root1 = tree1.root();
        tree1.set_metadata(b"test metadata").unwrap();
        tree1.close().unwrap();
        drop(tree1);

        // Load and verify
        let tree2 = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree2.root(), root1);
        assert_eq!(tree2.metadata().unwrap(), b"test metadata");
        assert_eq!(tree2.leaves_set(), 1);
        assert_eq!(tree2.get(0).unwrap(), leaf);
    }

    #[test]
    fn test_pmtree_reload_depth_mismatch() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db");
        let config = persistent_config(db_path);

        let mut tree =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
        tree.update_next(Fr::from(1)).unwrap();
        tree.close().unwrap();
        drop(tree);

        let result = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH + 1, Fr::ZERO, config.clone());
        assert!(matches!(
            result,
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::DepthMismatch
            ))
        ));

        let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree.depth(), TEST_DEPTH);
        assert_eq!(tree.get(0).unwrap(), Fr::from(1));
    }

    #[test]
    fn test_pmtree_reload_rebuilds_empty_leaves_cache() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db");
        let config = persistent_config(db_path);

        let mut tree =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
        for i in 1..=3u64 {
            tree.update_next(Fr::from(i)).unwrap();
        }
        tree.delete(1).unwrap();
        let empty_before = tree.get_empty_leaves_indices();
        assert_eq!(empty_before, vec![1]);
        tree.close().unwrap();
        drop(tree);

        let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree.leaves_set(), 3);
        assert_eq!(tree.get_empty_leaves_indices(), empty_before);
    }

    #[test]
    fn test_pmtree_load_nonexistent() {
        let config = persistent_config(PathBuf::from("\0invalid"));
        let result = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config);
        assert!(matches!(result, Err(PmTreeError::Backend(_))));
    }

    #[test]
    fn test_pmtree_depth_shift_overflow() {
        let depth = usize::BITS as usize;
        let result = PmTree::<SledDB, PoseidonHash>::new(depth, Fr::ZERO, temp_config());
        assert!(matches!(
            result,
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::DepthTooLarge
            ))
        ));
    }

    #[test]
    fn test_pmtree_basic_operations() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        let leaf = Fr::from(123);
        tree.set(5, leaf).unwrap();
        assert_eq!(tree.get(5).unwrap(), leaf);
        assert_eq!(tree.leaves_set(), 6); // Next index
        assert_ne!(tree.root(), Fr::ZERO);
    }

    #[test]
    fn test_pmtree_update_next() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        for i in 0..5 {
            tree.update_next(Fr::from(i as u64)).unwrap();
        }
        assert_eq!(tree.leaves_set(), 5);
        for i in 0..5 {
            assert_eq!(tree.get(i).unwrap(), Fr::from(i as u64));
        }
    }

    #[test]
    fn test_pmtree_set_range() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        let leaves: Vec<Fr> = (0..4).map(|i| Fr::from(i as u64)).collect();
        tree.set_range(1, leaves.into_iter()).unwrap();
        assert_eq!(tree.get(1).unwrap(), Fr::from(0));
        assert_eq!(tree.get(4).unwrap(), Fr::from(3));
        // Leaf 1 is set to the default value, so it counts as empty
        assert_eq!(tree.get_empty_leaves_indices(), vec![0, 1]);
    }

    #[test]
    fn test_pmtree_delete() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        let leaf = Fr::from(99);
        tree.set(2, leaf).unwrap();
        assert_eq!(tree.get(2).unwrap(), leaf);
        tree.delete(2).unwrap();
        assert_eq!(tree.get(2).unwrap(), Fr::ZERO); // Default leaf
        assert_eq!(tree.leaves_set(), 3); // Unchanged

        let unset = tree.leaves_set();
        assert!(matches!(
            tree.delete(unset),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::DeleteUnsetLeaf
            ))
        ));
    }

    #[test]
    fn test_pmtree_override_range() {
        // PmTree routes override_range to pmtree's atomic `batch_set` (single commit), so the same
        // cases the in-memory backends cover must hold here too. Each case sets a fresh tree,
        // applies one override_range, then checks BOTH the leaf values and the empty-leaves cache.

        // Full overlap: write [5,6] over deleted [0,1] (writes win, untouched leaves preserved).
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(
            0,
            vec![Fr::from(10), Fr::from(20), Fr::from(30), Fr::from(40)].into_iter(),
        )
        .unwrap();
        tree.override_range(0, vec![Fr::from(5), Fr::from(6)], vec![0usize, 1])
            .unwrap();
        for (i, &v) in [5u64, 6, 30, 40].iter().enumerate() {
            assert_eq!(tree.get(i).unwrap(), Fr::from(v), "leaf {i}");
        }
        assert_eq!(tree.get_empty_leaves_indices(), Vec::<usize>::new());

        // Shift repro: delete idx0, write 99 at idx2 (the write must NOT shift right).
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(
            0,
            vec![Fr::from(10), Fr::from(20), Fr::from(30), Fr::from(40)].into_iter(),
        )
        .unwrap();
        tree.override_range(2, vec![Fr::from(99)], vec![0usize])
            .unwrap();
        for (i, &v) in [0u64, 20, 99, 40].iter().enumerate() {
            assert_eq!(tree.get(i).unwrap(), Fr::from(v), "leaf {i}");
        }
        assert_eq!(tree.get_empty_leaves_indices(), vec![0]);

        // More deletes than writes: write [5,6] at start, delete [0,1,2,3].
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(
            0,
            vec![Fr::from(10), Fr::from(20), Fr::from(30), Fr::from(40)].into_iter(),
        )
        .unwrap();
        tree.override_range(0, vec![Fr::from(5), Fr::from(6)], vec![0usize, 1, 2, 3])
            .unwrap();
        for (i, &v) in [5u64, 6, 0, 0].iter().enumerate() {
            assert_eq!(tree.get(i).unwrap(), Fr::from(v), "leaf {i}");
        }
        assert_eq!(tree.get_empty_leaves_indices(), vec![2, 3]);

        // Deletes entirely before the write range (no overlap).
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(
            0,
            vec![
                Fr::from(10),
                Fr::from(20),
                Fr::from(30),
                Fr::from(40),
                Fr::from(50),
                Fr::from(60),
                Fr::from(70),
                Fr::from(80),
            ]
            .into_iter(),
        )
        .unwrap();
        tree.override_range(
            4,
            vec![Fr::from(1), Fr::from(2), Fr::from(3), Fr::from(4)],
            vec![0usize, 1, 2, 3],
        )
        .unwrap();
        for (i, &v) in [0u64, 0, 0, 0, 1, 2, 3, 4].iter().enumerate() {
            assert_eq!(tree.get(i).unwrap(), Fr::from(v), "leaf {i}");
        }
        assert_eq!(tree.get_empty_leaves_indices(), vec![0, 1, 2, 3]);

        // Partial overlap: write [1,2,3,4] at idx2, delete [0,1,2,3] (idx2,3 overlap the write).
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(
            0,
            vec![
                Fr::from(10),
                Fr::from(20),
                Fr::from(30),
                Fr::from(40),
                Fr::from(50),
                Fr::from(60),
                Fr::from(70),
                Fr::from(80),
            ]
            .into_iter(),
        )
        .unwrap();
        tree.override_range(
            2,
            vec![Fr::from(1), Fr::from(2), Fr::from(3), Fr::from(4)],
            vec![0usize, 1, 2, 3],
        )
        .unwrap();
        for (i, &v) in [0u64, 0, 1, 2, 3, 4, 70, 80].iter().enumerate() {
            assert_eq!(tree.get(i).unwrap(), Fr::from(v), "leaf {i}");
        }
        assert_eq!(tree.get_empty_leaves_indices(), vec![0, 1]);

        // Writes only (empty deletes).
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(
            0,
            vec![Fr::from(10), Fr::from(20), Fr::from(30), Fr::from(40)].into_iter(),
        )
        .unwrap();
        tree.override_range(1, vec![Fr::from(7), Fr::from(8)], Vec::new())
            .unwrap();
        for (i, &v) in [10u64, 7, 8, 40].iter().enumerate() {
            assert_eq!(tree.get(i).unwrap(), Fr::from(v), "leaf {i}");
        }
        assert_eq!(tree.get_empty_leaves_indices(), Vec::<usize>::new());

        // Deletes only (empty writes).
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(
            0,
            vec![Fr::from(10), Fr::from(20), Fr::from(30), Fr::from(40)].into_iter(),
        )
        .unwrap();
        tree.override_range(0, Vec::new(), vec![1usize, 3]).unwrap();
        for (i, &v) in [10u64, 0, 30, 0].iter().enumerate() {
            assert_eq!(tree.get(i).unwrap(), Fr::from(v), "leaf {i}");
        }
        assert_eq!(tree.get_empty_leaves_indices(), vec![1, 3]);

        // Validation: both inputs empty -> EmptyOverrideArgs.
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(0, vec![Fr::from(10), Fr::from(20)].into_iter())
            .unwrap();
        assert!(matches!(
            tree.override_range(0, Vec::new(), Vec::new()),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::EmptyOverrideArgs
            ))
        ));

        // Validation: a non-overlapping delete index >= leaves_set -> InvalidRemoveIndex.
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap();
        tree.set_range(0, vec![Fr::from(10), Fr::from(20)].into_iter())
            .unwrap();
        assert!(matches!(
            tree.override_range(0, vec![Fr::from(5)], vec![5usize]),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::InvalidRemoveIndex
            ))
        ));

        // Validation: start + leaves.len() > capacity -> RangeTooLarge.
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(2).unwrap();
        assert!(matches!(
            tree.override_range(3, vec![Fr::from(1), Fr::from(2)], Vec::new()),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::RangeTooLarge
            ))
        ));

        // Validation: start + leaves.len() overflows usize -> RangeTooLarge.
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(2).unwrap();
        assert!(matches!(
            tree.override_range(usize::MAX, vec![Fr::from(1)], Vec::new()),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::RangeTooLarge
            ))
        ));
    }

    #[test]
    fn test_pmtree_get_empty_leaves_indices() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        tree.set(0, Fr::from(1)).unwrap();
        tree.set(2, Fr::from(3)).unwrap();
        tree.delete(0).unwrap();
        let empty = tree.get_empty_leaves_indices();
        assert!(empty.contains(&0));
        assert!(empty.contains(&1));
        assert!(!empty.contains(&2));

        // A leaf set to the default value counts as empty
        tree.set(3, Fr::from(0)).unwrap();
        tree.set_range(4, [Fr::from(0), Fr::from(5)].into_iter())
            .unwrap();
        tree.update_next(Fr::from(0)).unwrap();
        assert_eq!(tree.get_empty_leaves_indices(), vec![0, 1, 3, 4, 6]);
    }

    #[test]
    fn test_pmtree_proof_and_verify() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        let leaf = Fr::from(42);
        tree.set(3, leaf).unwrap();
        let proof = tree.proof(3).unwrap();
        assert_eq!(proof.leaf_index(), 3);
        assert!(tree.verify(&leaf, &proof).unwrap());
        // A wrong leaf is `Ok(false)`, as on the in-memory trees; a wrong proof depth is an error
        assert!(!tree.verify(&Fr::from(43), &proof).unwrap());
        let shallow_tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH - 1).unwrap();
        assert!(matches!(
            shallow_tree.verify(&leaf, &proof),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::InvalidMerkleProof
            ))
        ));
    }

    #[test]
    fn test_pmtree_get_subtree_root() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(3).unwrap(); // Depth 3 for simplicity
        tree.set(0, Fr::from(1)).unwrap();
        tree.set(1, Fr::from(2)).unwrap();
        // Root is level 0
        assert_eq!(tree.get_subtree_root(0, 0).unwrap(), tree.root());
        // Leaf is level 3
        assert_eq!(tree.get_subtree_root(3, 0).unwrap(), Fr::from(1));
    }

    #[test]
    fn test_pmtree_metadata() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        let meta = b"hello world";
        tree.set_metadata(meta).unwrap();
        assert_eq!(tree.metadata().unwrap(), meta);
    }

    #[test]
    fn test_pmtree_close_db() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        tree.close().unwrap();
        // Verify idempotence: calling close again should succeed
        tree.close().unwrap();
        // Verify that the tree still works after close (close is a no-op)
        assert_eq!(tree.get(0).unwrap(), Fr::ZERO);
    }

    #[test]
    fn test_pmtree_invalid_index() {
        let tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        let capacity = tree.capacity();
        assert!(matches!(
            tree.proof(capacity),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::LeafIndexOutOfBounds
            ))
        ));
        assert!(matches!(
            tree.get(capacity),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::LeafIndexOutOfBounds
            ))
        ));
    }

    #[test]
    fn test_pmtree_invalid_subtree_root() {
        let tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        assert!(matches!(
            tree.get_subtree_root(TEST_DEPTH + 1, 0),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::LevelOutOfBounds
            ))
        ));
    }

    #[test]
    fn test_pmtree_proof_binds_to_leaf_index_even_if_leaf_value_same() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();

        let leaf = Fr::from(42);
        tree.set(0, leaf).unwrap();
        tree.set(1, leaf).unwrap();

        let proof0 = tree.proof(0).unwrap();
        let proof1 = tree.proof(1).unwrap();

        // Both proofs should reconstruct the current root when used with the correct leaf value,
        // but their *paths/indexes* should differ.
        let root0 = proof0.compute_root_from(&leaf);
        let root1 = proof1.compute_root_from(&leaf);
        assert_eq!(root0, tree.root());
        assert_eq!(root1, tree.root());

        // The "index binding" evidence: either leaf_index differs or path_index differs.
        assert_ne!(proof0.leaf_index(), proof1.leaf_index());
        assert_ne!(proof0.get_path_index(), proof1.get_path_index());
    }

    #[test]
    fn test_pmtree_modes() {
        let config_ht = PmTreeSledConfig::new()
            .mode(PmTreeMode::HighThroughput)
            .build()
            .unwrap();
        let config_ls = PmTreeSledConfig::new()
            .mode(PmTreeMode::LowSpace)
            .build()
            .unwrap();
        let mut tree_ht =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config_ht).unwrap();
        let mut tree_ls =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config_ls).unwrap();
        tree_ht.set(0, Fr::from(1)).unwrap();
        tree_ls.set(0, Fr::from(1)).unwrap();
        // Roots should be same regardless of mode
        assert_eq!(tree_ht.root(), tree_ls.root());
    }

    #[test]
    fn test_pmtree_compression() {
        let config_comp = PmTreeSledConfig::new()
            .use_compression(true)
            .build()
            .unwrap();
        let config_no_comp = PmTreeSledConfig::new()
            .use_compression(false)
            .build()
            .unwrap();
        let mut tree_comp =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config_comp).unwrap();
        let mut tree_no_comp =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config_no_comp).unwrap();
        tree_comp.set(0, Fr::from(1)).unwrap();
        tree_no_comp.set(0, Fr::from(1)).unwrap();
        assert_eq!(tree_comp.root(), tree_no_comp.root());
    }

    #[test]
    fn test_pmtree_stress_large() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(15).unwrap(); // Smaller for test
        for i in 0..100 {
            tree.update_next(Fr::from(i as u64)).unwrap();
        }
        assert_eq!(tree.leaves_set(), 100);
        let proof = tree.proof(50).unwrap();
        assert!(tree.verify(&Fr::from(50), &proof).unwrap());
    }

    #[test]
    fn test_pmtree_full_tree() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(4).unwrap(); // 16 capacity
        for i in 0..16 {
            tree.set(i, Fr::from(i as u64)).unwrap();
        }
        assert_eq!(tree.leaves_set(), 16);
        assert_eq!(tree.capacity(), 16);
        // Try overflow
        assert!(matches!(
            tree.update_next(Fr::from(16)),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::RangeTooLarge
            ))
        ));
        assert!(matches!(
            tree.set(16, Fr::from(16)),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::LeafIndexOutOfBounds
            ))
        ));
    }

    #[test]
    fn test_pmtree_large_batch() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        let leaves: Vec<Fr> = (0..100).map(|i| Fr::from(i as u64)).collect();
        tree.set_range(0, leaves.into_iter()).unwrap();
        assert_eq!(tree.leaves_set(), 100);
        for i in 0..100 {
            assert_eq!(tree.get(i).unwrap(), Fr::from(i as u64));
        }
    }

    #[test]
    fn test_pmtree_multiple_reopen() {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db");
        let config = persistent_config(db_path);

        // First open: write data, close, and fully drop the tree.
        {
            let mut tree1 =
                PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
            tree1.set(0, Fr::from(1)).unwrap();

            // Optional stronger signal than just leaf persistence:
            assert_ne!(tree1.root(), Fr::ZERO);

            tree1.close().unwrap();
        }

        // Second open: verify data, close, and drop.
        {
            let mut tree2 =
                PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
            assert_eq!(tree2.get(0).unwrap(), Fr::from(1));

            // Optional: verify tree is still non-empty (depending on semantics).
            assert_ne!(tree2.root(), Fr::ZERO);

            tree2.close().unwrap();
        }

        // Third open: verify again.
        {
            let tree3 = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
            assert_eq!(tree3.get(0).unwrap(), Fr::from(1));
            assert_ne!(tree3.root(), Fr::ZERO);
        }
    }

    #[test]
    fn test_pmtree_depth_extremes() {
        // Depth 0 (minimal valid depth)
        let result = PmTree::<SledDB, PoseidonHash>::default(0);
        assert!(result.is_ok());
        if let Ok(tree) = result {
            assert_eq!(tree.depth(), 0);
            assert_eq!(tree.capacity(), 1);
        }
        // Depth 32 is one past the largest depth
        assert!(matches!(
            PmTree::<SledDB, PoseidonHash>::default(32),
            Err(PmTreeError::MerkleTree(
                ZerokitMerkleTreeError::DepthTooLarge
            ))
        ));
    }

    #[test]
    fn test_pmtree_compaction() {
        let mut tree = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH).unwrap();
        for i in 0..50 {
            tree.set(i, Fr::from(i as u64)).unwrap();
        }
        assert_eq!(tree.leaves_set(), 50);
        for i in 0..25 {
            tree.delete(i).unwrap();
        }
        assert_eq!(tree.leaves_set(), 50); // Unchanged
        let empty = tree.get_empty_leaves_indices();
        assert_eq!(empty.len(), 25);
        assert!(empty.iter().all(|&i| i < 25));
    }

    #[test]
    fn test_pmtree_unsupported_default_leaf() {
        // PmTree only supports the default leaf of its hash: another one is an error, not ignored
        assert!(matches!(
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::from(1), temp_config()),
            Err(PmTreeError::UnsupportedDefaultLeaf)
        ));
    }

    #[test]
    fn test_pmtree_reopen_with_another_hash_fails() {
        let temp_dir = TempDir::new().unwrap();
        let config = persistent_config(temp_dir.path().join("test.db"));

        let mut tree =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
        tree.set(0, Fr::from(1)).unwrap();
        tree.close().unwrap();
        drop(tree);

        // A tree stored with Poseidon does not open as a Poseidon2 tree
        assert!(matches!(
            PmTree::<SledDB, Poseidon2Hash>::new(TEST_DEPTH, Fr::ZERO, config.clone()),
            Err(PmTreeError::HashMismatch)
        ));

        // It still opens with its own hash
        let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree.leaves_set(), 1);
    }

    #[test]
    fn test_pmtree_open_locked_database_gives_up() {
        let temp_dir = TempDir::new().unwrap();
        let config = persistent_config(temp_dir.path().join("test.db"));

        // The first tree keeps the database open
        let _tree =
            PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();

        // A second open fails at the last try, with no wait after it
        let start = Instant::now();
        assert!(PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn test_pmtree_reset_reopen() {
        let temp_dir = TempDir::new().unwrap();
        let config = persistent_config(temp_dir.path().join("test.db"));
        let empty_root = PmTree::<SledDB, PoseidonHash>::default(TEST_DEPTH)
            .unwrap()
            .root();

        let new_root = {
            let mut tree =
                PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
            tree.set_range(0, (1..6u8).map(Fr::from)).unwrap();
            tree.set_metadata(b"metadata").unwrap();

            tree.reset().unwrap();
            assert_eq!(tree.leaves_set(), 0);
            assert_eq!(tree.root(), empty_root);
            assert!(tree.get_empty_leaves_indices().is_empty());
            assert_eq!(tree.metadata().unwrap(), b"metadata");

            tree.set_range(0, (7..9u8).map(Fr::from)).unwrap();
            tree.close().unwrap();
            tree.root()
        };

        let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree.leaves_set(), 2);
        assert_eq!(tree.root(), new_root);
        assert_eq!(tree.get(0).unwrap(), Fr::from(7));
        assert_eq!(tree.get(2).unwrap(), Fr::ZERO);
        assert_eq!(tree.metadata().unwrap(), b"metadata");
    }

    #[test]
    fn test_pmtree_init_tree_with_leaves_reopen() {
        let temp_dir = TempDir::new().unwrap();
        let config = persistent_config(temp_dir.path().join("test.db"));

        let new_root = {
            let tree =
                PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
            let mut rln = RLNBuilder::stateful().tree(tree).build();
            rln.set_leaves_from(0, (1..6u8).map(Fr::from).collect())
                .unwrap();
            rln.init_tree_with_leaves((7..9u8).map(Fr::from).collect())
                .unwrap();
            assert_eq!(rln.leaves_set(), 2);
            rln.close().unwrap();
            rln.get_root()
        };

        let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree.leaves_set(), 2);
        assert_eq!(tree.root(), new_root);
    }

    #[test]
    fn test_pmtree_init_tree_with_too_many_leaves() {
        let temp_dir = TempDir::new().unwrap();
        let config = persistent_config(temp_dir.path().join("test.db"));

        let root = {
            let tree =
                PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config.clone()).unwrap();
            let mut rln = RLNBuilder::stateful().tree(tree).build();
            rln.set_leaves_from(0, (1..6u8).map(Fr::from).collect())
                .unwrap();
            let root = rln.get_root();

            // Too many leaves fail before the reset, so the tree is unchanged
            let too_many_leaves = vec![Fr::from(1u8); (1 << TEST_DEPTH) + 1];
            assert!(matches!(
                rln.init_tree_with_leaves(too_many_leaves),
                Err(PmTreeError::MerkleTree(
                    ZerokitMerkleTreeError::RangeTooLarge
                ))
            ));
            assert_eq!(rln.leaves_set(), 5);
            assert_eq!(rln.get_root(), root);
            rln.close().unwrap();
            root
        };

        let tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        assert_eq!(tree.leaves_set(), 5);
        assert_eq!(tree.root(), root);
    }

    // Mock backend: one store that outlives its handles, whose opening can be made to fail
    static SHARED_STORE: Mutex<Option<HashMap<DBKey, pmtree::Value>>> = Mutex::new(None);
    static IS_SHARED_STORE_LOCKED: AtomicBool = AtomicBool::new(false);

    // The default config opens its own store, like the throwaway tree of a reset
    #[derive(Clone, Default)]
    struct SharedConfig {
        is_shared: bool,
    }
    impl FromStr for SharedConfig {
        type Err = std::convert::Infallible;
        fn from_str(_: &str) -> Result<Self, Self::Err> {
            Ok(Self::default())
        }
    }
    impl PmTreeBackendConfig for SharedConfig {
        fn tree_depth(&self) -> Option<usize> {
            None
        }

        fn is_fresh(&self) -> bool {
            !self.is_shared || SHARED_STORE.lock().unwrap().is_none()
        }
    }

    struct SharedDB {
        is_shared: bool,
        own_store: HashMap<DBKey, pmtree::Value>,
    }
    impl SharedDB {
        fn with_store<T>(
            &mut self,
            apply: impl FnOnce(&mut HashMap<DBKey, pmtree::Value>) -> T,
        ) -> T {
            if self.is_shared {
                apply(
                    SHARED_STORE
                        .lock()
                        .unwrap()
                        .get_or_insert_with(HashMap::new),
                )
            } else {
                apply(&mut self.own_store)
            }
        }
    }
    impl Database for SharedDB {
        type Config = SharedConfig;
        fn new(config: Self::Config) -> PmtreeResult<Self> {
            if config.is_shared && IS_SHARED_STORE_LOCKED.load(Ordering::SeqCst) {
                return Err(PmtreeError::Database("The store is locked".into()));
            }
            let mut db = Self {
                is_shared: config.is_shared,
                own_store: HashMap::new(),
            };
            db.with_store(|_| ());
            Ok(db)
        }
        fn load(config: Self::Config) -> PmtreeResult<Self> {
            Self::new(config)
        }
        fn get(&self, key: DBKey) -> PmtreeResult<Option<pmtree::Value>> {
            if self.is_shared {
                let store = SHARED_STORE.lock().unwrap();
                Ok(store.as_ref().and_then(|store| store.get(&key).cloned()))
            } else {
                Ok(self.own_store.get(&key).cloned())
            }
        }
        fn put(&mut self, key: DBKey, value: pmtree::Value) -> PmtreeResult<()> {
            self.with_store(|store| store.insert(key, value));
            Ok(())
        }
        fn put_batch(&mut self, subtree: HashMap<DBKey, pmtree::Value>) -> PmtreeResult<()> {
            self.with_store(|store| store.extend(subtree));
            Ok(())
        }
        fn close(&mut self) -> PmtreeResult<()> {
            Ok(())
        }
    }

    #[test]
    fn test_pmtree_failed_reset_refuses_writes() {
        let config = SharedConfig { is_shared: true };
        let mut tree = PmTree::<SharedDB, PoseidonHash>::new(2, Fr::ZERO, config.clone()).unwrap();
        tree.set(0, Fr::from(1)).unwrap();
        tree.set_metadata(b"metadata").unwrap();

        // The reset releases the database, then fails to open it again
        IS_SHARED_STORE_LOCKED.store(true, Ordering::SeqCst);
        assert!(matches!(tree.reset(), Err(PmTreeError::Backend(_))));

        // The tree has no database now: every write returns an error instead of being lost
        assert!(matches!(
            tree.set(1, Fr::from(9)),
            Err(PmTreeError::Backend(_))
        ));
        assert!(tree.set_range(1, [Fr::from(9)].into_iter()).is_err());
        assert!(tree
            .override_range(1, [Fr::from(9)].into_iter(), [0].into_iter())
            .is_err());
        assert!(tree.update_next(Fr::from(9)).is_err());
        assert!(tree.delete(0).is_err());
        assert!(tree.set_metadata(b"other").is_err());
        assert!(tree.reset().is_err());
        assert_eq!(tree.leaves_set(), 0);

        // Once the database opens again, another reset completes and writes reach the database
        IS_SHARED_STORE_LOCKED.store(false, Ordering::SeqCst);
        tree.reset().unwrap();
        assert_eq!(tree.leaves_set(), 0);
        tree.set(1, Fr::from(9)).unwrap();
        drop(tree);

        let tree = PmTree::<SharedDB, PoseidonHash>::new(2, Fr::ZERO, config).unwrap();
        assert_eq!(tree.leaves_set(), 2);
        assert_eq!(tree.get(0).unwrap(), Fr::ZERO);
        assert_eq!(tree.get(1).unwrap(), Fr::from(9));
        assert_eq!(tree.metadata().unwrap(), b"metadata");
    }

    #[test]
    fn test_pmtree_default_config_removes_its_directory() {
        // The directory of a temporary database, read from the `Debug` form of its config
        fn path_of(config: &PmTreeSledConfig) -> PathBuf {
            let text = format!("{config:?}");
            let start = text.find("path: \"").unwrap() + "path: \"".len();
            let len = text[start..].find('"').unwrap();
            PathBuf::from(text[start..start + len].replace("\\\\", "\\"))
        }

        // Never opened: the directory is removed once the config and its clones are dropped
        let config = PmTreeSledConfig::default();
        let config_clone = config.clone();
        let path = path_of(&config);
        assert!(path.is_dir());
        drop(config);
        assert!(path.is_dir());
        drop(config_clone);
        assert!(!path.exists());

        // Opened: the directory stays while the tree lives and is removed with it
        let config = PmTreeSledConfig::default();
        let path = path_of(&config);
        let mut tree = PmTree::<SledDB, PoseidonHash>::new(TEST_DEPTH, Fr::ZERO, config).unwrap();
        tree.set(0, Fr::from(1)).unwrap();
        assert!(path.is_dir());
        drop(tree);
        assert!(!path.exists());
    }

    #[test]
    fn test_pmtree_subtree_root() {
        const DEPTH: usize = 3;
        const LEAF_COUNT: usize = 8;

        let mut tree =
            PmTree::<SledDB, PoseidonHash>::new(DEPTH, Fr::from(0), temp_config()).unwrap();
        let leaves: Vec<Fr> = (0..LEAF_COUNT).map(|s| Fr::from(s as i32)).collect();
        tree.set_range(0, leaves.into_iter()).unwrap();

        for i in 0..LEAF_COUNT {
            // check leaves
            assert_eq!(
                tree.get(i).unwrap(),
                tree.get_subtree_root(DEPTH, i).unwrap()
            );
            // check root
            assert_eq!(tree.root(), tree.get_subtree_root(0, i).unwrap());
        }

        // check intermediate nodes
        for n in (1..=DEPTH).rev() {
            for i in (0..(1 << n)).step_by(2) {
                let idx_l = i * (1 << (DEPTH - n));
                let idx_r = (i + 1) * (1 << (DEPTH - n));
                let idx_sr = idx_l;

                let prev_l = tree.get_subtree_root(n, idx_l).unwrap();
                let prev_r = tree.get_subtree_root(n, idx_r).unwrap();
                let subroot = tree.get_subtree_root(n - 1, idx_sr).unwrap();

                assert_eq!(Hasher::<PoseidonHash>::hash_pair(prev_l, prev_r), subroot);
            }
        }
    }

    #[test]
    fn test_pmtree_full_root_and_proof_equivalence() {
        // PmTree must agree with FullMerkleTree on the root and proof for the same set of leaves.
        let depth = 4;
        let leaves: Vec<Fr> = (0..(1u64 << depth)).map(|i| Fr::from(i * 3 + 1)).collect();

        let mut tree_pm = PmTree::<SledDB, PoseidonHash>::default(depth).unwrap();
        let mut tree_full = FullMerkleTree::<PoseidonHash>::default(depth).unwrap();
        tree_pm.set_range(0, leaves.clone().into_iter()).unwrap();
        tree_full.set_range(0, leaves.clone().into_iter()).unwrap();

        assert_eq!(tree_pm.root(), tree_full.root());

        for (index, leaf) in leaves.iter().enumerate() {
            let proof_pm = tree_pm.proof(index).unwrap();
            let proof_full = tree_full.proof(index).unwrap();
            assert_eq!(
                proof_pm.get_path_elements(),
                proof_full.get_path_elements(),
                "path elements at {index}"
            );
            assert_eq!(
                proof_pm.get_path_index(),
                proof_full.get_path_index(),
                "path index at {index}"
            );
            assert_eq!(
                proof_pm.compute_root_from(leaf),
                tree_pm.root(),
                "recomputed root at {index}"
            );
        }
    }

    #[test]
    fn test_pmtree_optimal_root_and_proof_equivalence() {
        // PmTree must agree with OptimalMerkleTree on the root and proof for the same set of
        // leaves.
        let depth = 4;
        let leaves: Vec<Fr> = (0..(1u64 << depth)).map(|i| Fr::from(i * 3 + 1)).collect();

        let mut tree_pm = PmTree::<SledDB, PoseidonHash>::default(depth).unwrap();
        let mut tree_opt = OptimalMerkleTree::<PoseidonHash>::default(depth).unwrap();
        tree_pm.set_range(0, leaves.clone().into_iter()).unwrap();
        tree_opt.set_range(0, leaves.clone().into_iter()).unwrap();

        assert_eq!(tree_pm.root(), tree_opt.root());

        for (index, leaf) in leaves.iter().enumerate() {
            let proof_pm = tree_pm.proof(index).unwrap();
            let proof_opt = tree_opt.proof(index).unwrap();
            assert_eq!(
                proof_pm.get_path_elements(),
                proof_opt.get_path_elements(),
                "path elements at {index}"
            );
            assert_eq!(
                proof_pm.get_path_index(),
                proof_opt.get_path_index(),
                "path index at {index}"
            );
            assert_eq!(
                proof_pm.compute_root_from(leaf),
                tree_pm.root(),
                "recomputed root at {index}"
            );
        }
    }
}
