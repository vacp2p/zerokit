// Tests adapted from https://github.com/worldcoin/semaphore-rs/blob/d462a4372f1fd9c27610f2acfe4841fab1d396aa/src/merkle_tree.rs
#[cfg(test)]
mod test {
    use hex_literal::hex;
    use tiny_keccak::{Hasher as _, Keccak};
    use zerokit_utils::merkle_tree::{
        compute_tree_root, FullMerkleConfig, FullMerkleTree, OptimalMerkleConfig,
        OptimalMerkleTree, ZerokitHasher, ZerokitMerkleProof, ZerokitMerkleTree,
        ZerokitMerkleTreeError,
    };
    #[derive(Clone, Copy, PartialEq)]
    struct Keccak256;

    #[derive(Debug, Clone, Copy, PartialEq, Default)]
    struct TestFr([u8; 32]);

    impl ZerokitHasher for Keccak256 {
        type Scalar = TestFr;

        fn hash(input: &[Self::Scalar]) -> Self::Scalar {
            let mut output = [0; 32];
            let mut hasher = Keccak::v256();
            for fr in input {
                hasher.update(fr.0.as_slice());
            }
            hasher.finalize(&mut output);
            TestFr(output)
        }
    }

    impl From<u32> for TestFr {
        fn from(value: u32) -> Self {
            let mut bytes: Vec<u8> = vec![0; 28];
            bytes.extend_from_slice(&value.to_be_bytes());
            TestFr(bytes.as_slice().try_into().unwrap())
        }
    }

    const DEFAULT_DEPTH: usize = 2;

    fn default_full_merkle_tree(depth: usize) -> FullMerkleTree<Keccak256> {
        FullMerkleTree::<Keccak256>::new(depth, TestFr([0; 32]), FullMerkleConfig::default())
            .unwrap()
    }

    fn default_optimal_merkle_tree(depth: usize) -> OptimalMerkleTree<Keccak256> {
        OptimalMerkleTree::<Keccak256>::new(depth, TestFr([0; 32]), OptimalMerkleConfig::default())
            .unwrap()
    }

    #[test]
    fn test_root() {
        let default_tree_root = TestFr(hex!(
            "b4c11951957c6f8f642c4af61cd6b24640fec6dc7fc607ee8206a99e92410d30"
        ));

        let roots = [
            hex!("c1ba1812ff680ce84c1d5b4f1087eeb08147a4d510f3496b2849df3a73f5af95"),
            hex!("893760ec5b5bee236f29e85aef64f17139c3c1b7ff24ce64eb6315fca0f2485b"),
            hex!("222ff5e0b5877792c2bc1670e2ccd0c2c97cd7bb1672a57d598db05092d3d72c"),
            hex!("a9bb8c3f1f12e9aa903a50c47f314b57610a3ab32f2d463293f58836def38d36"),
        ]
        .map(TestFr);

        let leaf_count = 4;
        let leaves: Vec<TestFr> = (1..=leaf_count as u32).map(TestFr::from).collect();

        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        assert_eq!(tree_full.root(), default_tree_root);
        for i in 0..leaf_count {
            tree_full.set(i, leaves[i]).unwrap();
            assert_eq!(tree_full.root(), roots[i]);
        }

        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        assert_eq!(tree_opt.root(), default_tree_root);
        for i in 0..leaf_count {
            tree_opt.set(i, leaves[i]).unwrap();
            assert_eq!(tree_opt.root(), roots[i]);
        }
    }

    #[test]
    fn test_set_range_matches_set() {
        let depth = 4;
        let capacity = 1 << depth;

        for start in 0..capacity {
            for leaf_count in 1..=capacity - start {
                let leaves: Vec<TestFr> = (1..=leaf_count as u32).map(TestFr::from).collect();

                let mut tree_single = default_full_merkle_tree(depth);
                for (offset, leaf) in leaves.iter().enumerate() {
                    tree_single.set(start + offset, *leaf).unwrap();
                }
                let expected_root = tree_single.root();

                let mut tree_full = default_full_merkle_tree(depth);
                tree_full.set_range(start, leaves.iter().cloned()).unwrap();
                assert_eq!(
                    tree_full.root(),
                    expected_root,
                    "FullMerkleTree root, start {start}, leaf_count {leaf_count}"
                );

                let mut tree_opt = default_optimal_merkle_tree(depth);
                tree_opt.set_range(start, leaves.iter().cloned()).unwrap();
                assert_eq!(
                    tree_opt.root(),
                    expected_root,
                    "OptimalMerkleTree root, start {start}, leaf_count {leaf_count}"
                );

                let proof = tree_opt.proof(start).unwrap();
                assert!(
                    tree_opt.verify(&leaves[0], &proof).unwrap(),
                    "OptimalMerkleTree proof, start {start}, leaf_count {leaf_count}"
                );
            }
        }
    }

    #[test]
    fn test_set_range_empty() {
        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let root = tree_full.root();
        tree_full.set_range(2, std::iter::empty()).unwrap();
        assert_eq!(tree_full.leaves_set(), 0);
        assert_eq!(tree_full.root(), root);

        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let root = tree_opt.root();
        tree_opt.set_range(2, std::iter::empty()).unwrap();
        assert_eq!(tree_opt.leaves_set(), 0);
        assert_eq!(tree_opt.root(), root);
    }

    #[test]
    fn test_proof_depth_zero() {
        let leaf = TestFr::from(1);

        let mut tree_full = default_full_merkle_tree(0);
        tree_full.set(0, leaf).unwrap();
        let proof = tree_full.proof(0).unwrap();
        assert_eq!(proof.length(), 0);
        assert!(tree_full.verify(&leaf, &proof).unwrap());

        let mut tree_opt = default_optimal_merkle_tree(0);
        tree_opt.set(0, leaf).unwrap();
        let proof = tree_opt.proof(0).unwrap();
        assert_eq!(proof.length(), 0);
        assert!(tree_opt.verify(&leaf, &proof).unwrap());
    }

    #[test]
    fn test_full_merkle_tree_new_depth_shift_overflow() {
        // One past the largest depth, and the first depth whose capacity overflows
        for depth in [32, usize::BITS as usize] {
            let result = FullMerkleTree::<Keccak256>::new(
                depth,
                TestFr([0; 32]),
                FullMerkleConfig::default(),
            );
            assert!(matches!(result, Err(ZerokitMerkleTreeError::DepthTooLarge)));
        }
    }

    #[test]
    fn test_optimal_merkle_tree_new_depth_shift_overflow() {
        // One past the largest depth, and the first depth whose capacity overflows
        for depth in [32, usize::BITS as usize] {
            let result = OptimalMerkleTree::<Keccak256>::new(
                depth,
                TestFr([0; 32]),
                OptimalMerkleConfig::default(),
            );
            assert!(matches!(result, Err(ZerokitMerkleTreeError::DepthTooLarge)));
        }
    }

    #[test]
    fn test_full_merkle_tree_set_range_start_overflow() {
        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let result = tree_full.set_range(usize::MAX, std::iter::once(TestFr::from(1u32)));
        assert!(result.is_err());
    }

    #[test]
    fn test_optimal_merkle_tree_set_range_start_overflow() {
        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let result = tree_opt.set_range(usize::MAX, std::iter::once(TestFr::from(1u32)));
        assert!(result.is_err());
    }

    #[test]
    fn test_full_merkle_tree_override_range() {
        // Full overlap: write [5,6] over deleted [0,1] (writes win, untouched leaves preserved).
        let mut tree_full = default_full_merkle_tree(3);
        tree_full
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_full
            .override_range(0, [5, 6].map(TestFr::from), [0usize, 1])
            .unwrap();
        for (i, &v) in [5u32, 6, 30, 40].iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), TestFr::from(v), "full leaf {i}");
        }
        assert_eq!(tree_full.get_empty_leaves_indices(), Vec::<usize>::new());

        // Shift repro: delete idx0, write 99 at idx2 (the write must NOT shift right).
        let mut tree_full = default_full_merkle_tree(3);
        tree_full
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_full
            .override_range(2, std::iter::once(TestFr::from(99)), [0usize])
            .unwrap();
        for (i, &v) in [0u32, 20, 99, 40].iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), TestFr::from(v), "full leaf {i}");
        }
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![0]);

        // More deletes than writes: write [5,6] at start, delete [0,1,2,3] (writes win, untouched
        // leaves preserved).
        let mut tree_full = default_full_merkle_tree(3);
        tree_full
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_full
            .override_range(0, [5, 6].map(TestFr::from), [0usize, 1, 2, 3])
            .unwrap();
        for (i, &v) in [5u32, 6, 0, 0].iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), TestFr::from(v), "full leaf {i}");
        }
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![2, 3]);

        // Deletes entirely before the write range (no overlap).
        let mut tree_full = default_full_merkle_tree(4);
        tree_full
            .set_range(
                0,
                [10, 20, 30, 40, 50, 60, 70, 80]
                    .map(TestFr::from)
                    .into_iter(),
            )
            .unwrap();
        tree_full
            .override_range(4, [1, 2, 3, 4].map(TestFr::from), [0usize, 1, 2, 3])
            .unwrap();
        for (i, &v) in [0u32, 0, 0, 0, 1, 2, 3, 4].iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), TestFr::from(v), "full leaf {i}");
        }
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![0, 1, 2, 3]);

        // Partial overlap: write [1,2,3,4] at idx2, delete [0,1,2,3] (idx2,3 overlap the write).
        let mut tree_full = default_full_merkle_tree(4);
        tree_full
            .set_range(
                0,
                [10, 20, 30, 40, 50, 60, 70, 80]
                    .map(TestFr::from)
                    .into_iter(),
            )
            .unwrap();
        tree_full
            .override_range(2, [1, 2, 3, 4].map(TestFr::from), [0usize, 1, 2, 3])
            .unwrap();
        for (i, &v) in [0u32, 0, 1, 2, 3, 4, 70, 80].iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), TestFr::from(v), "full leaf {i}");
        }
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![0, 1]);

        // Writes only (empty deletes).
        let mut tree_full = default_full_merkle_tree(3);
        tree_full
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_full
            .override_range(1, [7, 8].map(TestFr::from), std::iter::empty())
            .unwrap();
        for (i, &v) in [10u32, 7, 8, 40].iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), TestFr::from(v), "full leaf {i}");
        }
        assert_eq!(tree_full.get_empty_leaves_indices(), Vec::<usize>::new());

        // Deletes only (empty writes).
        let mut tree_full = default_full_merkle_tree(3);
        tree_full
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_full
            .override_range(0, std::iter::empty(), [1usize, 3])
            .unwrap();
        for (i, &v) in [10u32, 0, 30, 0].iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), TestFr::from(v), "full leaf {i}");
        }
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![1, 3]);

        // Validation: both inputs empty -> EmptyOverrideArgs.
        let mut tree_full = default_full_merkle_tree(3);
        tree_full
            .set_range(0, [10, 20].map(TestFr::from).into_iter())
            .unwrap();
        assert!(matches!(
            tree_full.override_range(0, std::iter::empty(), std::iter::empty()),
            Err(ZerokitMerkleTreeError::EmptyOverrideArgs)
        ));

        // Validation: a non-overlapping delete index >= leaves_set -> InvalidRemoveIndex.
        let mut tree_full = default_full_merkle_tree(3);
        tree_full
            .set_range(0, [10, 20].map(TestFr::from).into_iter())
            .unwrap();
        assert!(matches!(
            tree_full.override_range(0, std::iter::once(TestFr::from(5)), [2usize]),
            Err(ZerokitMerkleTreeError::InvalidRemoveIndex)
        ));

        // Validation: start + leaves.len() > capacity -> RangeTooLarge.
        let mut tree_full = default_full_merkle_tree(2);
        assert!(matches!(
            tree_full.override_range(3, [1, 2].map(TestFr::from), std::iter::empty()),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));

        // Validation: start + leaves.len() overflows usize -> RangeTooLarge.
        let mut tree_full = default_full_merkle_tree(2);
        assert!(matches!(
            tree_full.override_range(
                usize::MAX,
                std::iter::once(TestFr::from(1)),
                std::iter::empty()
            ),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));
    }

    #[test]
    fn test_optimal_merkle_tree_override_range() {
        // Full overlap: write [5,6] over deleted [0,1] (writes win, untouched leaves preserved).
        let mut tree_opt = default_optimal_merkle_tree(3);
        tree_opt
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_opt
            .override_range(0, [5, 6].map(TestFr::from), [0usize, 1])
            .unwrap();
        for (i, &v) in [5u32, 6, 30, 40].iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), TestFr::from(v), "opt leaf {i}");
        }
        assert_eq!(tree_opt.get_empty_leaves_indices(), Vec::<usize>::new());

        // Shift repro: delete idx0, write 99 at idx2 (the write must NOT shift right).
        let mut tree_opt = default_optimal_merkle_tree(3);
        tree_opt
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_opt
            .override_range(2, std::iter::once(TestFr::from(99)), [0usize])
            .unwrap();
        for (i, &v) in [0u32, 20, 99, 40].iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), TestFr::from(v), "opt leaf {i}");
        }
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![0]);

        // More deletes than writes: write [5,6] at start, delete [0,1,2,3].
        let mut tree_opt = default_optimal_merkle_tree(3);
        tree_opt
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_opt
            .override_range(0, [5, 6].map(TestFr::from), [0usize, 1, 2, 3])
            .unwrap();
        for (i, &v) in [5u32, 6, 0, 0].iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), TestFr::from(v), "opt leaf {i}");
        }
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![2, 3]);

        // Deletes entirely before the write range (no overlap).
        let mut tree_opt = default_optimal_merkle_tree(4);
        tree_opt
            .set_range(
                0,
                [10, 20, 30, 40, 50, 60, 70, 80]
                    .map(TestFr::from)
                    .into_iter(),
            )
            .unwrap();
        tree_opt
            .override_range(4, [1, 2, 3, 4].map(TestFr::from), [0usize, 1, 2, 3])
            .unwrap();
        for (i, &v) in [0u32, 0, 0, 0, 1, 2, 3, 4].iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), TestFr::from(v), "opt leaf {i}");
        }
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![0, 1, 2, 3]);

        // Partial overlap: write [1,2,3,4] at idx2, delete [0,1,2,3] (idx2,3 overlap the write).
        let mut tree_opt = default_optimal_merkle_tree(4);
        tree_opt
            .set_range(
                0,
                [10, 20, 30, 40, 50, 60, 70, 80]
                    .map(TestFr::from)
                    .into_iter(),
            )
            .unwrap();
        tree_opt
            .override_range(2, [1, 2, 3, 4].map(TestFr::from), [0usize, 1, 2, 3])
            .unwrap();
        for (i, &v) in [0u32, 0, 1, 2, 3, 4, 70, 80].iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), TestFr::from(v), "opt leaf {i}");
        }
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![0, 1]);

        // Writes only (empty deletes).
        let mut tree_opt = default_optimal_merkle_tree(3);
        tree_opt
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_opt
            .override_range(1, [7, 8].map(TestFr::from), std::iter::empty())
            .unwrap();
        for (i, &v) in [10u32, 7, 8, 40].iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), TestFr::from(v), "opt leaf {i}");
        }
        assert_eq!(tree_opt.get_empty_leaves_indices(), Vec::<usize>::new());

        // Deletes only (empty writes).
        let mut tree_opt = default_optimal_merkle_tree(3);
        tree_opt
            .set_range(0, [10, 20, 30, 40].map(TestFr::from).into_iter())
            .unwrap();
        tree_opt
            .override_range(0, std::iter::empty(), [1usize, 3])
            .unwrap();
        for (i, &v) in [10u32, 0, 30, 0].iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), TestFr::from(v), "opt leaf {i}");
        }
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![1, 3]);

        // Validation: both inputs empty -> EmptyOverrideArgs.
        let mut tree_opt = default_optimal_merkle_tree(3);
        tree_opt
            .set_range(0, [10, 20].map(TestFr::from).into_iter())
            .unwrap();
        assert!(matches!(
            tree_opt.override_range(0, std::iter::empty(), std::iter::empty()),
            Err(ZerokitMerkleTreeError::EmptyOverrideArgs)
        ));

        // Validation: a non-overlapping delete index >= leaves_set -> InvalidRemoveIndex.
        let mut tree_opt = default_optimal_merkle_tree(3);
        tree_opt
            .set_range(0, [10, 20].map(TestFr::from).into_iter())
            .unwrap();
        assert!(matches!(
            tree_opt.override_range(0, std::iter::once(TestFr::from(5)), [2usize]),
            Err(ZerokitMerkleTreeError::InvalidRemoveIndex)
        ));

        // Validation: start + leaves.len() > capacity -> RangeTooLarge.
        let mut tree_opt = default_optimal_merkle_tree(2);
        assert!(matches!(
            tree_opt.override_range(3, [1, 2].map(TestFr::from), std::iter::empty()),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));

        // Validation: start + leaves.len() overflows usize -> RangeTooLarge.
        let mut tree_opt = default_optimal_merkle_tree(2);
        assert!(matches!(
            tree_opt.override_range(
                usize::MAX,
                std::iter::once(TestFr::from(1)),
                std::iter::empty()
            ),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));
    }

    #[test]
    fn test_update_next() {
        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);

        for i in 0..4 {
            let leaf = TestFr::from(i as u32);
            tree_full.update_next(leaf).unwrap();
            tree_opt.update_next(leaf).unwrap();
            assert_eq!(tree_full.get(i).unwrap(), leaf);
            assert_eq!(tree_opt.get(i).unwrap(), leaf);
        }

        assert_eq!(tree_full.leaves_set(), 4);
        assert_eq!(tree_opt.leaves_set(), 4);
    }

    #[test]
    fn test_delete_and_reset() {
        let index = 1;
        let original_leaf = TestFr::from(42);
        let new_leaf = TestFr::from(99);

        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        tree_full.set(index, original_leaf).unwrap();
        let root_with_original = tree_full.root();

        tree_full.delete(index).unwrap();
        let root_after_delete = tree_full.root();
        assert_ne!(root_with_original, root_after_delete);

        tree_full.set(index, new_leaf).unwrap();
        let root_after_reset = tree_full.root();

        assert_ne!(root_after_delete, root_after_reset);
        assert_ne!(root_with_original, root_after_reset);
        assert_eq!(tree_full.get(index).unwrap(), new_leaf);

        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        tree_opt.set(index, original_leaf).unwrap();
        let root_with_original = tree_opt.root();

        tree_opt.delete(index).unwrap();
        let root_after_delete = tree_opt.root();
        assert_ne!(root_with_original, root_after_delete);

        tree_opt.set(index, new_leaf).unwrap();
        let root_after_reset = tree_opt.root();

        assert_ne!(root_after_delete, root_after_reset);
        assert_ne!(root_with_original, root_after_reset);
        assert_eq!(tree_opt.get(index).unwrap(), new_leaf);

        // Deleting an unset index (>= leaves_set) errors on both in-memory backends.
        let unset_full = tree_full.leaves_set();
        assert!(matches!(
            tree_full.delete(unset_full),
            Err(ZerokitMerkleTreeError::DeleteUnsetLeaf)
        ));
        let unset_opt = tree_opt.leaves_set();
        assert!(matches!(
            tree_opt.delete(unset_opt),
            Err(ZerokitMerkleTreeError::DeleteUnsetLeaf)
        ));
    }

    #[test]
    fn test_reset() {
        let leaves = [1, 2, 3].map(TestFr::from);

        let empty_root = default_full_merkle_tree(DEFAULT_DEPTH).root();
        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        tree_full.set_range(0, leaves.into_iter()).unwrap();
        tree_full.set_metadata(b"metadata").unwrap();
        tree_full.reset().unwrap();
        assert_eq!(tree_full.leaves_set(), 0);
        assert_eq!(tree_full.root(), empty_root);
        assert!(tree_full.get_empty_leaves_indices().is_empty());
        assert_eq!(tree_full.metadata().unwrap(), b"metadata");

        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        tree_opt.set_range(0, leaves.into_iter()).unwrap();
        tree_opt.set_metadata(b"metadata").unwrap();
        tree_opt.reset().unwrap();
        assert_eq!(tree_opt.leaves_set(), 0);
        assert_eq!(tree_opt.root(), empty_root);
        assert!(tree_opt.get_empty_leaves_indices().is_empty());
        assert_eq!(tree_opt.metadata().unwrap(), b"metadata");
    }

    #[test]
    fn test_get_empty_leaves_indices() {
        let depth = 4;
        let leaf_count: usize = 1 << (depth - 1);
        let leaves: Vec<TestFr> = (1..=leaf_count as u32).map(TestFr::from).collect();

        let mut tree_full = default_full_merkle_tree(depth);
        let _ = tree_full.set_range(0, leaves.clone().into_iter());
        assert!(tree_full.get_empty_leaves_indices().is_empty());

        let mut vec_idxs = Vec::new();
        for i in 0..leaf_count {
            vec_idxs.push(i);
            let _ = tree_full.delete(i);
            assert_eq!(tree_full.get_empty_leaves_indices(), vec_idxs);
        }

        for i in (0..leaf_count).rev() {
            vec_idxs.pop();
            let _ = tree_full.set(i, leaves[i]);
            assert_eq!(tree_full.get_empty_leaves_indices(), vec_idxs);
        }
        assert!(tree_full.get_empty_leaves_indices().is_empty());

        let mut tree_opt = default_optimal_merkle_tree(depth);
        let _ = tree_opt.set_range(0, leaves.clone().into_iter());
        assert!(tree_opt.get_empty_leaves_indices().is_empty());

        let mut vec_idxs = Vec::new();
        for i in 0..leaf_count {
            vec_idxs.push(i);
            let _ = tree_opt.delete(i);
            assert_eq!(tree_opt.get_empty_leaves_indices(), vec_idxs);
        }
        for i in (0..leaf_count).rev() {
            vec_idxs.pop();
            let _ = tree_opt.set(i, leaves[i]);
            assert_eq!(tree_opt.get_empty_leaves_indices(), vec_idxs);
        }
        assert!(tree_opt.get_empty_leaves_indices().is_empty());

        // A leaf set to the default value counts as empty
        let default_leaf = TestFr([0; 32]);
        tree_full.set(1, default_leaf).unwrap();
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![1]);
        tree_full
            .set_range(2, [default_leaf, leaves[0]].into_iter())
            .unwrap();
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![1, 2]);

        tree_opt.set(1, default_leaf).unwrap();
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![1]);
        tree_opt
            .set_range(2, [default_leaf, leaves[0]].into_iter())
            .unwrap();
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![1, 2]);
    }

    #[test]
    fn test_reset_clears_empty_leaves_indices() {
        let leaves = [1, 2, 3].map(TestFr::from);

        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        tree_full.set_range(0, leaves.into_iter()).unwrap();
        tree_full.reset().unwrap();
        // Only the last leaf is set again: the three before it are empty
        tree_full.set(3, TestFr::from(4)).unwrap();
        assert_eq!(tree_full.get_empty_leaves_indices(), vec![0, 1, 2]);

        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        tree_opt.set_range(0, leaves.into_iter()).unwrap();
        tree_opt.reset().unwrap();
        tree_opt.set(3, TestFr::from(4)).unwrap();
        assert_eq!(tree_opt.get_empty_leaves_indices(), vec![0, 1, 2]);
    }

    #[test]
    fn test_subtree_root() {
        let depth = 3;
        let leaf_count: usize = 4;
        let leaves: Vec<TestFr> = (0..leaf_count as u32).map(TestFr::from).collect();

        let mut tree_full = default_full_merkle_tree(depth);
        let _ = tree_full.set_range(0, leaves.iter().cloned());

        for i in 0..leaf_count {
            // check leaves
            assert_eq!(
                tree_full.get(i).unwrap(),
                tree_full.get_subtree_root(depth, i).unwrap()
            );

            // check root
            assert_eq!(tree_full.root(), tree_full.get_subtree_root(0, i).unwrap());
        }

        // check intermediate nodes
        for n in (1..=depth).rev() {
            for i in (0..(1 << n)).step_by(2) {
                let idx_l = i * (1 << (depth - n));
                let idx_r = (i + 1) * (1 << (depth - n));
                let idx_sr = idx_l;

                let prev_l = tree_full.get_subtree_root(n, idx_l).unwrap();
                let prev_r = tree_full.get_subtree_root(n, idx_r).unwrap();
                let subroot = tree_full.get_subtree_root(n - 1, idx_sr).unwrap();

                // check intermediate nodes
                assert_eq!(Keccak256::hash(&[prev_l, prev_r]), subroot);
            }
        }

        let mut tree_opt = default_optimal_merkle_tree(depth);
        let _ = tree_opt.set_range(0, leaves.iter().cloned());

        for i in 0..leaf_count {
            // check leaves
            assert_eq!(
                tree_opt.get(i).unwrap(),
                tree_opt.get_subtree_root(depth, i).unwrap()
            );
            // check root
            assert_eq!(tree_opt.root(), tree_opt.get_subtree_root(0, i).unwrap());
        }

        // check intermediate nodes
        for n in (1..=depth).rev() {
            for i in (0..(1 << n)).step_by(2) {
                let idx_l = i * (1 << (depth - n));
                let idx_r = (i + 1) * (1 << (depth - n));
                let idx_sr = idx_l;

                let prev_l = tree_opt.get_subtree_root(n, idx_l).unwrap();
                let prev_r = tree_opt.get_subtree_root(n, idx_r).unwrap();
                let subroot = tree_opt.get_subtree_root(n - 1, idx_sr).unwrap();

                // check intermediate nodes
                assert_eq!(Keccak256::hash(&[prev_l, prev_r]), subroot);
            }
        }
    }

    #[test]
    fn test_proof() {
        let leaf_count = 4;
        let leaves: Vec<TestFr> = (0..leaf_count as u32).map(TestFr::from).collect();

        // We test the FullMerkleTree implementation
        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        for i in 0..leaf_count {
            // We set the leaves
            tree_full.set(i, leaves[i]).unwrap();

            // We compute a merkle proof
            let proof = tree_full.proof(i).unwrap();

            // We verify if the merkle proof corresponds to the right leaf index
            assert_eq!(proof.leaf_index(), i);

            // We verify the proof
            assert!(tree_full.verify(&leaves[i], &proof).unwrap());

            // We ensure that the Merkle proof and the leaf generate the same root as the tree
            assert_eq!(proof.compute_root_from(&leaves[i]), tree_full.root());

            // We check that the proof is not valid for another leaf
            assert!(!tree_full
                .verify(&leaves[(i + 1) % leaf_count], &proof)
                .unwrap());
        }

        // We test the OptimalMerkleTree implementation
        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        for i in 0..leaf_count {
            // We set the leaves
            tree_opt.set(i, leaves[i]).unwrap();

            // We compute a merkle proof
            let proof = tree_opt.proof(i).unwrap();

            // We verify if the merkle proof corresponds to the right leaf index
            assert_eq!(proof.leaf_index(), i);

            // We verify the proof
            assert!(tree_opt.verify(&leaves[i], &proof).unwrap());

            // We ensure that the Merkle proof and the leaf generate the same root as the tree
            assert_eq!(proof.compute_root_from(&leaves[i]), tree_opt.root());

            // We check that the proof is not valid for another leaf
            assert!(!tree_opt
                .verify(&leaves[(i + 1) % leaf_count], &proof)
                .unwrap());
        }
    }

    #[test]
    fn test_override_range_parallel_triggered() {
        let depth = 13;
        // number of leaves larger than MIN_PARALLEL_NODES to trigger parallel hashing
        let leaf_count = 8192;

        let leaves: Vec<TestFr> = (0..leaf_count as u32).map(TestFr::from).collect();
        let indices: Vec<usize> = (0..leaf_count).collect();

        let mut tree_full = default_full_merkle_tree(depth);

        tree_full
            .override_range(0, leaves.iter().cloned(), indices.iter().cloned())
            .unwrap();

        for (i, &leaf) in leaves.iter().enumerate() {
            assert_eq!(tree_full.get(i).unwrap(), leaf);
        }

        let mut tree_opt = default_optimal_merkle_tree(depth);

        tree_opt
            .override_range(0, leaves.iter().cloned(), indices.iter().cloned())
            .unwrap();

        for (i, &leaf) in leaves.iter().enumerate() {
            assert_eq!(tree_opt.get(i).unwrap(), leaf);
        }
    }

    #[test]
    fn test_proof_invalid_index() {
        let tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let invalid_index = tree_full.capacity();

        assert!(matches!(
            tree_full.proof(invalid_index),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
        assert!(matches!(
            tree_opt.proof(invalid_index),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
    }

    #[test]
    fn test_verify_proof_length_mismatch() {
        let tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let leaf = TestFr::from(1u32);
        let proof = tree_opt.proof(0).unwrap();
        let mut short_proof = proof.clone();
        short_proof.0.truncate(proof.length() - 1); // Shorten

        assert!(matches!(
            tree_opt.verify(&leaf, &short_proof),
            Err(ZerokitMerkleTreeError::InvalidMerkleProof)
        ));

        // The full tree: a proof of a deeper tree has one element too many
        let tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let long_proof = default_full_merkle_tree(DEFAULT_DEPTH + 1)
            .proof(0)
            .unwrap();
        assert!(matches!(
            tree_full.verify(&leaf, &long_proof),
            Err(ZerokitMerkleTreeError::InvalidMerkleProof)
        ));
    }

    #[test]
    fn test_verify_tampered_sibling() {
        let leaf_count = 4;
        let leaves: Vec<TestFr> = (0..leaf_count as u32).map(TestFr::from).collect();

        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        tree_opt.set_range(0, leaves.iter().cloned()).unwrap();

        let index = 1;
        let leaf = leaves[index];
        let mut proof_opt = tree_opt.proof(index).unwrap();

        // Tamper first sibling
        proof_opt.0[0].0 = TestFr::from(999u32);

        assert!(!tree_opt.verify(&leaf, &proof_opt).unwrap());
    }

    #[test]
    fn test_verify_tampered_direction() {
        let leaf_count = 4;
        let leaves: Vec<TestFr> = (0..leaf_count as u32).map(TestFr::from).collect();

        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        tree_opt.set_range(0, leaves.iter().cloned()).unwrap();

        let index = 1;
        let leaf = leaves[index];
        let mut proof_opt = tree_opt.proof(index).unwrap();

        // Flip first direction
        proof_opt.0[0].1 = 1 - proof_opt.0[0].1;

        assert!(!tree_opt.verify(&leaf, &proof_opt).unwrap());
    }

    #[test]
    fn test_verify_mismatched_root() {
        let leaf_count = 4;
        let leaves: Vec<TestFr> = (0..leaf_count as u32).map(TestFr::from).collect();

        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        tree_full.set_range(0, leaves.iter().cloned()).unwrap();
        tree_opt.set_range(0, leaves.iter().cloned()).unwrap();

        let index = 0;
        let leaf = leaves[index];
        let proof_full = tree_full.proof(index).unwrap();
        let proof_opt = tree_opt.proof(index).unwrap();

        // Modify another leaf to change root
        tree_full.set(1, TestFr::from(999u32)).unwrap();
        tree_opt.set(1, TestFr::from(999u32)).unwrap();

        assert!(!tree_full.verify(&leaf, &proof_full).unwrap());
        assert!(!tree_opt.verify(&leaf, &proof_opt).unwrap());
    }

    #[test]
    fn test_get_out_of_bounds() {
        let tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let out_of_bounds = tree_full.capacity();
        assert!(matches!(
            tree_full.get(out_of_bounds),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
        assert!(matches!(
            tree_opt.get(out_of_bounds),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
    }

    #[test]
    fn test_set_out_of_bounds() {
        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let out_of_bounds = tree_full.capacity();
        assert!(matches!(
            tree_full.set(out_of_bounds, TestFr::from(1u32)),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
        assert!(matches!(
            tree_opt.set(out_of_bounds, TestFr::from(1u32)),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
    }

    #[test]
    fn test_set_range_past_capacity() {
        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let start = tree_full.capacity() - 1;
        let leaves = [1, 2].map(TestFr::from);

        // The second leaf falls past the last index
        assert!(matches!(
            tree_full.set_range(start, leaves.into_iter()),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));
        assert!(matches!(
            tree_opt.set_range(start, leaves.into_iter()),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));
    }

    #[test]
    fn test_get_subtree_root_out_of_bounds() {
        let tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        let depth = tree_full.depth();
        let capacity = tree_full.capacity();
        // Level deeper than the tree.
        assert!(tree_full.get_subtree_root(depth + 1, 0).is_err());
        assert!(tree_opt.get_subtree_root(depth + 1, 0).is_err());
        // Index past capacity.
        assert!(tree_full.get_subtree_root(depth, capacity).is_err());
        assert!(tree_opt.get_subtree_root(depth, capacity).is_err());
        // Above the leaf level the index is still checked as a leaf index
        assert!(matches!(
            tree_full.get_subtree_root(1, capacity),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
        assert!(matches!(
            tree_opt.get_subtree_root(1, capacity),
            Err(ZerokitMerkleTreeError::LeafIndexOutOfBounds)
        ));
    }

    #[test]
    fn test_update_next_past_capacity() {
        let depth = 2; // capacity 4
        let mut tree_full = default_full_merkle_tree(depth);
        let mut tree_opt = default_optimal_merkle_tree(depth);
        for i in 0..4u32 {
            tree_full.update_next(TestFr::from(i)).unwrap();
            tree_opt.update_next(TestFr::from(i)).unwrap();
        }
        assert_eq!(tree_full.leaves_set(), tree_full.capacity());
        assert!(matches!(
            tree_full.update_next(TestFr::from(99u32)),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));
        assert!(matches!(
            tree_opt.update_next(TestFr::from(99u32)),
            Err(ZerokitMerkleTreeError::RangeTooLarge)
        ));
    }

    #[test]
    fn test_full_optimal_root_and_proof_equivalence() {
        // The two in-memory backends must agree on the root and proof for the same set of leaves.
        let depth = 4;
        let leaves: Vec<TestFr> = (0..(1u32 << depth))
            .map(|i| TestFr::from(i * 3 + 1))
            .collect();

        let mut tree_full = default_full_merkle_tree(depth);
        let mut tree_opt = default_optimal_merkle_tree(depth);
        tree_full.set_range(0, leaves.iter().cloned()).unwrap();
        tree_opt.set_range(0, leaves.iter().cloned()).unwrap();

        assert_eq!(tree_full.root(), tree_opt.root());

        for (index, leaf) in leaves.iter().enumerate() {
            let proof_full = tree_full.proof(index).unwrap();
            let proof_opt = tree_opt.proof(index).unwrap();
            assert_eq!(
                proof_full.get_path_elements(),
                proof_opt.get_path_elements(),
                "path elements at {index}"
            );
            assert_eq!(
                proof_full.get_path_index(),
                proof_opt.get_path_index(),
                "path index at {index}"
            );
            assert_eq!(
                proof_full.compute_root_from(leaf),
                tree_full.root(),
                "recomputed root at {index}"
            );
        }
    }

    #[test]
    fn test_compute_tree_root() {
        // The treeless free fn must agree with both tree backends on every proof.
        let leaf_count = 4;
        let leaves: Vec<TestFr> = (0..leaf_count as u32).map(TestFr::from).collect();

        let mut tree_full = default_full_merkle_tree(DEFAULT_DEPTH);
        let mut tree_opt = default_optimal_merkle_tree(DEFAULT_DEPTH);
        tree_full.set_range(0, leaves.iter().cloned()).unwrap();
        tree_opt.set_range(0, leaves.iter().cloned()).unwrap();

        for (index, leaf) in leaves.iter().enumerate() {
            let proof_full = tree_full.proof(index).unwrap();
            let root_full = compute_tree_root::<Keccak256>(
                *leaf,
                &proof_full.get_path_elements(),
                &proof_full.get_path_index(),
            );
            assert_eq!(root_full, tree_full.root(), "full tree root at {index}");

            let proof_opt = tree_opt.proof(index).unwrap();
            let root_opt = compute_tree_root::<Keccak256>(
                *leaf,
                &proof_opt.get_path_elements(),
                &proof_opt.get_path_index(),
            );
            assert_eq!(root_opt, tree_opt.root(), "optimal tree root at {index}");
        }

        // A flipped path index bit must change the computed root.
        let proof = tree_full.proof(0).unwrap();
        let mut path_index = proof.get_path_index();
        path_index[0] ^= 1;
        let tampered =
            compute_tree_root::<Keccak256>(leaves[0], &proof.get_path_elements(), &path_index);
        assert_ne!(tampered, tree_full.root());
    }
}
