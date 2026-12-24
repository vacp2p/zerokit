#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, LazyLock};

use super::{
    error::GraphReadError,
    iden3calc::{
        get_inputs_size, graph::Node, storage::deserialize_witnesscalc_graph, InputSignalsInfo,
    },
};
#[cfg(not(target_arch = "wasm32"))]
use super::{DEFAULT_MAX_OUT, DEFAULT_TREE_DEPTH};

#[cfg(not(target_arch = "wasm32"))]
const GRAPH_BYTES_SINGLE: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_single/graph.bin");

#[cfg(not(target_arch = "wasm32"))]
const GRAPH_BYTES_MULTI: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_multi/graph.bin");

#[cfg(not(target_arch = "wasm32"))]
static GRAPH_SINGLE: LazyLock<Arc<Graph>> = LazyLock::new(|| {
    Arc::new(
        graph_from_raw(GRAPH_BYTES_SINGLE, Some(DEFAULT_TREE_DEPTH), None)
            .expect("Default Single graph must be valid")
            .with_default_max_user_message_limit(),
    )
});

#[cfg(not(target_arch = "wasm32"))]
static GRAPH_MULTI: LazyLock<Arc<Graph>> = LazyLock::new(|| {
    Arc::new(
        graph_from_raw(
            GRAPH_BYTES_MULTI,
            Some(DEFAULT_TREE_DEPTH),
            Some(DEFAULT_MAX_OUT),
        )
        .expect("Default Multi graph must be valid")
        .with_default_max_user_message_limit(),
    )
});

#[cfg(not(target_arch = "wasm32"))]
const GRAPH_BYTES_POSEIDON2_SINGLE: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_poseidon2_single/graph.bin");

#[cfg(not(target_arch = "wasm32"))]
const GRAPH_BYTES_POSEIDON2_MULTI: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_poseidon2_multi/graph.bin");

#[cfg(not(target_arch = "wasm32"))]
static GRAPH_POSEIDON2_SINGLE: LazyLock<Arc<Graph>> = LazyLock::new(|| {
    Arc::new(
        graph_from_raw(GRAPH_BYTES_POSEIDON2_SINGLE, Some(DEFAULT_TREE_DEPTH), None)
            .expect("Default Poseidon2 Single graph must be valid")
            .with_default_max_user_message_limit(),
    )
});

#[cfg(not(target_arch = "wasm32"))]
static GRAPH_POSEIDON2_MULTI: LazyLock<Arc<Graph>> = LazyLock::new(|| {
    Arc::new(
        graph_from_raw(
            GRAPH_BYTES_POSEIDON2_MULTI,
            Some(DEFAULT_TREE_DEPTH),
            Some(DEFAULT_MAX_OUT),
        )
        .expect("Default Poseidon2 Multi graph must be valid")
        .with_default_max_user_message_limit(),
    )
});

/// Largest `user_message_limit` the embedded circuits range-check (`LIMIT_BIT_SIZE` is 16).
#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_MAX_USER_MESSAGE_LIMIT: u64 = 1 << 16;

/// Witness calculator graph.
///
/// Contains the deserialized computation graph used for witness calculation.
/// Parsing this once and reusing it avoids repeated deserialization overhead.
#[derive(Debug, Clone)]
pub struct Graph {
    pub(crate) nodes: Vec<Node>,
    pub(crate) signals: Vec<usize>,
    pub(crate) input_mapping: InputSignalsInfo,
    pub(crate) tree_depth: usize,
    pub(crate) max_out: usize,
    pub(crate) max_user_message_limit: Option<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Graph {
    /// Sets the `user_message_limit` range of the embedded circuits
    fn with_default_max_user_message_limit(mut self) -> Self {
        self.max_user_message_limit = Some(DEFAULT_MAX_USER_MESSAGE_LIMIT);
        self
    }
}

/// Checks that every node operand, witness signal and input range stays inside the graph
fn validate_graph(
    nodes: &[Node],
    signals: &[usize],
    input_mapping: &InputSignalsInfo,
) -> Result<(), GraphReadError> {
    let input_count = get_inputs_size(nodes);
    for (position, node) in nodes.iter().enumerate() {
        let is_valid = match *node {
            Node::Input(index) => index < input_count && index < nodes.len(), // bounds the buffer
            Node::Constant(_) | Node::MontConstant(_) => true,
            Node::UnoOp(_, a) => a < position,
            Node::Op(_, a, b) => a < position && b < position,
            Node::TresOp(_, a, b, c) => a < position && b < position && c < position,
        };
        if !is_valid {
            return Err(GraphReadError::InvalidNode(position));
        }
    }
    // A witness holds at least the constant `1`: without it partial proving panics
    if signals.is_empty() {
        return Err(GraphReadError::MissingSignal("witness".to_string()));
    }
    if let Some(&signal) = signals.iter().find(|&&signal| signal >= nodes.len()) {
        return Err(GraphReadError::InvalidSignal(signal));
    }
    for (name, &(offset, len)) in input_mapping {
        if !matches!(offset.checked_add(len), Some(end) if end <= input_count) {
            return Err(GraphReadError::InvalidInput(name.clone()));
        }
    }
    Ok(())
}

/// Parses the witness calculator graph from raw bytes
pub fn graph_from_raw(
    graph_data: &[u8],
    expected_tree_depth: Option<usize>,
    expected_max_out: Option<usize>,
) -> Result<Graph, GraphReadError> {
    if graph_data.is_empty() {
        return Err(GraphReadError::EmptyBytes);
    }

    let (nodes, signals, input_mapping) =
        deserialize_witnesscalc_graph(std::io::Cursor::new(graph_data))?;
    validate_graph(&nodes, &signals, &input_mapping)?;

    let tree_depth = {
        let (_, depth) = input_mapping
            .get("pathElements")
            .ok_or_else(|| GraphReadError::MissingSignal("pathElements".to_string()))?;

        if let Some(expected) = expected_tree_depth {
            if expected != *depth {
                return Err(GraphReadError::TreeDepthMismatch {
                    expected,
                    actual: *depth,
                });
            }
        }

        *depth
    };

    let max_out = {
        let (_, count) = input_mapping
            .get("messageId")
            .ok_or_else(|| GraphReadError::MissingSignal("messageId".to_string()))?;

        if let Some(expected) = expected_max_out {
            if expected != *count {
                return Err(GraphReadError::MaxOutMismatch {
                    expected,
                    actual: *count,
                });
            }
        }

        *count
    };

    Ok(Graph {
        nodes,
        signals,
        input_mapping,
        tree_depth,
        max_out,
        max_user_message_limit: None,
    })
}

/// Loads default Single graph
#[cfg(not(target_arch = "wasm32"))]
pub fn default_graph_single() -> &'static Arc<Graph> {
    &GRAPH_SINGLE
}

/// Loads default Multi graph
#[cfg(not(target_arch = "wasm32"))]
pub fn default_graph_multi() -> &'static Arc<Graph> {
    &GRAPH_MULTI
}

/// Loads default Poseidon2 Single graph
#[cfg(not(target_arch = "wasm32"))]
pub fn default_graph_poseidon2_single() -> &'static Arc<Graph> {
    &GRAPH_POSEIDON2_SINGLE
}

/// Loads default Poseidon2 Multi graph
#[cfg(not(target_arch = "wasm32"))]
pub fn default_graph_poseidon2_multi() -> &'static Arc<Graph> {
    &GRAPH_POSEIDON2_MULTI
}

#[cfg(test)]
mod test {
    use super::{
        super::iden3calc::{
            graph::{Operation, UnoOperation},
            storage::serialize_witnesscalc_graph,
        },
        *,
    };

    #[test]
    fn test_empty_graph() {
        let err = graph_from_raw(&[], None, None).err().unwrap();
        assert!(matches!(err, GraphReadError::EmptyBytes));
    }

    #[test]
    fn test_tree_depth_mismatch() {
        let err = graph_from_raw(GRAPH_BYTES_SINGLE, Some(DEFAULT_TREE_DEPTH + 1), None)
            .err()
            .unwrap();
        assert!(matches!(err, GraphReadError::TreeDepthMismatch { .. }));
    }

    #[test]
    fn test_max_out_mismatch() {
        let err = graph_from_raw(
            GRAPH_BYTES_MULTI,
            Some(DEFAULT_TREE_DEPTH),
            Some(DEFAULT_MAX_OUT + 1),
        )
        .err()
        .unwrap();
        assert!(matches!(err, GraphReadError::MaxOutMismatch { .. }));
    }

    #[test]
    fn test_invalid_graph_rejected() {
        let nodes = vec![
            Node::Input(0),
            Node::Input(1),
            Node::Op(Operation::Add, 0, 1),
        ];
        let input_mapping = InputSignalsInfo::from([("x".to_string(), (0, 2))]);
        assert!(validate_graph(&nodes, &[2], &input_mapping).is_ok());

        // Operand at or after its own node fails
        let mut invalid_nodes = nodes.clone();
        invalid_nodes[2] = Node::Op(Operation::Add, 0, 2);
        assert!(matches!(
            validate_graph(&invalid_nodes, &[2], &input_mapping),
            Err(GraphReadError::InvalidNode(2))
        ));
        invalid_nodes[2] = Node::UnoOp(UnoOperation::Neg, 3);
        assert!(matches!(
            validate_graph(&invalid_nodes, &[2], &input_mapping),
            Err(GraphReadError::InvalidNode(2))
        ));

        // Input outside the inputs buffer fails
        let mut invalid_nodes = nodes.clone();
        invalid_nodes.push(Node::Input(2));
        assert!(matches!(
            validate_graph(&invalid_nodes, &[2], &input_mapping),
            Err(GraphReadError::InvalidNode(3))
        ));

        // Input index at or past the node count fails
        let mut invalid_nodes = nodes.clone();
        invalid_nodes[1] = Node::Input(u32::MAX as usize);
        assert!(matches!(
            validate_graph(&invalid_nodes, &[2], &input_mapping),
            Err(GraphReadError::InvalidNode(1))
        ));
        invalid_nodes[1] = Node::Input(usize::MAX);
        assert!(matches!(
            validate_graph(&invalid_nodes, &[2], &input_mapping),
            Err(GraphReadError::InvalidNode(1))
        ));

        // Witness signal outside the nodes fails
        assert!(matches!(
            validate_graph(&nodes, &[3], &input_mapping),
            Err(GraphReadError::InvalidSignal(3))
        ));

        // Input range outside the inputs buffer fails
        let invalid_input_mapping = InputSignalsInfo::from([("x".to_string(), (1, 2))]);
        assert!(matches!(
            validate_graph(&nodes, &[2], &invalid_input_mapping),
            Err(GraphReadError::InvalidInput(_))
        ));
        let invalid_input_mapping = InputSignalsInfo::from([("x".to_string(), (usize::MAX, 2))]);
        assert!(matches!(
            validate_graph(&nodes, &[2], &invalid_input_mapping),
            Err(GraphReadError::InvalidInput(_))
        ));

        // A node count larger than the remaining bytes must be rejected
        let mut graph_data = GRAPH_BYTES_SINGLE.to_vec();
        let node_count_end = b"wtns.graph.001".len() + 8;
        graph_data[node_count_end - 8..node_count_end].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(graph_from_raw(&graph_data, None, None).is_err());
    }

    #[test]
    fn test_missing_signal_rejected() {
        let single = graph_from_raw(GRAPH_BYTES_SINGLE, None, None).unwrap();
        assert!(single.input_mapping.contains_key("pathElements"));
        assert!(single.input_mapping.contains_key("messageId"));

        let multi = graph_from_raw(GRAPH_BYTES_MULTI, None, None).unwrap();
        assert!(multi.input_mapping.contains_key("pathElements"));
        assert!(multi.input_mapping.contains_key("messageId"));
    }

    #[test]
    fn test_graph_without_witness_signal_rejected() {
        // The embedded graph, serialized again without witness signals, must fail to load
        let (nodes, _, input_mapping) =
            deserialize_witnesscalc_graph(std::io::Cursor::new(GRAPH_BYTES_SINGLE)).unwrap();
        let mut graph_data = Vec::new();
        serialize_witnesscalc_graph(&mut graph_data, &nodes, &[], &input_mapping).unwrap();
        assert!(matches!(
            graph_from_raw(&graph_data, None, None),
            Err(GraphReadError::MissingSignal(_))
        ));
    }
}
