#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, LazyLock};

use ark_ff::Field;
use ark_groth16::ProvingKey as ArkProvingKey;
use ark_relations::r1cs::ConstraintMatrices;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

use super::{error::ZKeyReadError, Curve, Fr, ProvingKey, Zkey};

#[cfg(not(target_arch = "wasm32"))]
const ARKZKEY_BYTES_SINGLE: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_single/rln_final.arkzkey");

#[cfg(not(target_arch = "wasm32"))]
const ARKZKEY_BYTES_MULTI: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_multi/rln_final.arkzkey");

#[cfg(not(target_arch = "wasm32"))]
static ARKZKEY_SINGLE: LazyLock<Arc<Zkey>> = LazyLock::new(|| {
    Arc::new(
        read_arkzkey_from_bytes_uncompressed(ARKZKEY_BYTES_SINGLE)
            .expect("Default Single zkey must be valid"),
    )
});

#[cfg(not(target_arch = "wasm32"))]
static ARKZKEY_MULTI: LazyLock<Arc<Zkey>> = LazyLock::new(|| {
    Arc::new(
        read_arkzkey_from_bytes_uncompressed(ARKZKEY_BYTES_MULTI)
            .expect("Default Multi zkey must be valid"),
    )
});

#[cfg(not(target_arch = "wasm32"))]
const ARKZKEY_BYTES_POSEIDON2_SINGLE: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_poseidon2_single/rln_final.arkzkey");

#[cfg(not(target_arch = "wasm32"))]
const ARKZKEY_BYTES_POSEIDON2_MULTI: &[u8] =
    include_bytes!("../../resources/tree_depth_20/rln_poseidon2_multi/rln_final.arkzkey");

#[cfg(not(target_arch = "wasm32"))]
static ARKZKEY_POSEIDON2_SINGLE: LazyLock<Arc<Zkey>> = LazyLock::new(|| {
    Arc::new(
        read_arkzkey_from_bytes_uncompressed(ARKZKEY_BYTES_POSEIDON2_SINGLE)
            .expect("Default Poseidon2 Single zkey must be valid"),
    )
});

#[cfg(not(target_arch = "wasm32"))]
static ARKZKEY_POSEIDON2_MULTI: LazyLock<Arc<Zkey>> = LazyLock::new(|| {
    Arc::new(
        read_arkzkey_from_bytes_uncompressed(ARKZKEY_BYTES_POSEIDON2_MULTI)
            .expect("Default Poseidon2 Multi zkey must be valid"),
    )
});

/// Loads the zkey from raw bytes
pub fn zkey_from_raw(zkey_data: &[u8]) -> Result<Zkey, ZKeyReadError> {
    if zkey_data.is_empty() {
        return Err(ZKeyReadError::EmptyBytes);
    }

    let proving_key_and_matrices = read_arkzkey_from_bytes_uncompressed(zkey_data)?;

    Ok(proving_key_and_matrices)
}

/// Loads default Single zkey
#[cfg(not(target_arch = "wasm32"))]
pub fn default_zkey_single() -> &'static Arc<Zkey> {
    &ARKZKEY_SINGLE
}

/// Loads default Multi zkey
#[cfg(not(target_arch = "wasm32"))]
pub fn default_zkey_multi() -> &'static Arc<Zkey> {
    &ARKZKEY_MULTI
}

/// Loads default Poseidon2 Single zkey
#[cfg(not(target_arch = "wasm32"))]
pub fn default_zkey_poseidon2_single() -> &'static Arc<Zkey> {
    &ARKZKEY_POSEIDON2_SINGLE
}

/// Loads default Poseidon2 Multi zkey
#[cfg(not(target_arch = "wasm32"))]
pub fn default_zkey_poseidon2_multi() -> &'static Arc<Zkey> {
    &ARKZKEY_POSEIDON2_MULTI
}

// The following functions and structs are based on code from ark-zkey:
// https://github.com/zkmopro/ark-zkey/blob/main/src/lib.rs#L106

#[derive(Debug, Clone, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
struct SerializableProvingKey(ArkProvingKey<Curve>);

#[derive(Debug, Clone, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
struct SerializableConstraintMatrices<F: Field> {
    num_instance_variables: usize,
    num_witness_variables: usize,
    num_constraints: usize,
    a_num_non_zero: usize,
    b_num_non_zero: usize,
    c_num_non_zero: usize,
    a: SerializableMatrix<F>,
    b: SerializableMatrix<F>,
    c: SerializableMatrix<F>,
}

#[derive(Debug, Clone, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
struct SerializableMatrix<F: Field> {
    pub data: Vec<Vec<(F, usize)>>,
}

fn read_arkzkey_from_bytes_uncompressed(arkzkey_data: &[u8]) -> Result<Zkey, ZKeyReadError> {
    if arkzkey_data.is_empty() {
        return Err(ZKeyReadError::EmptyBytes);
    }

    let mut cursor = std::io::Cursor::new(arkzkey_data);

    let serialized_proving_key =
        SerializableProvingKey::deserialize_uncompressed_unchecked(&mut cursor)?;

    let serialized_constraint_matrices =
        SerializableConstraintMatrices::deserialize_uncompressed_unchecked(&mut cursor)?;

    let proving_key: ProvingKey = serialized_proving_key.0;
    let constraint_matrices: ConstraintMatrices<Fr> = ConstraintMatrices {
        num_instance_variables: serialized_constraint_matrices.num_instance_variables,
        num_witness_variables: serialized_constraint_matrices.num_witness_variables,
        num_constraints: serialized_constraint_matrices.num_constraints,
        a_num_non_zero: serialized_constraint_matrices.a_num_non_zero,
        b_num_non_zero: serialized_constraint_matrices.b_num_non_zero,
        c_num_non_zero: serialized_constraint_matrices.c_num_non_zero,
        a: serialized_constraint_matrices.a.data,
        b: serialized_constraint_matrices.b.data,
        c: serialized_constraint_matrices.c.data,
    };
    validate_zkey(&proving_key, &constraint_matrices)?;
    let zkey = (proving_key, constraint_matrices);

    Ok(zkey)
}

/// Checks that the proving key and the constraint matrices have the sizes of one circuit
fn validate_zkey(
    proving_key: &ProvingKey,
    matrices: &ConstraintMatrices<Fr>,
) -> Result<(), ZKeyReadError> {
    // The constant `1` is counted in both variable counts.
    let variable_count = matrices
        .num_instance_variables
        .checked_add(matrices.num_witness_variables)
        .and_then(|count| count.checked_sub(1))
        .ok_or(ZKeyReadError::InvalidStructure)?;
    let is_valid = matrices.num_instance_variables >= 1
        && proving_key.vk.gamma_abc_g1.len() == matrices.num_instance_variables
        && proving_key.a_query.len() == variable_count
        && proving_key.b_g1_query.len() == variable_count
        && proving_key.b_g2_query.len() == variable_count
        && proving_key
            .l_query
            .len()
            .checked_add(matrices.num_instance_variables)
            == Some(variable_count)
        && matrices.a.len() == matrices.num_constraints
        && matrices.b.len() == matrices.num_constraints
        && [&matrices.a, &matrices.b, &matrices.c]
            .iter()
            .all(|matrix| {
                matrix
                    .iter()
                    .flatten()
                    .all(|&(_, index)| index < variable_count)
            });
    if !is_valid {
        return Err(ZKeyReadError::InvalidStructure);
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_empty_zkey() {
        let err = zkey_from_raw(&[]).unwrap_err();
        assert!(matches!(err, ZKeyReadError::EmptyBytes));

        let err = read_arkzkey_from_bytes_uncompressed(&[]).unwrap_err();
        assert!(matches!(err, ZKeyReadError::EmptyBytes));
    }

    #[test]
    fn test_invalid_zkey_structure_rejected() {
        let (proving_key, matrices) = (**default_zkey_single()).clone();
        assert!(validate_zkey(&proving_key, &matrices).is_ok());

        // Matrix index outside the circuit variables fails
        let mut invalid_matrices = matrices.clone();
        invalid_matrices.a[0].push((Fr::from(1), proving_key.a_query.len()));
        assert!(matches!(
            validate_zkey(&proving_key, &invalid_matrices),
            Err(ZKeyReadError::InvalidStructure)
        ));

        // Constraint count different from the matrix rows fails
        let mut invalid_matrices = matrices.clone();
        invalid_matrices.num_constraints += 1;
        assert!(matches!(
            validate_zkey(&proving_key, &invalid_matrices),
            Err(ZKeyReadError::InvalidStructure)
        ));

        // Proving key sized for another circuit fails
        let mut invalid_proving_key = proving_key.clone();
        invalid_proving_key.vk.gamma_abc_g1.pop();
        assert!(matches!(
            validate_zkey(&invalid_proving_key, &matrices),
            Err(ZKeyReadError::InvalidStructure)
        ));
        let mut invalid_proving_key = proving_key.clone();
        invalid_proving_key.a_query.clear();
        assert!(matches!(
            validate_zkey(&invalid_proving_key, &matrices),
            Err(ZKeyReadError::InvalidStructure)
        ));

        // Variable counts whose sum overflows fail
        let mut invalid_matrices = matrices.clone();
        invalid_matrices.num_instance_variables = usize::MAX;
        assert!(matches!(
            validate_zkey(&proving_key, &invalid_matrices),
            Err(ZKeyReadError::InvalidStructure)
        ));

        // No instance variable fails
        let mut invalid_proving_key = proving_key.clone();
        let mut invalid_matrices = matrices.clone();
        let instance_count = matrices.num_instance_variables;
        invalid_matrices.num_instance_variables = 0;
        invalid_matrices.num_witness_variables += instance_count;
        invalid_proving_key.vk.gamma_abc_g1.clear();
        let point = invalid_proving_key.l_query[0];
        invalid_proving_key
            .l_query
            .extend(vec![point; instance_count]);
        assert!(matches!(
            validate_zkey(&invalid_proving_key, &invalid_matrices),
            Err(ZKeyReadError::InvalidStructure)
        ));
    }
}
