use ark_ec::{pairing::Pairing, CurveGroup, VariableBaseMSM};
use ark_ff::{PrimeField, Zero};
use ark_groth16::{
    r1cs_to_qap::{LibsnarkReduction, R1CSToQAP},
    Proof, ProvingKey,
};
use ark_poly::GeneralEvaluationDomain;
use ark_relations::r1cs::{
    ConstraintMatrices, ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisError,
    SynthesisMode,
};
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, Read, SerializationError, Valid, Validate,
};
use ark_std::{marker::PhantomData, ops::Mul, rand::RngCore, vec::Vec, UniformRand};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::protocol::deserialize_vec_with_mode;

/// A partial assignment (witness).
///
/// `None` means "unknown" or changing part of the witness, `Some` means fixed and can be
/// precomputed.
#[derive(Debug, Clone, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct PartialAssignment<F: PrimeField> {
    /// Assignment entries, ordered as (public inputs excluding 1) || (witness/aux)
    pub values: Vec<Option<F>>,
}

impl<F> PartialAssignment<F>
where
    F: PrimeField,
{
    /// Creates a new partial assignment.
    pub fn new(values: Vec<Option<F>>) -> Self {
        Self { values }
    }
}

/// Precomputed partial proof elements for a given `PartialAssignment`
///
/// Warning: this has no blinding yet, so sharing it can link the proofs of a member
///
/// `CanonicalDeserialize` is hand-written to cap the `mask` preallocation.
#[derive(Debug, Clone, PartialEq, CanonicalSerialize)]
pub struct PartialProof<E: Pairing> {
    /// For each entry in `PartialAssignment::values`.
    pub mask: Vec<bool>,
    /// partial_pi_a = \[alpha\]_1 + sum z_j*\[A_j\]_1
    pub partial_pi_a: E::G1,
    /// partial_rho = \[beta\]_1  + sum z_j*\[B_j\]_1
    pub partial_rho: E::G1,
    /// partial_pi_b = \[beta\]_2  + sum z_j*\[B_j\]_2
    pub partial_pi_b: E::G2,
    /// partial_pi_c =             sum z_j*\[K_j\]_1
    pub partial_pi_c: E::G1,
}

impl<E> Valid for PartialProof<E>
where
    E: Pairing,
{
    fn check(&self) -> Result<(), SerializationError> {
        self.mask.check()?;
        self.partial_pi_a.check()?;
        self.partial_rho.check()?;
        self.partial_pi_b.check()?;
        self.partial_pi_c.check()
    }
}

impl<E> CanonicalDeserialize for PartialProof<E>
where
    E: Pairing,
{
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        let mask = deserialize_vec_with_mode(&mut reader, compress, validate)?;
        let partial_pi_a = E::G1::deserialize_with_mode(&mut reader, compress, validate)?;
        let partial_rho = E::G1::deserialize_with_mode(&mut reader, compress, validate)?;
        let partial_pi_b = E::G2::deserialize_with_mode(&mut reader, compress, validate)?;
        let partial_pi_c = E::G1::deserialize_with_mode(&mut reader, compress, validate)?;
        Ok(Self {
            mask,
            partial_pi_a,
            partial_rho,
            partial_pi_b,
            partial_pi_c,
        })
    }
}

/// Wrapper API generating partial proofs for ark-Groth16.
pub struct Groth16Partial<E: Pairing, QAP: R1CSToQAP = LibsnarkReduction> {
    _p: PhantomData<(E, QAP)>,
}

impl<E, QAP> Groth16Partial<E, QAP>
where
    E: Pairing,
    QAP: R1CSToQAP,
{
    /// Precompute a partial proof from a partial assignment.
    pub fn prove_partial(
        pk: &ProvingKey<E>,
        partial_assignment: &PartialAssignment<E::ScalarField>,
    ) -> Result<PartialProof<E>, SynthesisError> {
        create_partial_proof_from_assignment(pk, partial_assignment)
    }

    /// Finish a proof using precomputed matrices and full assignment (public/instance || witness).
    #[allow(clippy::too_many_arguments)]
    pub fn finish_proof_with_matrices(
        pk: &ProvingKey<E>,
        partial: &PartialProof<E>,
        r: E::ScalarField,
        s: E::ScalarField,
        matrices: &ConstraintMatrices<E::ScalarField>,
        num_inputs: usize,
        num_constraints: usize,
        full_assignment_qap: &[E::ScalarField],
    ) -> Result<Proof<E>, SynthesisError> {
        finish_proof_with_reduction_and_matrices::<E, QAP>(
            pk,
            partial,
            r,
            s,
            matrices,
            num_inputs,
            num_constraints,
            full_assignment_qap,
        )
    }

    /// Finish a proof from a circuit and a partial proof, sampling blinding/randomness with `rng`.
    pub fn finish_proof<C: ConstraintSynthesizer<E::ScalarField>, R: RngCore>(
        pk: &ProvingKey<E>,
        circuit: C,
        rng: &mut R,
        partial: &PartialProof<E>,
    ) -> Result<Proof<E>, SynthesisError> {
        finish_proof::<E, QAP, C, R>(pk, circuit, rng, partial)
    }
}

/// MSM for a given list of points and scalars.
fn msm<G: CurveGroup>(points: &[G::Affine], scalars: &[G::ScalarField]) -> G {
    if points.is_empty() {
        return G::zero();
    }
    // Wiped on drop: a copy of the witness scalars
    let scalars_bigint =
        Zeroizing::new(scalars.iter().map(|s| s.into_bigint()).collect::<Vec<_>>());
    G::msm_bigint(points, &scalars_bigint)
}

/// Precompute MSMs for a given partial assignment (witnesses).
/// `partial_assignment` is ordered as (public inputs excluding 1) || (witness/aux).
fn create_partial_proof_from_assignment<E: Pairing>(
    pk: &ProvingKey<E>,
    partial_assignment: &PartialAssignment<E::ScalarField>,
) -> Result<PartialProof<E>, SynthesisError> {
    let num_inputs = pk.vk.gamma_abc_g1.len(); // this includes the "1" input
    let num_aux = pk.l_query.len();
    let expected_len = num_inputs + num_aux - 1;

    if partial_assignment.values.len() != expected_len {
        return Err(SynthesisError::MalformedVerifyingKey);
    }

    // create a boolean mask of whether each entry is known
    let mask = partial_assignment
        .values
        .iter()
        .map(|v| v.is_some())
        .collect::<Vec<_>>();

    let known_len = mask.iter().filter(|&&known| known).count();
    let mut a1_points = Vec::with_capacity(known_len);
    // these are the public input + known witnesses, wiped on drop
    let mut scalars = Zeroizing::new(Vec::with_capacity(known_len));
    let mut b1_points = Vec::with_capacity(known_len);
    let mut b2_points = Vec::with_capacity(known_len);

    for (i, val) in partial_assignment.values.iter().enumerate() {
        if let Some(s) = val {
            // query[0] is the "1" input, so we offset by 1.
            a1_points.push(pk.a_query[1 + i]);
            b1_points.push(pk.b_g1_query[1 + i]);
            b2_points.push(pk.b_g2_query[1 + i]);
            scalars.push(*s);
        }
    }

    let mut l_points = Vec::with_capacity(known_len);
    // these are the public inputs and known witnesses, wiped on drop
    let mut l_scalars = Zeroizing::new(Vec::with_capacity(known_len));
    let aux_start = num_inputs - 1; // skip the public input and "1"
    for (i, val) in partial_assignment.values.iter().enumerate().skip(aux_start) {
        if let Some(s) = val {
            l_points.push(pk.l_query[i - aux_start]);
            l_scalars.push(*s);
        }
    }

    // 4 MSMs
    let a_msm = msm::<E::G1>(&a1_points, &scalars);
    let b1_msm = msm::<E::G1>(&b1_points, &scalars);
    let b2_msm = msm::<E::G2>(&b2_points, &scalars);
    let l_msm = msm::<E::G1>(&l_points, &l_scalars);

    // partial_pi_a = [alpha]_1 + [A_0]_1 + sum(z_j * [A_j]_1) , where z_j = known witnesses
    let mut partial_pi_a = pk.vk.alpha_g1.into();
    partial_pi_a += &pk.a_query[0];
    partial_pi_a += &a_msm;
    // partial_rho = [beta]_1 + [B_0]_1 + sum(z_j * [B_j]1)
    let mut partial_rho = pk.beta_g1.into();
    partial_rho += &pk.b_g1_query[0];
    partial_rho += &b1_msm;
    // partial_pi_b = [beta]_2 + [B_0]_2 + sum(z_j * [B_j]_2)
    let mut partial_pi_b = pk.vk.beta_g2.into();
    partial_pi_b += &pk.b_g2_query[0];
    partial_pi_b += &b2_msm;

    Ok(PartialProof {
        mask,
        partial_pi_a,
        partial_rho,
        partial_pi_b,
        partial_pi_c: l_msm,
    })
}

/// Finish a partial proof once the full witness/assignment and QAP `h` are known.
fn finish_partial_proof_with_assignment<E: Pairing>(
    pk: &ProvingKey<E>,
    partial: &PartialProof<E>,
    full_assignment: &[E::ScalarField],
    h: &[E::ScalarField],
    r: E::ScalarField,
    s: E::ScalarField,
) -> Result<Proof<E>, SynthesisError> {
    let num_inputs = pk.vk.gamma_abc_g1.len(); // this includes the "1" input
    let num_aux = pk.l_query.len();
    let expected_len = num_inputs + num_aux - 1;

    if full_assignment.len() != expected_len {
        return Err(SynthesisError::MalformedVerifyingKey);
    }
    if partial.mask.len() != expected_len {
        return Err(SynthesisError::MalformedVerifyingKey);
    }

    let unknown_len = partial.mask.iter().filter(|&&known| !known).count();
    let mut a1_points = Vec::with_capacity(unknown_len);
    // these are the remaining witnesses, wiped on drop
    let mut scalars = Zeroizing::new(Vec::with_capacity(unknown_len));
    let mut b1_points = Vec::with_capacity(unknown_len);
    let mut b2_points = Vec::with_capacity(unknown_len);

    for (i, s_i) in full_assignment.iter().enumerate() {
        if !partial.mask[i] {
            a1_points.push(pk.a_query[1 + i]);
            b1_points.push(pk.b_g1_query[1 + i]);
            b2_points.push(pk.b_g2_query[1 + i]);
            scalars.push(*s_i);
        }
    }

    let aux_start = num_inputs - 1;
    let mut l_points = Vec::with_capacity(unknown_len);
    let mut l_scalars = Zeroizing::new(Vec::with_capacity(unknown_len));
    for (i, s_i) in full_assignment.iter().enumerate().skip(aux_start) {
        if !partial.mask[i] {
            l_points.push(pk.l_query[i - aux_start]);
            l_scalars.push(*s_i);
        }
    }

    // 4 MSMs
    let a_msm_rem = msm::<E::G1>(&a1_points, &scalars);
    let b1_msm_rem = msm::<E::G1>(&b1_points, &scalars);
    let b2_msm_rem = msm::<E::G2>(&b2_points, &scalars);
    let l_msm_rem = msm::<E::G1>(&l_points, &l_scalars);
    // random blinding r and s
    let r_g1 = pk.delta_g1.mul(r);
    let s_g1 = pk.delta_g1.mul(s);
    let s_g2 = pk.vk.delta_g2.mul(s);

    // g_a = partial_pi_a + remaining A MSM + r*delta_g1 (blinding)
    let mut g_a = partial.partial_pi_a + a_msm_rem;
    g_a += &r_g1;
    // g1_b = partial_rho + remaining B_g1 MSM + s*delta_g1
    // this is only when r != 0 , when r = 0 then no zk
    // this is to be consistent with ark-Groth16
    let g1_b = if !r.is_zero() {
        let mut acc = partial.partial_rho + b1_msm_rem;
        acc += &s_g1;
        acc
    } else {
        E::G1::zero()
    };
    // g2_b = partial_pi_b + remaining B_g2 MSM + s*delta_g2
    let mut g2_b = partial.partial_pi_b + b2_msm_rem;
    g2_b += &s_g2;
    // l_acc = partial_pi_c + remaining L MSM
    let l_acc = partial.partial_pi_c + l_msm_rem;
    // h_acc = MSM of quotient polynomial coefficients with h_query (the copy is wiped on drop)
    let h_assignment = Zeroizing::new(h.iter().map(|s_i| s_i.into_bigint()).collect::<Vec<_>>());
    let h_acc = E::G1::msm_bigint(&pk.h_query, &h_assignment);

    let r_s_delta_g1 = pk.delta_g1 * (r * s);
    let s_g_a = g_a * s;
    let r_g1_b = g1_b * r;

    // g_c = s*[A]_1 + r*[B]_1 - r*s*[delta]_1 + L + H
    let mut g_c = s_g_a;
    g_c += &r_g1_b;
    g_c -= &r_s_delta_g1;
    g_c += &l_acc;
    g_c += &h_acc;

    Ok(Proof {
        a: g_a.into_affine(),
        b: g2_b.into_affine(),
        c: g_c.into_affine(),
    })
}

/// Finish a proof using precomputed matrices and full assignment (public inputs || witness).
#[allow(clippy::too_many_arguments)]
fn finish_proof_with_reduction_and_matrices<E, QAP>(
    pk: &ProvingKey<E>,
    partial: &PartialProof<E>,
    r: E::ScalarField,
    s: E::ScalarField,
    matrices: &ConstraintMatrices<E::ScalarField>,
    num_inputs: usize,
    num_constraints: usize,
    full_assignment_qap: &[E::ScalarField],
) -> Result<Proof<E>, SynthesisError>
where
    E: Pairing,
    QAP: R1CSToQAP,
{
    // Wiped on drop: the quotient is computed from the witness
    let h = Zeroizing::new(QAP::witness_map_from_matrices::<
        E::ScalarField,
        GeneralEvaluationDomain<E::ScalarField>,
    >(
        matrices,
        num_inputs,
        num_constraints,
        full_assignment_qap,
    )?);

    // take (instance excluding "1" || witness)
    finish_partial_proof_with_assignment(pk, partial, &full_assignment_qap[1..], &h, r, s)
}

/// Finish a proof from a circuit and a partial proof, sampling blinding/randomness using `rng`.
/// This is a similar API to `prove(...)` in ark-groth16.
fn finish_proof<E, QAP, C, R>(
    pk: &ProvingKey<E>,
    circuit: C,
    rng: &mut R,
    partial: &PartialProof<E>,
) -> Result<Proof<E>, SynthesisError>
where
    E: Pairing,
    QAP: R1CSToQAP,
    C: ConstraintSynthesizer<E::ScalarField>,
    R: RngCore,
{
    let r = E::ScalarField::rand(rng);
    let s = E::ScalarField::rand(rng);

    let cs = ConstraintSystem::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Prove {
        construct_matrices: true,
    });

    circuit.generate_constraints(cs.clone())?;
    cs.finalize();

    debug_assert!(cs.is_satisfied()?);

    let h =
        QAP::witness_map::<E::ScalarField, GeneralEvaluationDomain<E::ScalarField>>(cs.clone())?;

    let prover = cs.borrow().ok_or(SynthesisError::MissingCS)?;
    let full_assignment = [
        prover.instance_assignment.as_slice()[1..].to_vec(),
        prover.witness_assignment.as_slice().to_vec(),
    ]
    .concat();

    finish_partial_proof_with_assignment(pk, partial, &full_assignment, &h, r, s)
}
