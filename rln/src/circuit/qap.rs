// This module is based on the code by arkworks. Its preimage can be found here:
// https://github.com/arkworks-rs/circom-compat/blob/3c95ed98e23a408b4d99a53e483a9bba39685a4e/src/circom/qap.rs

use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{evaluate_constraint, LibsnarkReduction, R1CSToQAP};
use ark_poly::EvaluationDomain;
use ark_relations::r1cs::{ConstraintMatrices, ConstraintSystemRef, SynthesisError};
use ark_std::{cfg_into_iter, cfg_iter, cfg_iter_mut, vec};
#[cfg(feature = "parallel")]
use rayon::iter::{
    IndexedParallelIterator, IntoParallelIterator, IntoParallelRefIterator,
    IntoParallelRefMutIterator, ParallelIterator,
};
use zeroize::Zeroizing;

/// Implements the witness map used by snarkjs. The arkworks witness map calculates the
/// coefficients of H through computing (AB-C)/Z in the evaluation domain and going back to the
/// coefficients domain. snarkjs instead precomputes the Lagrange form of the powers of tau bases
/// in a domain twice as large and the witness map is computed as the odd coefficients of (AB-C)
/// in that domain. This serves as HZ when computing the C proof element.
pub(crate) struct CircomReduction;

impl R1CSToQAP for CircomReduction {
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        cs: ConstraintSystemRef<F>,
        t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        LibsnarkReduction::instance_map_with_evaluation::<F, D>(cs, t)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let zero = F::zero();
        let domain =
            D::new(num_constraints + num_inputs).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let domain_size = domain.size();

        // Wiped on drop: these hold values computed from the witness
        let mut a = Zeroizing::new(vec![zero; domain_size]);
        let mut b = Zeroizing::new(vec![zero; domain_size]);

        #[allow(unexpected_cfgs)]
        cfg_iter_mut!(a[..num_constraints])
            .zip(cfg_iter_mut!(b[..num_constraints]))
            .zip(cfg_iter!(&matrices.a))
            .zip(cfg_iter!(&matrices.b))
            .for_each(|(((a, b), at_i), bt_i)| {
                *a = evaluate_constraint(at_i, full_assignment);
                *b = evaluate_constraint(bt_i, full_assignment);
            });

        {
            let start = num_constraints;
            let end = start + num_inputs;
            a[start..end].clone_from_slice(&full_assignment[..num_inputs]);
        }

        let mut c = Zeroizing::new(vec![zero; domain_size]);
        #[allow(unexpected_cfgs)]
        cfg_iter_mut!(c[..num_constraints])
            .zip(cfg_iter!(a))
            .zip(cfg_iter!(b))
            .for_each(|((c_i, &a), &b)| {
                *c_i = a * b;
            });

        domain.ifft_in_place(&mut a);
        domain.ifft_in_place(&mut b);

        let root_of_unity = {
            let domain_size_double = 2 * domain_size;
            let domain_double =
                D::new(domain_size_double).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
            domain_double.element(1)
        };
        D::distribute_powers_and_mul_by_const(&mut a, root_of_unity, F::one());
        D::distribute_powers_and_mul_by_const(&mut b, root_of_unity, F::one());

        domain.fft_in_place(&mut a);
        domain.fft_in_place(&mut b);

        let mut ab = domain.mul_polynomials_in_evaluation_domain(&a, &b);
        drop(a);
        drop(b);

        domain.ifft_in_place(&mut c);
        D::distribute_powers_and_mul_by_const(&mut c, root_of_unity, F::one());
        domain.fft_in_place(&mut c);

        #[allow(unexpected_cfgs)]
        cfg_iter_mut!(ab)
            .zip(cfg_iter!(c))
            .for_each(|(ab_i, c_i)| *ab_i -= c_i);

        Ok(ab)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        max_power: usize,
        t: F,
        _: F,
        delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        // the usual H query has domain-1 powers. Z has domain powers. So HZ has 2*domain-1 powers.
        #[allow(unexpected_cfgs)]
        let mut scalars = cfg_into_iter!(0..2 * max_power + 1)
            .map(|i| delta_inverse * t.pow([i as u64]))
            .collect::<Vec<_>>();
        let domain_size = scalars.len();
        let domain = D::new(domain_size).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        // Generate the lagrange coefficients
        domain.ifft_in_place(&mut scalars);
        #[allow(unexpected_cfgs)]
        Ok(cfg_into_iter!(scalars).skip(1).step_by(2).collect())
    }
}

#[cfg(test)]
mod test {
    use ark_ff::{One, Zero};
    use ark_poly::GeneralEvaluationDomain;
    use ark_relations::r1cs::ConstraintMatrices;

    use super::*;
    use crate::circuit::Fr;

    #[test]
    fn test_witness_map_from_matrices() {
        let matrices = ConstraintMatrices::<Fr> {
            num_instance_variables: 1,
            num_witness_variables: 1,
            num_constraints: 1,
            a_num_non_zero: 1,
            b_num_non_zero: 1,
            c_num_non_zero: 0,
            a: vec![vec![(Fr::one(), 0)]],
            b: vec![vec![(Fr::one(), 1)]],
            c: vec![vec![]],
        };

        let full_assignment = vec![Fr::one(), Fr::from(3u64)];
        let res = CircomReduction::witness_map_from_matrices::<Fr, GeneralEvaluationDomain<Fr>>(
            &matrices,
            1,
            1,
            &full_assignment,
        )
        .unwrap();

        assert_eq!(res.len(), 2);
        assert!(res.iter().all(|v| v.is_zero()));
    }

    #[test]
    fn test_h_query_scalars_length() {
        let max_power = 2usize;
        let domain = GeneralEvaluationDomain::<Fr>::new(2 * max_power + 1).unwrap();
        let res = CircomReduction::h_query_scalars::<Fr, GeneralEvaluationDomain<Fr>>(
            2,
            Fr::from(5u64),
            Fr::from(1u64),
            Fr::from(3u64),
        )
        .unwrap();

        assert_eq!(res.len(), domain.size() / 2);
    }
}
