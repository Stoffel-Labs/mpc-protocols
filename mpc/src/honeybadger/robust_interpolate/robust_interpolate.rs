use super::kernel::{self, KernelError};
use crate::common::{
    share::{shamir::NonRobustShare, sharing_polynomial, ShareError},
    SecretSharingScheme, ShamirShare,
};
use ark_ff::FftField;
use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial, EvaluationDomain};
use ark_std::rand::Rng;
use std::marker::PhantomData;

use super::*;
#[derive(Clone, Debug, PartialEq)]
pub struct Robust;
pub type RobustShare<T> = ShamirShare<T, 1, Robust>;

impl<F: FftField> RobustShare<F> {
    pub fn new(share: F, id: usize, degree: usize) -> Self {
        ShamirShare {
            share: [share],
            id,
            degree,
            _sharetype: PhantomData,
        }
    }
}
impl<F: FftField> From<NonRobustShare<F>> for RobustShare<F> {
    fn from(non_robust: NonRobustShare<F>) -> Self {
        RobustShare {
            share: non_robust.share,
            id: non_robust.id,
            degree: non_robust.degree,
            _sharetype: PhantomData,
        }
    }
}

/// The `n` evaluation points, in party order.
fn domain_points<F: FftField>(n: usize) -> Result<Vec<F>, InterpolateError> {
    let domain = crate::common::get_or_create_evaluation_domain::<F>(n)
        .ok_or(InterpolateError::NoSuitableDomain(n))?;
    Ok(domain.elements().take(n).collect())
}

/// The error for a kernel failure, with the message the caller has always seen. `batch`
/// selects the wording of `batch_recover_secret` over that of `recover_secret`.
fn kernel_error(
    e: KernelError,
    n: usize,
    degree: usize,
    t: usize,
    batch: bool,
) -> InterpolateError {
    use InterpolateError::{DecodingError, InvalidInput, PolynomialOperationError};
    match e {
        KernelError::TooFewParties => InvalidInput(format!(
            "n ({}) must be >= 3t + 1 ({}) for Byzantine fault tolerance",
            n,
            3 * t + 1
        )),
        KernelError::NoShares if batch => InvalidInput("No evaluations provided".to_string()),
        KernelError::NoShares => InvalidInput("Share slice is empty".to_string()),
        KernelError::EmptyBatch => InvalidInput("Empty batch".to_string()),
        KernelError::InconsistentWidths => InvalidInput("Inconsistent batch widths".to_string()),
        KernelError::DegreeMismatch => InterpolateError::ShareError(ShareError::DegreeMismatch),
        KernelError::DuplicateId if batch => InvalidInput("Duplicate sender id".to_string()),
        KernelError::DuplicateId => InvalidInput("Duplicate share Ids".to_string()),
        KernelError::IdOutOfRange(id) if batch => {
            InvalidInput(format!("Sender id {} out of range (n = {})", id, n))
        }
        KernelError::IdOutOfRange(id) => InvalidInput(format!(
            "Share id {} is out of range: expected 0 <= id < n (n = {})",
            id, n
        )),
        KernelError::TooFewShares(given) if batch => InvalidInput(format!(
            "Not enough evaluations ({}) for degree {} and t {} (need {})",
            given,
            degree,
            t,
            degree + t + 1
        )),
        KernelError::TooFewShares(given) => InvalidInput(format!(
            "Not enough shares provided ({}) to attempt decoding for t={}. At least {} shares are required.",
            given,
            t,
            degree + t + 1
        )),
        KernelError::Malformed => InvalidInput("Malformed input to the decoder".to_string()),
        KernelError::ZeroDenominator => PolynomialOperationError(
            "Denominator evaluated to zero during interpolation basis calculation".into(),
        ),
        KernelError::DivisionFailed => PolynomialOperationError("Division failed".to_string()),
        KernelError::NotDivisible => {
            PolynomialOperationError("A(x) not perfectly divisible by (x - x_i)".into())
        }
        KernelError::TooFewMatches => {
            DecodingError("Not enough shares matched the interpolated polynomial".into())
        }
        KernelError::GaoFailed => {
            DecodingError("Failed to recover message polynomial from g(x)/v(x)".into())
        }
        KernelError::DecodingFailed => {
            DecodingError("Online Error Correction failed to find a valid polynomial".into())
        }
        KernelError::WidthExceeded(count) => InvalidInput(format!(
            "recovered polynomial has {} coefficients, exceeding the declared width {}",
            count,
            degree + 1
        )),
    }
}

impl<F: FftField> SecretSharingScheme<F> for RobustShare<F> {
    type SecretType = F;
    type Error = InterpolateError;
    /// Generates `n` secret shares for a `value` using a degree `t` polynomial,
    /// such that `f(0) = value`. Any `t + 1` shares can reconstruct the secret.
    ///
    /// Shares are evaluations of `f(x)` on an FFT domain.
    ///
    /// # Errors
    /// - `InterpolateError::InvalidInput` if `n` is not greater than `t`.
    /// - `InterpolateError::NoSuitableDomain` if a suitable FFT evaluation domain of size `n` isn't found.
    fn compute_shares(
        secret: Self::SecretType,
        n: usize,
        degree: usize,
        _ids: Option<&[usize]>,
        rng: &mut impl Rng,
    ) -> Result<Vec<RobustShare<F>>, InterpolateError> {
        if n <= degree {
            return Err(InterpolateError::InvalidInput(format!(
                "Number of shares ({}) must be greater than threshold ({})",
                n, degree
            )));
        }
        let domain = crate::common::get_or_create_evaluation_domain::<F>(n)
            .ok_or_else(|| InterpolateError::NoSuitableDomain(n))?;

        let poly = sharing_polynomial(secret, degree, rng);
        // Evaluate the polynomial over the domain
        let evals = domain.fft(&poly);

        // Create shares from evaluations
        let shares: Vec<RobustShare<F>> = evals
            .iter()
            .take(n)
            .enumerate()
            .map(|(i, &eval)| RobustShare::new(eval, i, degree))
            .collect();

        Ok(shares)
    }

    /// Full robust interpolation combining optimistic decoding and error correction
    /// (`kernel::recover_secret`).
    ///
    /// # Arguments
    /// * `n` - total number of shares
    /// * `t` - maximum number of errors
    /// * `shares` - shares of one polynomial, unordered
    ///
    /// # Returns
    /// * `Ok((poly, poly(0)))` if decoding succeeds, or `Err(InterpolateError)` otherwise
    fn recover_secret(
        shares: &[Self],
        n: usize,
        t: usize,
    ) -> Result<(Vec<Self::SecretType>, Self::SecretType), InterpolateError> {
        let ids: Vec<usize> = shares.iter().map(|s| s.id).collect();
        let degrees: Vec<usize> = shares.iter().map(|s| s.degree).collect();
        let vals: Vec<F> = shares.iter().map(|s| s.share[0]).collect();
        let mut order: Vec<usize> = (0..shares.len()).collect();
        order.sort_by_key(|&j| ids[j]);
        let degree = degrees.first().copied().unwrap_or(0);

        // Checked before fetching the points, which cost O(n). The kernel fetches g0 itself,
        // only if error correction runs.
        kernel::check_shares(&ids, &degrees, &order, n, t)
            .map_err(|e| kernel_error(e, n, degree, t, false))?;
        let pts = domain_points::<F>(n)?;
        kernel::recover_secret::<F, DensePolynomial<F>>(&ids, &degrees, &vals, &order, &pts, t)
            .map_err(|e| kernel_error(e, n, degree, t, false))
    }
}

/// Batched analogue of [`SecretSharingScheme::recover_secret`] for the `(sender_id, values)`
/// representation used by batch reconstruction (`kernel::batch_recover_secret`).
///
/// `evals_by_sender[i]` is `(sender_id, values)` where `values[c]` is that sender's evaluation of
/// the `c`-th independent degree-`degree` polynomial. All inner vectors must have the same length
/// (`batch_len` = number of chunks). Returns one coefficient vector (length `degree + 1`) per chunk.
///
/// The Lagrange interpolation basis depends only on the evaluation points (the sender ids), which
/// are identical across chunks, so it is built **once** and applied to every chunk as a linear
/// combination. Each chunk is still verified against all `degree + t + 1` evaluations; any chunk
/// failing the optimistic check falls back to the full robust (OEC/Gao) path for that chunk
/// alone, passing every evaluation so OEC can use the extras. This preserves the exact `t`-fault
/// tolerance of `recover_secret`.
pub fn batch_recover_secret<F: FftField>(
    evals_by_sender: &[(usize, Vec<F>)],
    n: usize,
    degree: usize,
    t: usize,
) -> Result<Vec<Vec<F>>, InterpolateError> {
    // Callers accumulate evaluations in arrival order.
    let mut order: Vec<usize> = (0..evals_by_sender.len()).collect();
    order.sort_by_key(|&j| evals_by_sender[j].0);

    // Checked before fetching the points, which cost O(n). The kernel fetches g0 itself, only
    // if a chunk needs error correction.
    kernel::check_batch(evals_by_sender, &order, n, degree, t)
        .map_err(|e| kernel_error(e, n, degree, t, true))?;
    let pts = domain_points::<F>(n)?;
    kernel::batch_recover_secret::<F, DensePolynomial<F>>(evals_by_sender, &order, &pts, degree, t)
        .map_err(|e| kernel_error(e, n, degree, t, true))
}

pub fn compute_g0_from_domain<F: FftField>(n: usize) -> DensePolynomial<F> {
    // g0(x) = ∏_{i<n} (x - domain.element(i)) is a pure deterministic function of (F, n), so it is
    // memoized. It is rebuilt from scratch on every OEC/Gao call otherwise (O(n^2)), which made the
    // corruption/robustness path 44–175× slower than the optimistic path.
    if let Some(cached) = crate::common::get_cached_g0_polynomial::<F>(n) {
        return cached;
    }

    // Create an FFT-compatible evaluation domain of size n
    let domain = crate::common::get_or_create_evaluation_domain::<F>(n)
        .expect("Domain of size n must exist over the field");

    // Extract evaluation points: ω^0, ω^1, ..., ω^{n-1}
    let evaluation_points: Vec<F> = domain.elements().collect();

    // Compute g₀(x) = ∏ (x - aᵢ) for aᵢ in evaluation_points
    let mut g0 = DensePolynomial::from_coefficients_slice(&[F::one()]); // g0 = 1

    for ai in evaluation_points.iter().take(n) {
        let factor = DensePolynomial::from_coefficients_slice(&[-*ai, F::one()]); // (x - ai)
        g0 = &g0 * &factor;
    }

    crate::common::store_g0_polynomial(n, g0.clone());
    g0
}

/// The kernel functions under their previous names and signatures, for the tests below.
#[cfg(test)]
fn poly_derivative<F: FftField>(poly: &DensePolynomial<F>) -> DensePolynomial<F> {
    kernel::poly_derivative(poly)
}

#[cfg(test)]
fn robust_interpolate_fnt<F: FftField>(
    t: usize,
    n: usize,
    shares: &[RobustShare<F>],
) -> Result<DensePolynomial<F>, InterpolateError> {
    let degree = shares[0].degree;
    let pts = domain_points::<F>(n)?;
    let ids: Vec<usize> = shares.iter().map(|s| s.id).collect();
    let vals: Vec<F> = shares.iter().map(|s| s.share[0]).collect();
    kernel::robust_interpolate_fnt(&pts, &ids, &vals, degree, t)
        .map_err(|e| kernel_error(e, n, degree, t, false))
}

#[cfg(test)]
fn gao_rs_decode<F: FftField>(
    received: &[F],
    k: usize,
    n: usize,
    erasure_positions: &[usize],
) -> Result<Vec<F>, InterpolateError> {
    let pts = domain_points::<F>(n)?;
    let mut erased = vec![false; n];
    for &i in erasure_positions {
        erased[i] = true;
    }
    kernel::gao_rs_decode(&pts, received, &erased, k, &compute_g0_from_domain::<F>(n))
        .map(|poly: DensePolynomial<F>| poly.coeffs)
        .map_err(|e| kernel_error(e, n, k.saturating_sub(1), 0, false))
}

#[cfg(test)]
fn oec_decode<F: FftField>(
    n: usize,
    t: usize,
    shares: Vec<RobustShare<F>>,
) -> Result<(DensePolynomial<F>, F), InterpolateError> {
    use ark_poly::Polynomial;
    let degree = shares[0].degree;
    let pts = domain_points::<F>(n)?;
    let ids: Vec<usize> = shares.iter().map(|s| s.id).collect();
    let vals: Vec<F> = shares.iter().map(|s| s.share[0]).collect();
    kernel::oec_decode(&pts, &ids, &vals, degree, t)
        .map(|poly: DensePolynomial<F>| {
            let at_zero = poly.evaluate(&F::zero());
            (poly, at_zero)
        })
        .map_err(|e| kernel_error(e, n, degree, t, false))
}
#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Fr;
    use ark_ff::Zero;
    use ark_poly::{GeneralEvaluationDomain, Polynomial};
    use ark_std::test_rng;

    /// Pins the share counts the reveal handlers' retry logic is built on: with one corrupted
    /// share, `oec_decode` can correct nothing at the `2t+1` quorum (it needs `degree+t+2`
    /// before it even attempts a repair) and only succeeds once the next share arrives. This is
    /// why a decode failure at the quorum is a wait condition rather than an abort.
    #[test]
    fn oec_cannot_correct_at_the_reveal_quorum() {
        let (n, t) = (5, 1);
        let mut rng = test_rng();
        let secret = Fr::from(42u64);
        let shares = RobustShare::compute_shares(secret, n, t, None, &mut rng).unwrap();

        let mut corrupted = shares.clone();
        corrupted[1].share[0] += Fr::from(1u64);

        // 2t+1 = 3 shares, one bad: degree+t+1+r = 4 > 3, so OEC never attempts a repair.
        let at_quorum = RobustShare::recover_secret(&corrupted[..2 * t + 1], n, t);
        assert!(
            matches!(at_quorum, Err(InterpolateError::DecodingError(_))),
            "expected DecodingError at the quorum, got {at_quorum:?}"
        );

        // One more share reaches degree+t+2 = 4 and the bad one gets corrected.
        let (_, recovered) =
            RobustShare::recover_secret(&corrupted[..2 * t + 2], n, t).expect("correctable");
        assert_eq!(recovered, secret);
    }

    #[test]
    fn test_poly_derivative() {
        let coeffs = vec![Fr::from(3), Fr::from(2), Fr::from(1)]; // 3 + 2x + x^2
        let poly = DensePolynomial::from_coefficients_vec(coeffs);
        let deriv = poly_derivative(&poly);

        let expected = DensePolynomial::from_coefficients_vec(vec![Fr::from(2), Fr::from(2)]); // 2 + 2x
        assert_eq!(deriv, expected);
    }
    #[test]
    fn test_robust_interpolate_fnt_optimistic_case() {
        use ark_bls12_381::Fr;
        use ark_poly::univariate::DensePolynomial;

        let n = 16;
        let t = 2; // max error and degree tolerated

        let domain = GeneralEvaluationDomain::<Fr>::new(n).unwrap();

        // Polynomial degree ≤ t (2), e.g., f(x) = 7 + 3x + 5x^2
        let coeffs = vec![Fr::from(7u32), Fr::from(3u32), Fr::from(5u32)];
        let poly = DensePolynomial::from_coefficients_vec(coeffs);

        // Evaluate over domain
        let shares: Vec<RobustShare<Fr>> = (0..n)
            .map(|i| {
                let x = domain.element(i);
                let y = poly.evaluate(&x);
                RobustShare::new(y, i, t)
            })
            .collect();

        // Use 2t + 1 shares for interpolation, here 5 shares
        let used_shares = shares[..(2 * t + 1)].to_vec();

        let result = robust_interpolate_fnt(t, n, &used_shares);
        assert!(result.is_ok(), "Optimistic interpolation failed");

        let recovered = result.unwrap();

        assert_eq!(recovered.coeffs.len(), poly.coeffs.len());
        for (a, b) in recovered.coeffs.iter().zip(poly.coeffs.iter()) {
            assert_eq!(a, b, "Mismatch in optimistic recovery");
        }
    }

    #[test]
    fn test_reed_solomon_erasure() {
        let mut rng = test_rng();
        let t = 2;
        let n = 8;

        let secret = Fr::from(42u32);
        let ids: Vec<usize> = (0..n).collect();
        let shares = RobustShare::compute_shares(secret, n, t, Some(&ids), &mut rng).unwrap();

        // === Case 1: Erasure-only decoding ===
        let mut erased: Vec<Fr> = shares.iter().map(|a| a.share[0]).collect();
        let erasures = vec![1, 2];
        for &i in &erasures {
            erased[i] = Fr::zero();
        }
        let decoded_erasure = gao_rs_decode(&erased, t + 1, n, &erasures);
        let recovered_secret = decoded_erasure.unwrap()[0];
        assert_eq!(
            recovered_secret, secret,
            "Failed to decode with known erasures"
        );
    }
    #[test]
    fn test_reed_solomon_error() {
        let mut rng = test_rng();
        let t = 2;
        let n = 10;
        let secret = Fr::from(42u32);
        let shares = RobustShare::compute_shares(secret, n, t, None, &mut rng).unwrap();

        // === Case 2: Error-only decoding ===
        let mut corrupted: Vec<Fr> = shares.iter().map(|a| a.share[0]).collect();
        corrupted[2] += Fr::from(5u64);
        corrupted[4] += Fr::from(3u64);

        // No erasure information provided
        let decoded = gao_rs_decode(&corrupted, t + 1, n, &[]);

        let recovered_secret = decoded.unwrap()[0];
        assert_eq!(
            recovered_secret, secret,
            "Failed to decode with known erasures"
        );
    }
    #[test]
    fn test_reed_solomon_error_all_triples() {
        use itertools::Itertools;

        let mut rng = test_rng();
        let t = 3;
        let n = 10;
        let secret = Fr::from(42u32);
        let shares = RobustShare::compute_shares(secret, n, t, None, &mut rng).unwrap();

        // Go through all possible combinations of 2 distinct indices
        for triple in (0..n).combinations(3) {
            let mut corrupted: Vec<Fr> = shares.iter().map(|a| a.share[0]).collect();

            // Apply different corruptions to the two indices
            corrupted[triple[0]] += Fr::from(5u64);
            corrupted[triple[1]] += Fr::from(3u64);
            corrupted[triple[2]] += Fr::from(3u64);

            // No erasure information provided
            let decoded = gao_rs_decode(&corrupted, t + 1, n, &[]).unwrap();

            let recovered_secret = decoded[0];
            assert_eq!(
                recovered_secret, secret,
                "Failed to decode when corrupting indices {:?}",
                triple
            );
        }
    }
    #[test]
    fn test_oec_protocol() {
        use ark_bls12_381::Fr;
        use ark_std::test_rng;

        let mut rng = test_rng();
        let t = 2;
        let n = 10;

        // Step 1: Create random message and encode it
        let secret = Fr::from(42u32);
        let ids: Vec<usize> = (0..n).collect();
        let mut shares = RobustShare::compute_shares(secret, n, t, Some(&ids), &mut rng).unwrap();

        // Step 3: Corrupt up to t shares
        shares[0].share[0] += Fr::from(999u64);
        shares[5].share[0] += Fr::from(999u64);

        // Step 4: Attempt OEC decode
        let result = oec_decode(n, t, shares.clone());

        assert!(
            result.is_ok(),
            "Decoding failed despite sufficient honest shares"
        );

        let (_, recovered_zero) = result.unwrap();

        assert_eq!(
            recovered_zero, secret,
            "Recovered polynomial does not match the original"
        );
    }
    #[test]
    fn test_robust_interpolate_full() {
        use ark_bls12_381::Fr;
        use ark_std::test_rng;

        let mut rng = test_rng();
        let t = 3;
        let n = 10;

        // Generate random message and encode it
        let secret = Fr::from(42u32);
        let ids: Vec<usize> = (0..n).collect();
        let mut shares = RobustShare::compute_shares(secret, n, t, Some(&ids), &mut rng).unwrap();

        // Corrupt up to t shares
        let corruption_indices = [1, 4];
        for &i in &corruption_indices {
            shares[i] = (shares[i].clone()
                + RobustShare {
                    share: [Fr::from(7u64)],
                    id: i,
                    degree: t,
                    _sharetype: PhantomData,
                })
            .unwrap();
        }
        // Attempt robust interpolation
        let result = RobustShare::recover_secret(&shares, n, t);
        assert!(
            result.is_ok(),
            "robust_interpolate failed despite valid parameters"
        );

        let (_, val_at_zero) = result.unwrap();

        assert_eq!(val_at_zero, secret, "Evaluation at zero incorrect");
    }
    #[test]
    fn test_robust_interpolate_all_corruption_combinations() {
        use ark_bls12_381::Fr;
        use ark_std::test_rng;
        use itertools::Itertools;

        let mut rng = test_rng();
        let t = 2;
        let n = 7;

        let secret = Fr::from(42u32);

        let base_shares = RobustShare::compute_shares(secret, n, t, None, &mut rng).unwrap();

        // Generate all corruption combinations of size 1..=t
        for k in 1..=t {
            for corruption_indices in (0..n).combinations(k) {
                // Clone base shares to avoid compounding corruption
                let mut shares = base_shares.clone();

                // Apply corruption
                for &i in &corruption_indices {
                    shares[i].share[0] += Fr::from(999u64); // Ensure significant corruption
                }

                // Run recovery
                let result = RobustShare::recover_secret(&shares, n, t);

                // Debug: show the corrupted indices
                if result.is_err() {
                    eprintln!("Failed for corrupted indices: {:?}", corruption_indices);
                }

                // Assert: should always succeed up to t corruptions
                assert!(
                    result.is_ok(),
                    "Decoding failed for corrupted indices: {:?}",
                    corruption_indices
                );

                // Check recovered secret
                let (_, val_at_zero) = result.unwrap();
                assert_eq!(
                    val_at_zero, secret,
                    "Incorrect recovery at zero for {:?}",
                    corruption_indices
                );
            }
        }
    }

    /// `batch_recover_secret` must reproduce per-chunk `recover_secret` exactly on the honest path,
    /// for any arrival order of the sender evaluations.
    #[test]
    fn test_batch_recover_secret_matches_per_chunk() {
        use ark_bls12_381::Fr;
        use ark_poly::EvaluationDomain;

        let mut rng = test_rng();
        let n = 10;
        let t = 3;
        let degree = t;
        let batch_len = 16; // chunks

        let polys: Vec<DensePolynomial<Fr>> = (0..batch_len)
            .map(|_| DensePolynomial::<Fr>::rand(degree, &mut rng))
            .collect();
        let domain = GeneralEvaluationDomain::<Fr>::new(n).unwrap();

        // Build per-sender evaluation vectors (one value per chunk). Reverse the order so the
        // function must sort internally, mirroring real arrival order.
        let mut evals_by_sender: Vec<(usize, Vec<Fr>)> = (0..n)
            .map(|id| {
                let x = domain.element(id);
                (id, polys.iter().map(|p| p.evaluate(&x)).collect())
            })
            .collect();
        evals_by_sender.reverse();

        let batched = batch_recover_secret(&evals_by_sender, n, degree, t).unwrap();
        assert_eq!(batched.len(), batch_len);

        for c in 0..batch_len {
            // Compare against a per-chunk recover_secret (the pre-batch behavior).
            let shares: Vec<RobustShare<Fr>> = evals_by_sender
                .iter()
                .map(|(id, vals)| RobustShare::new(vals[c], *id, degree))
                .collect();
            let (mut per_chunk, _) = RobustShare::recover_secret(&shares, n, t).unwrap();
            per_chunk.resize(degree + 1, Fr::zero());
            assert_eq!(
                batched[c], per_chunk,
                "chunk {c} differs from recover_secret"
            );
            // Constant term equals the original secret.
            assert_eq!(
                batched[c][0], polys[c].coeffs[0],
                "chunk {c} secret mismatch"
            );
        }
    }

    /// With up to `t` corrupted senders (across all chunks), the optimistic verify fails and the
    /// per-chunk OEC fallback must still recover the correct secrets.
    #[test]
    fn test_batch_recover_secret_with_corruption() {
        use ark_bls12_381::Fr;
        use ark_poly::EvaluationDomain;

        let mut rng = test_rng();
        let n = 10;
        let t = 3;
        let degree = t;
        let batch_len = 8;

        let polys: Vec<DensePolynomial<Fr>> = (0..batch_len)
            .map(|_| DensePolynomial::<Fr>::rand(degree, &mut rng))
            .collect();
        let domain = GeneralEvaluationDomain::<Fr>::new(n).unwrap();
        let mut evals_by_sender: Vec<(usize, Vec<Fr>)> = (0..n)
            .map(|id| {
                let x = domain.element(id);
                (id, polys.iter().map(|p| p.evaluate(&x)).collect())
            })
            .collect();

        // Corrupt the first `t` senders, with a distinct error per chunk.
        for bad in 0..t {
            for c in 0..batch_len {
                evals_by_sender[bad].1[c] += Fr::from((c as u64 + 1) * 7 + bad as u64);
            }
        }

        let batched = batch_recover_secret(&evals_by_sender, n, degree, t).unwrap();
        for c in 0..batch_len {
            assert_eq!(
                batched[c][0], polys[c].coeffs[0],
                "corrupted chunk {c} secret mismatch"
            );
        }
    }

    /// Evaluations of `chunks` (each a coefficient vector of the chunk's secrets) at every
    /// sender point, optionally corrupting sender 0 in every chunk to force the OEC fallback.
    fn chunk_evals(chunks: &[Vec<Fr>], n: usize, corrupt: bool) -> Vec<(usize, Vec<Fr>)> {
        use ark_poly::EvaluationDomain;
        let domain = crate::common::get_or_create_evaluation_domain::<Fr>(n).unwrap();
        let mut evals: Vec<(usize, Vec<Fr>)> = (0..n)
            .map(|id| {
                let x = domain.element(id);
                let vals = chunks
                    .iter()
                    .map(|c| DensePolynomial::from_coefficients_vec(c.clone()).evaluate(&x))
                    .collect();
                (id, vals)
            })
            .collect();
        if corrupt {
            for c in 0..chunks.len() {
                evals[0].1[c] += Fr::from(99_u64);
            }
        }
        evals
    }

    /// Every chunk must come back exactly `degree + 1` wide even when the OEC fallback runs,
    /// because `recover_secret` returns *normalized* coefficients and ark-poly drops trailing
    /// zeros. Without the resize, a chunk whose top secret is zero comes back short, and the
    /// flattened batch shifts every value after it into the wrong position.
    #[test]
    fn test_batch_recover_secret_pads_zero_terminated_chunks() {
        let (n, t, degree) = (4_usize, 1_usize, 1_usize);
        let a = Fr::from(7_u64);
        let (b, c) = (Fr::from(11_u64), Fr::from(13_u64));

        // Trailing zero: secrets [7, 0] would normalize to a single coefficient.
        let chunks = vec![vec![a, Fr::zero()]];
        let decoded = batch_recover_secret(&chunk_evals(&chunks, n, true), n, degree, t).unwrap();
        assert_eq!(decoded, vec![vec![a, Fr::zero()]]);

        // All-zero: would normalize to an empty vector and panic any `coeffs[0]` consumer.
        let chunks = vec![vec![Fr::zero(), Fr::zero()]];
        let decoded = batch_recover_secret(&chunk_evals(&chunks, n, true), n, degree, t).unwrap();
        assert_eq!(decoded, vec![vec![Fr::zero(), Fr::zero()]]);

        // A short chunk ahead of a full one: the alignment case. Flattening must keep the
        // fixed `degree + 1` stride, so `b` and `c` stay in chunk 1.
        let chunks = vec![vec![a, Fr::zero()], vec![b, c]];
        let decoded = batch_recover_secret(&chunk_evals(&chunks, n, true), n, degree, t).unwrap();
        let flat: Vec<Fr> = decoded.into_iter().flatten().collect();
        assert_eq!(flat, vec![a, Fr::zero(), b, c]);

        // The honest (optimistic) path must agree with the fallback on the same secrets.
        let decoded = batch_recover_secret(&chunk_evals(&chunks, n, false), n, degree, t).unwrap();
        let flat: Vec<Fr> = decoded.into_iter().flatten().collect();
        assert_eq!(flat, vec![a, Fr::zero(), b, c]);
    }

    /// The fallback needs `degree + t + 2` evaluations for OEC, so a quorum of exactly
    /// `degree + t + 1` containing a corrupt sender must fail rather than return a value; one
    /// extra evaluation then lets it recover at the full width.
    #[test]
    fn test_batch_recover_secret_retry_after_short_quorum() {
        let (n, t, degree) = (4_usize, 1_usize, 1_usize);
        let chunks = vec![vec![Fr::from(7_u64), Fr::zero()]];
        let evals = chunk_evals(&chunks, n, true);

        let quorum = degree + t + 1;
        assert!(batch_recover_secret(&evals[..quorum], n, degree, t).is_err());

        let decoded = batch_recover_secret(&evals, n, degree, t).unwrap();
        assert_eq!(decoded, vec![vec![Fr::from(7_u64), Fr::zero()]]);
    }
}
