//! Robust reconstruction, written against [`VField`] and [`VPoly`] so that Aeneas can
//! translate it to Lean (see `verif/`). `robust_interpolate.rs` wraps these functions with
//! the arkworks types, the evaluation-domain cache and the error messages.
//!
//! The functions follow the structure of the previous `robust_interpolate.rs`, in the same
//! order and under the same names. What differs is forced by Aeneas: no arkworks types, no
//! closures or iterator chains, no `return` or `?` inside a loop, no global state, and a few
//! one-line helpers (`x_minus`, `copy_coeffs`, `width_at`, `value_at`) where Aeneas cannot
//! translate the access inline. The input checks are split out of `recover_secret` and
//! `batch_recover_secret` (`check_shares`, `check_batch`) so the wrapper can run them before
//! it builds the evaluation points.
//!
//! Conventions: `pts[i]` is the evaluation point of party `i` and `pts.len()` is `n`. Shares
//! are given as parallel slices `ids` / `vals`. `g0_all` is the product of `(x - pts[i])`
//! over all `i`. Only error correction uses it, so `oec_decode` fetches it, through
//! [`VPoly::domain_vanishing`], only when a correction round runs.

use crate::common::verified::{VField, VPoly};

/// Why a kernel function refused its input or failed to decode.
pub enum KernelError {
    /// `n < 3t + 1`.
    TooFewParties,
    NoShares,
    EmptyBatch,
    InconsistentWidths,
    DegreeMismatch,
    DuplicateId,
    IdOutOfRange(usize),
    /// Fewer than `degree + t + 1` shares; carries the number given.
    TooFewShares(usize),
    /// Parallel inputs of different lengths, or `order` is not a view sorted by id.
    Malformed,
    ZeroDenominator,
    DivisionFailed,
    NotDivisible,
    TooFewMatches,
    GaoFailed,
    DecodingFailed,
    /// A recovered polynomial has more than `degree + 1` coefficients; carries the count.
    WidthExceeded(usize),
}

/// The input checks of [`recover_secret`]. They need `n` but not the evaluation points, so a
/// caller can run them before it fetches the points. Returns the common degree.
pub fn check_shares(
    ids: &[usize],
    degrees: &[usize],
    order: &[usize],
    n: usize,
    t: usize,
) -> Result<usize, KernelError> {
    let len = ids.len();
    if degrees.len() != len || order.len() != len {
        return Err(KernelError::Malformed);
    }
    // n >= 3t + 1 is required for Byzantine fault tolerance
    if n < 3 * t + 1 {
        return Err(KernelError::TooFewParties);
    }
    if len == 0 {
        return Err(KernelError::NoShares);
    }
    let degree = degrees[0];
    let mut same_degree = true;
    let mut j = 0;
    while j < len {
        if degrees[j] != degree {
            same_degree = false;
        }
        j += 1;
    }
    if !same_degree {
        return Err(KernelError::DegreeMismatch);
    }

    // `order` must list every share once, by strictly increasing id. This also rules out
    // duplicate ids.
    let mut previous = 0;
    let mut failed = false;
    let mut error = KernelError::Malformed;
    let mut j = 0;
    while j < len && !failed {
        if order[j] >= len {
            failed = true;
        } else {
            let id = ids[order[j]];
            if j > 0 && id == previous {
                failed = true;
                error = KernelError::DuplicateId;
            } else if j > 0 && id < previous {
                failed = true;
            } else {
                previous = id;
            }
        }
        j += 1;
    }
    if failed {
        return Err(error);
    }

    let mut in_range = true;
    let mut bad_id = 0;
    let mut j = 0;
    while j < len && in_range {
        if ids[j] >= n {
            in_range = false;
            bad_id = ids[j];
        }
        j += 1;
    }
    if !in_range {
        return Err(KernelError::IdOutOfRange(bad_id));
    }
    if len < degree + t + 1 {
        return Err(KernelError::TooFewShares(len));
    }
    Ok(degree)
}

/// Full robust interpolation combining optimistic decoding and error correction. Share `j` is
/// `(ids[j], degrees[j], vals[j])`, in any order; `order` lists the share positions sorted by
/// id.
///
/// Returns the coefficients of the polynomial and its value at 0.
#[inline(never)]
pub fn recover_secret<F: VField, P: VPoly<F>>(
    ids: &[usize],
    degrees: &[usize],
    vals: &[F],
    order: &[usize],
    pts: &[F],
    t: usize,
) -> Result<(Vec<F>, F), KernelError> {
    let len = ids.len();
    if vals.len() != len {
        return Err(KernelError::Malformed);
    }
    match check_shares(ids, degrees, order, pts.len(), t) {
        Err(e) => Err(e),
        Ok(degree) => {
            let mut sorted_ids: Vec<usize> = Vec::new();
            let mut sorted_vals: Vec<F> = Vec::new();
            let mut j = 0;
            while j < len {
                sorted_ids.push(ids[order[j]]);
                sorted_vals.push(vals[order[j]]);
                j += 1;
            }
            let needed = degree + t + 1;

            // === Step 1: Optimistic decoding attempt ===
            match robust_interpolate_fnt::<F, P>(
                pts,
                &sorted_ids[..needed],
                &sorted_vals[..needed],
                degree,
                t,
            ) {
                Ok(poly) => Ok((copy_coeffs(&poly), poly.eval(F::zero()))),
                // === Step 2: Fall back to online error correction ===
                Err(_) => match oec_decode::<F, P>(pts, &sorted_ids, &sorted_vals, degree, t) {
                    Ok(poly) => Ok((copy_coeffs(&poly), poly.eval(F::zero()))),
                    Err(e) => Err(e),
                },
            }
        }
    }
}

/// Computes the formal derivative of a polynomial.
pub fn poly_derivative<F: VField, P: VPoly<F>>(poly: &P) -> P {
    let coeffs = poly.coeffs();
    let mut derived: Vec<F> = Vec::new();
    let mut i = 1;
    while i < coeffs.len() {
        derived.push(F::from_u64(i as u64).mul(coeffs[i]));
        i += 1;
    }
    P::from_coeffs(derived)
}

/// The polynomial `x - a`.
fn x_minus<F: VField, P: VPoly<F>>(a: F) -> P {
    P::from_coeffs(vec![a.neg(), F::one()])
}

/// A copy of the coefficients of `poly`.
fn copy_coeffs<F: VField, P: VPoly<F>>(poly: &P) -> Vec<F> {
    let coeffs = poly.coeffs();
    let mut out: Vec<F> = Vec::new();
    let mut i = 0;
    while i < coeffs.len() {
        out.push(coeffs[i]);
        i += 1;
    }
    out
}

/// The polynomial of degree below `xs.len()` through the points `(xs[j], ys[j])`. The `xs`
/// must be distinct. Stands in for `crate::common::lagrange_interpolate`, which the previous
/// `gao_rs_decode` called.
pub fn lagrange_interpolate<F: VField, P: VPoly<F>>(xs: &[F], ys: &[F]) -> Result<P, KernelError> {
    if xs.len() != ys.len() {
        return Err(KernelError::Malformed);
    }
    let mut result = P::from_coeffs(Vec::new());
    let mut failed = false;
    let mut j = 0;
    while j < xs.len() && !failed {
        let mut numerator = P::from_coeffs(vec![F::one()]);
        let mut denominator = F::one();
        let mut m = 0;
        while m < xs.len() {
            if m != j {
                numerator = numerator.mul(&x_minus(xs[m]));
                denominator = denominator.mul(xs[j].sub(xs[m]));
            }
            m += 1;
        }
        match denominator.inv() {
            None => failed = true,
            Some(inverse) => result = result.add(&numerator.mul_scalar(ys[j].mul(inverse))),
        }
        j += 1;
    }
    if failed {
        Err(KernelError::ZeroDenominator)
    } else {
        Ok(result)
    }
}

/// Optimistically interpolates a polynomial from the first `degree + 1` of the given shares
/// and checks it on all of them: accepted only if at least `degree + t + 1` lie on it.
/// Based on https://pagespro.isae-supaero.fr/IMG/pdf/FNT_submitted.pdf
pub fn robust_interpolate_fnt<F: VField, P: VPoly<F>>(
    pts: &[F],
    ids: &[usize],
    vals: &[F],
    degree: usize,
    t: usize,
) -> Result<P, KernelError> {
    let mut xs: Vec<F> = Vec::new();
    let mut i = 0;
    while i <= degree {
        xs.push(pts[ids[i]]);
        i += 1;
    }

    // Step 1: Compute A(x) = ∏ (x - x_i)
    let mut a_poly = P::from_coeffs(vec![F::one()]);
    let mut i = 0;
    while i < xs.len() {
        a_poly = a_poly.mul(&x_minus(xs[i]));
        i += 1;
    }

    // Step 2: Compute A'(x)
    let a_derivative: P = poly_derivative(&a_poly);

    // Step 3: Build P(x) = sum_i y_i * A(x) / (A'(x_i) * (x - x_i))
    let mut interpolated = P::from_coeffs(Vec::new());
    let mut failed = false;
    let mut error = KernelError::ZeroDenominator;
    let mut i = 0;
    while i < xs.len() && !failed {
        match a_derivative.eval(xs[i]).inv() {
            None => failed = true,
            // A(x) / (x - x_i)
            Some(inverse) => match a_poly.div_rem(&x_minus(xs[i])) {
                None => {
                    failed = true;
                    error = KernelError::DivisionFailed;
                }
                Some((basis_poly, remainder)) => {
                    if remainder.is_zero() {
                        let scalar = vals[i].mul(inverse);
                        interpolated = interpolated.add(&basis_poly.mul_scalar(scalar));
                    } else {
                        failed = true;
                        error = KernelError::NotDivisible;
                    }
                }
            },
        }
        i += 1;
    }
    if failed {
        return Err(error);
    }

    // Step 4: Verify agreement
    let mut valid_count = 0;
    let mut i = 0;
    while i < ids.len() {
        if interpolated.eval(pts[ids[i]]) == vals[i] {
            valid_count += 1;
        }
        i += 1;
    }
    if valid_count >= degree + t + 1 {
        Ok(interpolated)
    } else {
        Err(KernelError::TooFewMatches)
    }
}

/// The number of evaluations sent by the sender at position `j`.
fn width_at<F: VField>(evals: &[(usize, Vec<F>)], j: usize) -> usize {
    evals[j].1.len()
}

/// The evaluation of chunk `c` sent by the sender at position `j`.
fn value_at<F: VField>(evals: &[(usize, Vec<F>)], j: usize, c: usize) -> F {
    evals[j].1[c]
}

/// The input checks of [`batch_recover_secret`]. Like [`check_shares`], they need `n` but not
/// the evaluation points. Returns the number of chunks.
pub fn check_batch<F: VField>(
    evals: &[(usize, Vec<F>)],
    order: &[usize],
    n: usize,
    degree: usize,
    t: usize,
) -> Result<usize, KernelError> {
    let len = evals.len();
    if order.len() != len {
        return Err(KernelError::Malformed);
    }
    if n < 3 * t + 1 {
        return Err(KernelError::TooFewParties);
    }
    if len == 0 {
        return Err(KernelError::NoShares);
    }
    let batch_len = width_at(evals, 0);
    if batch_len == 0 {
        return Err(KernelError::EmptyBatch);
    }
    let mut same_width = true;
    let mut j = 0;
    while j < len {
        if width_at(evals, j) != batch_len {
            same_width = false;
        }
        j += 1;
    }
    if !same_width {
        return Err(KernelError::InconsistentWidths);
    }

    // `order` must list every sender once, by strictly increasing id (so no duplicates), and
    // every id must be below n.
    let mut previous = 0;
    let mut failed = false;
    let mut error = KernelError::Malformed;
    let mut j = 0;
    while j < len && !failed {
        if order[j] >= len {
            failed = true;
        } else {
            let id = evals[order[j]].0;
            if j > 0 && id == previous {
                failed = true;
                error = KernelError::DuplicateId;
            } else if j > 0 && id < previous {
                failed = true;
            } else if id >= n {
                failed = true;
                error = KernelError::IdOutOfRange(id);
            } else {
                previous = id;
            }
        }
        j += 1;
    }
    if failed {
        return Err(error);
    }
    if len < degree + t + 1 {
        return Err(KernelError::TooFewShares(len));
    }
    Ok(batch_len)
}

/// Batched analogue of [`recover_secret`] for the `(sender_id, values)` representation used
/// by batch reconstruction: `evals[j].1[c]` is sender `evals[j].0`'s evaluation of the `c`-th
/// polynomial. `order` lists the positions of `evals` sorted by sender id.
///
/// The Lagrange basis depends only on the sender ids, so it is built once. Each chunk is
/// checked against `degree + t + 1` evaluations; a chunk that fails the check falls back to
/// [`recover_secret`] on its own. Returns `degree + 1` coefficients per chunk.
pub fn batch_recover_secret<F: VField, P: VPoly<F>>(
    evals: &[(usize, Vec<F>)],
    order: &[usize],
    pts: &[F],
    degree: usize,
    t: usize,
) -> Result<Vec<Vec<F>>, KernelError> {
    let batch_len = check_batch(evals, order, pts.len(), degree, t)?;
    let len = evals.len();
    let mut sorted_ids: Vec<usize> = Vec::new();
    let mut j = 0;
    while j < len {
        sorted_ids.push(evals[order[j]].0);
        j += 1;
    }
    let needed = degree + t + 1;

    // The lowest (degree + 1) senders define the optimistic interpolation subset — matches
    // `robust_interpolate_fnt`, which interpolates from the first `degree + 1` sorted shares.
    let m = degree + 1;
    let mut subset_xs: Vec<F> = Vec::new();
    let mut i = 0;
    while i < m {
        subset_xs.push(pts[sorted_ids[i]]);
        i += 1;
    }

    // Build the Lagrange basis {L_i(x)} for the subset ONCE:
    //   A(x) = prod_i (x - x_i),  L_i(x) = A(x) / ((x - x_i) * A'(x_i)).
    let mut a_poly = P::from_coeffs(vec![F::one()]);
    let mut i = 0;
    while i < m {
        a_poly = a_poly.mul(&x_minus(subset_xs[i]));
        i += 1;
    }
    let a_derivative: P = poly_derivative(&a_poly);

    let mut basis: Vec<P> = Vec::new();
    let mut failed = false;
    let mut error = KernelError::ZeroDenominator;
    let mut i = 0;
    while i < m && !failed {
        match a_derivative.eval(subset_xs[i]).inv() {
            None => failed = true,
            Some(inverse) => match a_poly.div_rem(&x_minus(subset_xs[i])) {
                None => {
                    failed = true;
                    error = KernelError::DivisionFailed;
                }
                Some((basis_poly, remainder)) => {
                    if remainder.is_zero() {
                        basis.push(basis_poly.mul_scalar(inverse));
                    } else {
                        failed = true;
                        error = KernelError::NotDivisible;
                    }
                }
            },
        }
        i += 1;
    }
    if failed {
        return Err(error);
    }

    // verify_matrix[s * m + i] = L_i(x_s) for the lowest `needed` senders, so that a chunk is
    // checked with field arithmetic only: P(x_s) = sum_i y_i * L_i(x_s).
    let mut verify_matrix: Vec<F> = Vec::new();
    let mut s = 0;
    while s < needed {
        let x = pts[sorted_ids[s]];
        let mut i = 0;
        while i < m {
            verify_matrix.push(basis[i].eval(x));
            i += 1;
        }
        s += 1;
    }

    // basis_matrix[k * m + i] = L_i[k], the coefficient of x^k in L_i.
    let mut basis_matrix: Vec<F> = Vec::new();
    let mut k = 0;
    while k < m {
        let mut i = 0;
        while i < m {
            let basis_coeffs = basis[i].coeffs();
            if k < basis_coeffs.len() {
                basis_matrix.push(basis_coeffs[k]);
            } else {
                basis_matrix.push(F::zero());
            }
            i += 1;
        }
        k += 1;
    }

    let mut results: Vec<Vec<F>> = Vec::new();
    let mut failed = false;
    let mut error = KernelError::DecodingFailed;
    let mut c = 0;
    while c < batch_len && !failed {
        // Verification: the candidate must match all `needed` evaluations.
        let mut ok = true;
        let mut s = 0;
        while s < needed && ok {
            let row = &verify_matrix[s * m..(s + 1) * m];
            let mut acc = F::zero();
            let mut i = 0;
            while i < m {
                acc = acc.add(row[i].mul(value_at(evals, order[i], c)));
                i += 1;
            }
            if acc != value_at(evals, order[s], c) {
                ok = false;
            }
            s += 1;
        }

        if ok {
            // Recovery: coeffs[k] = sum_i y_i * L_i[k].
            let mut coeffs: Vec<F> = vec![F::zero(); m];
            let mut k = 0;
            while k < m {
                let row = &basis_matrix[k * m..(k + 1) * m];
                let mut acc = F::zero();
                let mut i = 0;
                while i < m {
                    acc = acc.add(row[i].mul(value_at(evals, order[i], c)));
                    i += 1;
                }
                coeffs[k] = acc;
                k += 1;
            }
            results.push(coeffs);
        } else {
            // Fall back to the full robust path for this chunk alone, passing every
            // evaluation so that error correction can use the extras. The shares are already
            // sorted, so their `order` is the identity.
            let mut chunk_vals: Vec<F> = Vec::new();
            let mut degrees: Vec<usize> = Vec::new();
            let mut identity: Vec<usize> = Vec::new();
            let mut j = 0;
            while j < len {
                chunk_vals.push(value_at(evals, order[j], c));
                degrees.push(degree);
                identity.push(j);
                j += 1;
            }
            match recover_secret::<F, P>(&sorted_ids, &degrees, &chunk_vals, &identity, pts, t) {
                Err(e) => {
                    failed = true;
                    error = e;
                }
                Ok((decoded, _)) => {
                    // `recover_secret` returns normalized coefficients, so a polynomial of
                    // lower degree comes back short; the protocol width is `degree + 1`.
                    if decoded.len() > m {
                        failed = true;
                        error = KernelError::WidthExceeded(decoded.len());
                    } else {
                        let mut coeffs: Vec<F> = Vec::new();
                        let mut k = 0;
                        while k < m {
                            if k < decoded.len() {
                                coeffs.push(decoded[k]);
                            } else {
                                coeffs.push(F::zero());
                            }
                            k += 1;
                        }
                        results.push(coeffs);
                    }
                }
            }
        }
        c += 1;
    }
    if failed {
        Err(error)
    } else {
        Ok(results)
    }
}

/// Decodes a Reed-Solomon codeword with known erasure positions using Gao's algorithm.
/// https://www.math.clemson.edu/~sgao/papers/RS.pdf
///
/// `received[i]` is the value at `pts[i]`, ignored where `erased[i]`. `k` is the number of
/// coefficients expected. Returns the message polynomial, or `GaoFailed`.
pub fn gao_rs_decode<F: VField, P: VPoly<F>>(
    pts: &[F],
    received: &[F],
    erased: &[bool],
    k: usize,
    g0_all: &P,
) -> Result<P, KernelError> {
    let n = pts.len();
    if k > n || received.len() != n || erased.len() != n {
        return Err(KernelError::Malformed);
    }

    // Construct the erasure locator polynomial s(x) = ∏ (x - a_i), and collect the known
    // (x, y) pairs.
    let mut s = 0;
    let mut s_poly = P::from_coeffs(vec![F::one()]);
    let mut x_vals: Vec<F> = Vec::new();
    let mut y_vals: Vec<F> = Vec::new();
    let mut i = 0;
    while i < n {
        if erased[i] {
            s += 1;
            s_poly = s_poly.mul(&x_minus(pts[i]));
        } else {
            x_vals.push(pts[i]);
            y_vals.push(received[i]);
        }
        i += 1;
    }

    // Step 1: Interpolate g₁(x) directly from known (x, y) pairs using Lagrange
    match lagrange_interpolate::<F, P>(&x_vals, &y_vals) {
        Err(e) => Err(e),
        // Step 2: Define g₀(x) = ∏ (x - aᵢ) over the known positions
        Ok(g1) => match g0_all.div_rem(&s_poly) {
            None => Err(KernelError::DivisionFailed),
            Some((g0, _)) => {
                // Step 3: Extended Euclidean algorithm: find g(x) and v(x) such that
                // g = f * v. `t1` is the cofactor of g1.
                let threshold = (n - s + k) / 2;
                let mut r0 = g0;
                let mut r1 = g1;
                let mut t0 = P::from_coeffs(Vec::new());
                let mut t1 = P::from_coeffs(vec![F::one()]);
                let mut failed = false;
                while !failed && !r1.is_zero() && r1.degree() >= threshold {
                    match r0.div_rem(&r1) {
                        None => failed = true,
                        Some((quotient, remainder)) => {
                            let t = t0.sub(&quotient.mul(&t1));
                            r0 = r1;
                            r1 = remainder;
                            t0 = t1;
                            t1 = t;
                        }
                    }
                }
                if failed {
                    Err(KernelError::GaoFailed)
                } else {
                    // Recover message polynomial f(x) = g(x) / v(x)
                    match r1.div_rem(&t1) {
                        None => Err(KernelError::GaoFailed),
                        Some((quotient, remainder)) => {
                            if remainder.is_zero() && quotient.degree() < k {
                                Ok(quotient)
                            } else {
                                Err(KernelError::GaoFailed)
                            }
                        }
                    }
                }
            }
        },
    }
}

/// Implements OEC decoding (https://eprint.iacr.org/2012/517.pdf) on shares already validated
/// and sorted by id, by incrementally increasing the number of shares until decoding
/// succeeds: for `r = 1, 2, ..` it decodes the first `degree + t + 1 + r` shares and accepts
/// a polynomial only if at least `degree + t + 1` of them lie on it.
pub fn oec_decode<F: VField, P: VPoly<F>>(
    pts: &[F],
    ids: &[usize],
    vals: &[F],
    degree: usize,
    t: usize,
) -> Result<P, KernelError> {
    let n = pts.len();
    let needed = degree + t + 1;
    // No round can run: nothing to correct.
    if t == 0 || needed >= ids.len() {
        return Err(KernelError::DecodingFailed);
    }
    // g0 = ∏ (x - pts[i]), fetched only now that error correction runs.
    let g0_all = P::domain_vanishing(n);
    let mut found = false;
    let mut decoded = P::from_coeffs(Vec::new());
    let mut r = 1;
    while r <= t && !found && needed + r <= ids.len() {
        let required = needed + r;
        // Populate `received` and `erased` from the first `required` shares
        let mut received = vec![F::zero(); n];
        let mut erased = vec![true; n];
        let mut i = 0;
        while i < required {
            received[ids[i]] = vals[i];
            erased[ids[i]] = false;
            i += 1;
        }
        // Attempt Reed-Solomon decoding (Gao's algorithm is used for this)
        match gao_rs_decode::<F, P>(pts, &received, &erased, degree + 1, &g0_all) {
            Err(_) => {}
            Ok(poly) => {
                // Verify if the interpolated polynomial matches a sufficient number of shares
                let mut matched = 0;
                let mut i = 0;
                while i < required {
                    if poly.eval(pts[ids[i]]) == vals[i] {
                        matched += 1;
                    }
                    i += 1;
                }
                if matched >= needed {
                    decoded = poly;
                    found = true;
                }
            }
        }
        r += 1;
    }
    if found {
        Ok(decoded)
    } else {
        Err(KernelError::DecodingFailed)
    }
}
