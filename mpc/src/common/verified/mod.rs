//! The narrow interface that formally verified code is written against.
//!
//! Aeneas (the Rust-to-Lean translator used in `verif/`) cannot represent arkworks' field
//! traits, so verified functions are generic over [`VField`] and [`VPoly`] instead and never
//! name an arkworks type. [`ark`] forwards both traits to arkworks, one line per method, so
//! production code still runs arkworks' arithmetic.
//!
//! What the Lean proofs assume about these traits (and do not prove): the `VField` operations
//! obey the field laws, and the `VPoly` operations are textbook polynomial arithmetic.

mod ark;

/// The field operations verified code may use.
pub trait VField: Copy + PartialEq {
    fn zero() -> Self;
    fn one() -> Self;
    fn add(self, rhs: Self) -> Self;
    fn sub(self, rhs: Self) -> Self;
    fn mul(self, rhs: Self) -> Self;
    fn neg(self) -> Self;
    /// Multiplicative inverse; `None` for zero.
    fn inv(self) -> Option<Self>;
    fn from_u64(x: u64) -> Self;
}

/// The polynomial operations verified code may use. A value is a polynomial over `F` with no
/// trailing zero coefficients.
pub trait VPoly<F: VField>: Clone {
    /// The polynomial with these coefficients, lowest degree first.
    fn from_coeffs(coeffs: Vec<F>) -> Self;
    /// Coefficients, lowest degree first; empty for the zero polynomial.
    fn coeffs(&self) -> &[F];
    fn add(&self, rhs: &Self) -> Self;
    fn sub(&self, rhs: &Self) -> Self;
    fn mul(&self, rhs: &Self) -> Self;
    fn mul_scalar(&self, c: F) -> Self;
    /// Quotient and remainder; `None` when `rhs` is zero.
    fn div_rem(&self, rhs: &Self) -> Option<(Self, Self)>;
    fn eval(&self, x: F) -> F;
    fn is_zero(&self) -> bool;
    /// Degree, with the zero polynomial reported as 0.
    fn degree(&self) -> usize;
    /// The product of `(x - p)` over the points `p` of the evaluation domain of size `n`. The
    /// caller guarantees that this domain exists.
    fn domain_vanishing(n: usize) -> Self;
}
