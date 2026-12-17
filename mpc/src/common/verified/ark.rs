//! Forwards [`VField`] and [`VPoly`] to arkworks. Never translated to Lean: this file is the
//! trusted boundary between verified code and arkworks.

use super::{VField, VPoly};
use ark_ff::{FftField, Field, One, Zero};
use ark_poly::{
    univariate::{DenseOrSparsePolynomial, DensePolynomial},
    DenseUVPolynomial, Polynomial,
};

impl<F: FftField> VField for F {
    #[inline]
    fn zero() -> Self {
        <F as Zero>::zero()
    }
    #[inline]
    fn one() -> Self {
        <F as One>::one()
    }
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self + rhs
    }
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self - rhs
    }
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self * rhs
    }
    #[inline]
    fn neg(self) -> Self {
        -self
    }
    #[inline]
    fn inv(self) -> Option<Self> {
        Field::inverse(&self)
    }
    #[inline]
    fn from_u64(x: u64) -> Self {
        <F as From<u64>>::from(x)
    }
}

impl<F: FftField> VPoly<F> for DensePolynomial<F> {
    #[inline]
    fn from_coeffs(coeffs: Vec<F>) -> Self {
        DensePolynomial::from_coefficients_vec(coeffs)
    }
    #[inline]
    fn coeffs(&self) -> &[F] {
        &self.coeffs
    }
    #[inline]
    fn add(&self, rhs: &Self) -> Self {
        self + rhs
    }
    #[inline]
    fn sub(&self, rhs: &Self) -> Self {
        self - rhs
    }
    #[inline]
    fn mul(&self, rhs: &Self) -> Self {
        self * rhs
    }
    #[inline]
    fn mul_scalar(&self, c: F) -> Self {
        self * c
    }
    #[inline]
    fn div_rem(&self, rhs: &Self) -> Option<(Self, Self)> {
        // arkworks panics on a zero divisor.
        if Zero::is_zero(rhs) {
            return None;
        }
        DenseOrSparsePolynomial::from(self).divide_with_q_and_r(&DenseOrSparsePolynomial::from(rhs))
    }
    #[inline]
    fn eval(&self, x: F) -> F {
        Polynomial::evaluate(self, &x)
    }
    #[inline]
    fn is_zero(&self) -> bool {
        Zero::is_zero(self)
    }
    #[inline]
    fn degree(&self) -> usize {
        Polynomial::degree(self)
    }
    #[inline]
    fn domain_vanishing(n: usize) -> Self {
        crate::honeybadger::robust_interpolate::robust_interpolate::compute_g0_from_domain::<F>(n)
    }
}
