module
public import Hbmpc.Code.Kernel
public import Mathlib.Algebra.Polynomial.FieldDivision
public import Mathlib.Algebra.Polynomial.Eval.Defs
@[expose] public section

/-!
# What the proofs assume about `VField` and `VPoly`

`kernel.rs` is written against two Rust traits, `VField` and `VPoly`, whose only
implementations forward to arkworks (`mpc/src/common/verified/ark.rs`). Aeneas translates the
traits to the structures `common.verified.VField` and `common.verified.VPoly`, with no meaning
attached to their fields.

This file states the meaning the proofs rely on. It is the trusted boundary of the code proofs:

* `LawfulVField inst` — the operations of `inst` are those of the field `F`, and they never fail;
* `LawfulVPoly inst` — every value of the polynomial type stands for a polynomial over `F`
  (`toPoly`), and the operations of `inst` are those of `F[X]`.

Nothing here is proved about arkworks. Four points are worth knowing when reading the
assumptions:

* `div_rem` returns `none` exactly when the divisor is zero (`ark.rs` guards this case, where
  arkworks would panic).
* Polynomial arithmetic is idealised: `add`, `sub`, `mul`, `mul_scalar`, `div_rem`, `eval` and
  `is_zero` are assumed exact and never failing, whatever the size of the polynomials. Real
  arkworks agrees whenever it returns, but it can run out of memory, and its multiplication
  goes through an FFT domain and panics if no domain of the product's length exists (for
  BLS12-381 arkworks falls back to a mixed-radix domain, so the limit is above `2^32`
  coefficients; the longest product the decoder forms has `n + 1`). Such a panic produces no
  output, so it cannot make the decoder accept a wrong value; it only limits the "never panics"
  part of the theorems to polynomials of realistic size.
* A value of the polynomial type is read as a polynomial with no trailing zero coefficients, the
  invariant the Rust trait documents (`verified/mod.rs`). arkworks' `DensePolynomial` exposes
  its coefficient vector, and its `degree()` (used by `+`, `-` and division) asserts the
  invariant, so a value that broke it would make those operations panic. Every value the
  decoder handles is built by arkworks operations, which keep the invariant. For the
  operations above this concerns only the "never panics" part. `coeffs` returns the stored
  vector, so it has no trailing zero; the completeness proofs use this, because the batch
  decoder rejects a chunk whose coefficient list is longer than `degree + 1`.
* `coeffs` and `degree` return a slice and a `usize`, so they are only assumed for polynomials
  of degree below `usize::MAX`, that is with at most `usize::MAX` coefficients. Without that
  restriction the assumptions would contradict each other (products of representable
  polynomials grow without bound).

`Hbmpc.Code.Model` shows that the assumptions can be met, by exhibiting instances that satisfy
them. So no theorem that assumes them holds for an empty reason.
-/

open Aeneas Aeneas.Std Result
open Polynomial
open stoffelcrypto

namespace Hbmpc.Code

/-- The polynomial with the given coefficients, lowest degree first. -/
noncomputable def ofCoeffs {F : Type} [Semiring F] : List F → F[X]
  | [] => 0
  | a :: l => C a + X * ofCoeffs l

/-- The operations of a `VField` instance are the field operations of `F`. -/
class LawfulVField {F : Type} [Field F] [DecidableEq F]
    (inst : common.verified.VField F) : Prop where
  zero_eq : inst.zero = ok 0
  one_eq : inst.one = ok 1
  add_eq : ∀ a b, inst.add a b = ok (a + b)
  sub_eq : ∀ a b, inst.sub a b = ok (a - b)
  mul_eq : ∀ a b, inst.mul a b = ok (a * b)
  neg_eq : ∀ a, inst.neg a = ok (-a)
  inv_eq : ∀ a, inst.inv a = ok (if a = 0 then none else some a⁻¹)
  from_u64_eq : ∀ x : Std.U64, inst.from_u64 x = ok ((x.val : ℕ) : F)
  eq_eq : ∀ a b, inst.corecmpPartialEqInst.eq a b = ok (decide (a = b))
  ne_eq : ∀ a b, inst.corecmpPartialEqInst.ne a b = ok (decide (a ≠ b))
  clone_eq : ∀ a, inst.coremarkerCopyInst.cloneInst.clone a = ok a

/-- Every value of the polynomial type stands for a polynomial over `F`, and the operations of
a `VPoly` instance are those of `F[X]`. -/
class LawfulVPoly {F P : Type} [Field F] [DecidableEq F]
    (inst : common.verified.VPoly P F) where
  /-- The polynomial a value stands for. -/
  toPoly : P → F[X]
  from_coeffs_spec : ∀ v : alloc.vec.Vec F,
    inst.from_coeffs v ⦃ p => toPoly p = ofCoeffs v.val ⦄
  /-- `coeffs` returns the coefficient list, lowest degree first, with no trailing zero (empty
  for the zero polynomial): the vector arkworks stores. -/
  coeffs_spec : ∀ p, (toPoly p).natDegree < Std.Usize.max →
    inst.coeffs p ⦃ s => ofCoeffs s.val = toPoly p ∧ s.val.getLast? ≠ some 0 ⦄
  add_spec : ∀ p q, inst.add p q ⦃ r => toPoly r = toPoly p + toPoly q ⦄
  sub_spec : ∀ p q, inst.sub p q ⦃ r => toPoly r = toPoly p - toPoly q ⦄
  mul_spec : ∀ p q, inst.mul p q ⦃ r => toPoly r = toPoly p * toPoly q ⦄
  mul_scalar_spec : ∀ p c, inst.mul_scalar p c ⦃ r => toPoly r = C c * toPoly p ⦄
  div_rem_spec : ∀ p q, inst.div_rem p q ⦃ r =>
    match r with
    | none => toPoly q = 0
    | some (a, b) =>
      toPoly q ≠ 0 ∧ toPoly a = toPoly p / toPoly q ∧ toPoly b = toPoly p % toPoly q ⦄
  eval_eq : ∀ p x, inst.eval p x = ok ((toPoly p).eval x)
  is_zero_eq : ∀ p, inst.is_zero p = ok (decide (toPoly p = 0))
  degree_spec : ∀ p, (toPoly p).natDegree < Std.Usize.max →
    inst.degree p ⦃ d => d.val = (toPoly p).natDegree ⦄

end Hbmpc.Code
