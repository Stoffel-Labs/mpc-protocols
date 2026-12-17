module
public import Hbmpc.Code.Basic
@[expose] public section

/-!
# `poly_derivative`

`kernel::poly_derivative` returns the formal derivative of its argument.
-/

set_option linter.unusedSectionVars false

open Aeneas Aeneas.Std Result
open Polynomial
open stoffelcrypto
open stoffelcrypto.honeybadger.robust_interpolate

namespace Hbmpc.Code

variable {F P : Type} [Field F] [DecidableEq F]
variable {fi : common.verified.VField F} [LawfulVField fi]
variable {pi : common.verified.VPoly P F} [L : LawfulVPoly pi]

/-- The first `k` coefficients of the formal derivative of `ofCoeffs l`: entry `j` is
`(j + 1) * l[j + 1]`. -/
def poly_derivative_coeffs (l : List F) (k : ℕ) : List F :=
  (List.range k).map fun j => ((j + 1 : ℕ) : F) * l[j + 1]!

omit [DecidableEq F] in
theorem poly_derivative_coeffs_length (l : List F) (k : ℕ) :
    (poly_derivative_coeffs l k).length = k := by
  simp [poly_derivative_coeffs]

omit [DecidableEq F] in
/-- One more coefficient of the derivative. -/
theorem poly_derivative_coeffs_succ (l : List F) (k : ℕ) :
    poly_derivative_coeffs l (k + 1) =
      poly_derivative_coeffs l k ++ [((k + 1 : ℕ) : F) * l[k + 1]!] := by
  simp [poly_derivative_coeffs, List.range_succ]

omit [DecidableEq F] in
/-- All the coefficients computed by the loop are those of the formal derivative. -/
theorem poly_derivative_ofCoeffs (l : List F) :
    ofCoeffs (poly_derivative_coeffs l (l.length - 1)) = derivative (ofCoeffs l) := by
  ext n
  rw [coeff_ofCoeffs, coeff_derivative, coeff_ofCoeffs]
  by_cases hn : n < l.length - 1
  · have hn' : n + 1 < l.length := by omega
    simp [poly_derivative_coeffs, hn, hn', List.getD_eq_getElem?_getD]
    ring
  · have hn' : l.length ≤ n + 1 := by omega
    simp [poly_derivative_coeffs, hn, hn', List.getD_eq_getElem?_getD]

/-- A `usize` fits in a `u64`. -/
theorem poly_derivative_cast_val (i : Std.Usize) : (UScalar.cast .U64 i).val = i.val := by
  apply UScalar.cast_val_mod_pow_greater_numBits_eq
  simp only [UScalarTy.Usize_numBits_eq, UScalarTy.U64_numBits_eq]
  cases System.Platform.numBits_eq <;> simp [*]

/-- The loop of `poly_derivative`: once `derived` holds the first `i - 1` coefficients of the
derivative, the loop returns all of them. -/
theorem poly_derivative_loop_spec (coeffs : Slice F) (derived : alloc.vec.Vec F) (i : Std.Usize)
    (hi : 1 ≤ i.val) (hi' : i.val - 1 ≤ coeffs.length - 1)
    (hd : derived.val = poly_derivative_coeffs coeffs.val (i.val - 1)) :
    kernel.poly_derivative_loop fi coeffs derived i ⦃ r =>
      r.val = poly_derivative_coeffs coeffs.val (coeffs.length - 1) ⦄ := by
  unfold kernel.poly_derivative_loop
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => coeffs.length - p.2.val)
    (inv := fun p => 1 ≤ p.2.val ∧ p.2.val - 1 ≤ coeffs.length - 1 ∧
      p.1.val = poly_derivative_coeffs coeffs.val (p.2.val - 1))
  · rintro ⟨derived, i⟩ ⟨hi, hi', hd⟩
    simp only
    unfold kernel.poly_derivative_loop.body
    step*
    · simp only at hd
      have hlen : derived.val.length = i.val - 1 := by rw [hd, poly_derivative_coeffs_length]
      scalar_tac
    · simp only at hi hi' hd
      have hsucc : i3.val - 1 = (i.val - 1) + 1 := by scalar_tac
      have hpred : i.val - 1 + 1 = i.val := by scalar_tac
      have hlt : i.val < coeffs.val.length := by scalar_tac
      split_conjs
      · scalar_tac
      · scalar_tac
      · rw [hsucc, poly_derivative_coeffs_succ, derived1_post, hd, t2_post, t_post, t1_post,
          i2_post, poly_derivative_cast_val, hpred, getElem!_pos coeffs.val i.val hlt]
      · scalar_tac
    · simp only at hi hi' hd
      have hlast : i.val - 1 = coeffs.length - 1 := by scalar_tac
      rw [hd, hlast]
  · exact ⟨hi, hi', hd⟩

/-- `poly_derivative` computes the formal derivative. -/
@[step] theorem poly_derivative_spec (poly : P)
    (hfit : (L.toPoly poly).natDegree < Std.Usize.max) :
    kernel.poly_derivative fi pi poly ⦃ r => L.toPoly r = derivative (L.toPoly poly) ⦄ := by
  unfold kernel.poly_derivative
  step as ⟨coeffs, coeffs_post⟩
  step with poly_derivative_loop_spec as ⟨derived, derived_post⟩
  case hd => simp [poly_derivative_coeffs]
  step as ⟨r, r_post⟩
  rw [r_post, derived_post, ← coeffs_post]
  exact poly_derivative_ofCoeffs coeffs.val

end Hbmpc.Code
