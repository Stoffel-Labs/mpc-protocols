module
public import Hbmpc.Code.Basic
@[expose] public section

/-!
# The assumptions can be met

Every theorem about `kernel.rs` assumes `LawfulVField` and `LawfulVPoly` (`Hbmpc.Code.Lawful`).
If those assumptions contradicted each other, every such theorem would hold for an empty
reason. This file rules that out: for any field `F` it builds instances of the two traits, with
the mathematical polynomials `F[X]` as the polynomial type, and proves that they satisfy the
assumptions.

The instances are idealised arithmetic, not arkworks. They exist only to show consistency.

* `model_field` computes with the operations of `F`. `inv` returns `none` on `0`, equality is
  decided by `DecidableEq F`, and `clone` returns its argument.
* `model_poly` computes with the operations of `F[X]`, and `toPoly` is the identity. `div_rem`
  returns `none` on a zero divisor. `coeffs` returns the coefficients of degree `0` to
  `natDegree` (none for the zero polynomial, so the list never ends in a zero), and `degree`
  returns `natDegree`. Both panic on a polynomial whose answer does not fit in a slice or a
  `usize`, a case the assumptions leave open.
-/

set_option linter.unusedSectionVars false

open Aeneas Aeneas.Std Result
open Polynomial
open stoffelcrypto

namespace Hbmpc.Code

noncomputable section

variable (F : Type) [Field F] [DecidableEq F]

/-! ## The field -/

/-- `VField` with the operations of `F`. -/
def model_field : common.verified.VField F where
  coremarkerCopyInst := { cloneInst := { clone := ok } }
  corecmpPartialEqInst :=
    { eq := fun a b => ok (decide (a = b)), ne := fun a b => ok (decide (a ≠ b)) }
  zero := ok 0
  one := ok 1
  add a b := ok (a + b)
  sub a b := ok (a - b)
  mul a b := ok (a * b)
  neg a := ok (-a)
  inv a := ok (if a = 0 then none else some a⁻¹)
  from_u64 x := ok ((x.val : ℕ) : F)

theorem model_field_lawful : LawfulVField (model_field F) where
  zero_eq := rfl
  one_eq := rfl
  add_eq _ _ := rfl
  sub_eq _ _ := rfl
  mul_eq _ _ := rfl
  neg_eq _ := rfl
  inv_eq _ := rfl
  from_u64_eq _ := rfl
  eq_eq _ _ := rfl
  ne_eq _ _ := rfl
  clone_eq _ := rfl

/-! ## The polynomials -/

/-- A number up to `usize::MAX` fits in a `usize`. -/
theorem model_lt_usize_size {n : ℕ} (h : n ≤ Usize.max) : n < 2 ^ UScalarTy.Usize.numBits := by
  have h1 : Usize.max = 2 ^ UScalarTy.Usize.numBits - 1 := by
    rw [Usize.max_def, Usize.numBits_def]
  have h2 : 0 < 2 ^ UScalarTy.Usize.numBits := Nat.two_pow_pos _
  omega

/-- The coefficients of `p` of degree `0` to `natDegree`, and none for the zero polynomial. -/
def model_coeffList (p : F[X]) : List F :=
  if p = 0 then [] else (List.range (p.natDegree + 1)).map p.coeff

theorem model_coeffList_length_le (p : F[X]) :
    (model_coeffList F p).length ≤ p.natDegree + 1 := by
  unfold model_coeffList
  split_ifs <;> simp

/-- The coefficient list never ends in a zero: its last entry is the leading coefficient. -/
theorem model_coeffList_getLast (p : F[X]) : (model_coeffList F p).getLast? ≠ some 0 := by
  unfold model_coeffList
  split_ifs with hp
  · simp
  · simp [List.range_succ, hp]

/-- The coefficient list of `p`, or a panic if it does not fit in a slice. -/
def model_coeffs (p : F[X]) : Result (Slice F) :=
  if h : p.natDegree < Usize.max then
    ok (Slice.from (model_coeffList F p) (by have := model_coeffList_length_le F p; omega))
  else fail .panic

/-- The degree of `p`, or a panic if it does not fit in a `usize`. -/
def model_degree (p : F[X]) : Result Usize :=
  if h : p.natDegree ≤ Usize.max then ok (UScalar.ofNatCore p.natDegree (model_lt_usize_size h))
  else fail .panic

/-- `VPoly` with the operations of `F[X]`. -/
def model_poly : common.verified.VPoly F[X] F where
  corecloneCloneInst := { clone := ok }
  VFieldInst := model_field F
  from_coeffs v := ok (ofCoeffs v.val)
  coeffs := model_coeffs F
  add p q := ok (p + q)
  sub p q := ok (p - q)
  mul p q := ok (p * q)
  mul_scalar p c := ok (C c * p)
  div_rem p q := ok (if q = 0 then none else some (p / q, p % q))
  eval p x := ok (p.eval x)
  is_zero p := ok (decide (p = 0))
  degree := model_degree F
  -- Not constrained by Lawful.lean: the theorems take a hypothesis about it instead.
  domain_vanishing _ := ok 1

/-- Reading the coefficients of `p` of degree `0` to `natDegree` back as a polynomial gives
`p`. -/
theorem model_ofCoeffs_coeffs (p : F[X]) :
    ofCoeffs ((List.range (p.natDegree + 1)).map p.coeff) = p := by
  ext i
  rw [coeff_ofCoeffs]
  by_cases hi : i < p.natDegree + 1
  · have hlen : i < ((List.range (p.natDegree + 1)).map p.coeff).length := by
      simp only [List.length_map, List.length_range]; exact hi
    rw [List.getD_eq_getElem _ _ hlen]
    simp
  · have hlen : ((List.range (p.natDegree + 1)).map p.coeff).length ≤ i := by
      simp only [List.length_map, List.length_range]; omega
    rw [List.getD_eq_default _ _ hlen, coeff_eq_zero_of_natDegree_lt (by omega : p.natDegree < i)]

/-- Reading the coefficient list back as a polynomial gives `p`. -/
theorem model_ofCoeffs_coeffList (p : F[X]) : ofCoeffs (model_coeffList F p) = p := by
  unfold model_coeffList
  split_ifs with hp
  · rw [hp]; rfl
  · exact model_ofCoeffs_coeffs F p

/-- `model_poly` satisfies the assumptions, with `toPoly` the identity. -/
@[instance_reducible]
def model_poly_lawful : LawfulVPoly (model_poly F) where
  toPoly := id
  from_coeffs_spec v := by simp [model_poly]
  coeffs_spec p h := by
    have h' : p.natDegree < Usize.max := h
    simp only [model_poly, model_coeffs, dite_eq_left h', WP.spec_ok, Slice.from_val, id_eq]
    exact ⟨model_ofCoeffs_coeffList F p, model_coeffList_getLast F p⟩
  add_spec p q := by simp [model_poly]
  sub_spec p q := by simp [model_poly]
  mul_spec p q := by simp [model_poly]
  mul_scalar_spec p c := by simp [model_poly]
  div_rem_spec p q := by
    by_cases hq : q = 0 <;> simp [model_poly, hq]
  eval_eq _ _ := rfl
  is_zero_eq _ := rfl
  degree_spec p h := by
    have h' : p.natDegree ≤ Usize.max := le_of_lt h
    simp only [model_poly, model_degree, dite_eq_left h', WP.spec_ok, UScalar.ofNatCore_val_eq,
      id_eq]

end

/-- **The assumptions are consistent.** For every field there are instances of the two traits,
with `F[X]` itself as the polynomial type and `toPoly` the identity, that satisfy
`LawfulVField` and `LawfulVPoly`. -/
theorem lawful_consistent (F : Type) [Field F] [DecidableEq F] :
    ∃ (fi : common.verified.VField F) (pi : common.verified.VPoly F[X] F),
      LawfulVField fi ∧ ∃ L : LawfulVPoly pi, L.toPoly = id := by
  exact ⟨model_field F, model_poly F, model_field_lawful F, model_poly_lawful F, rfl⟩

end Hbmpc.Code
