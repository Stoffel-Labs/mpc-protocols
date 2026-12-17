module
public import Hbmpc.Code.Lawful
public import Mathlib.LinearAlgebra.Lagrange
@[expose] public section

/-!
# Shared definitions for the proofs about `kernel.rs`

* `@[step]` specifications of the `VField` / `VPoly` operations, derived from the assumptions
  in `Hbmpc.Code.Lawful`. They let the `step` tactic walk through the generated code.
* Facts about `ofCoeffs` (a list of coefficients read as a polynomial).
* `matchCount`: how many shares lie on a polynomial. This is the quantity the decoder compares
  with `degree + t + 1` on every acceptance path.
* The specifications of the two smallest kernel functions, `x_minus` and `copy_coeffs`, which
  also serve as the template for every other proof in this directory.
-/

open Aeneas Aeneas.Std Result
open Polynomial
open stoffelcrypto
open stoffelcrypto.honeybadger.robust_interpolate

namespace Hbmpc.Code

/-- Out-of-range list lookups (`l[i]!`) on field elements return `0`. No statement in this
directory depends on that value: every lookup that matters is in range. -/
scoped instance (priority := low) instInhabitedOfZero {F : Type} [Zero F] : Inhabited F := ⟨0⟩

variable {F P : Type} [Field F]

/-! ## Coefficient lists as polynomials -/

@[simp] theorem ofCoeffs_nil : ofCoeffs ([] : List F) = 0 := rfl

@[simp] theorem ofCoeffs_cons (a : F) (l : List F) :
    ofCoeffs (a :: l) = C a + X * ofCoeffs l := rfl

/-- The `i`-th coefficient of `ofCoeffs l` is `l[i]`, and `0` past the end of the list. -/
theorem coeff_ofCoeffs (l : List F) (i : ℕ) : (ofCoeffs l).coeff i = l.getD i 0 := by
  induction l generalizing i with
  | nil => simp
  | cons a l ih =>
    cases i with
    | zero => simp
    | succ i => simp [ih, coeff_C_succ]

theorem ofCoeffs_append (l₁ l₂ : List F) :
    ofCoeffs (l₁ ++ l₂) = ofCoeffs l₁ + X ^ l₁.length * ofCoeffs l₂ := by
  induction l₁ with
  | nil => simp
  | cons a l ih => simp [ih, pow_succ]; ring

/-- Appending one coefficient adds one monomial. -/
theorem ofCoeffs_concat (l : List F) (a : F) :
    ofCoeffs (l ++ [a]) = ofCoeffs l + C a * X ^ l.length := by
  rw [ofCoeffs_append]; simp

/-- A list of `n` coefficients is a polynomial of degree below `n`. -/
theorem degree_ofCoeffs_lt (l : List F) : (ofCoeffs l).degree < l.length := by
  rw [degree_lt_iff_coeff_zero]
  intro m hm
  rw [coeff_ofCoeffs]
  exact List.getD_eq_default _ _ (by exact_mod_cast hm)

/-- A coefficient list with no trailing zero has at most `natDegree + 1` entries. -/
theorem length_le_natDegree_ofCoeffs (l : List F) (h : l.getLast? ≠ some 0) :
    l.length ≤ (ofCoeffs l).natDegree + 1 := by
  rcases List.eq_nil_or_concat l with rfl | ⟨l', a, rfl⟩
  · simp
  · have ha : a ≠ 0 := by
      intro h0
      apply h
      simp [h0]
    have hc : (ofCoeffs (l' ++ [a])).coeff l'.length = a := by
      rw [coeff_ofCoeffs]
      simp
    have hle : l'.length ≤ (ofCoeffs (l' ++ [a])).natDegree :=
      le_natDegree_of_ne_zero (by rw [hc]; exact ha)
    rw [List.concat_eq_append]
    simp only [List.length_append, List.length_singleton]
    omega

theorem natDegree_ofCoeffs_le (l : List F) : (ofCoeffs l).natDegree ≤ l.length - 1 := by
  rcases l with _ | ⟨a, l⟩
  · simp
  · have h := degree_ofCoeffs_lt (a :: l)
    have h' : (ofCoeffs (a :: l)).natDegree < (a :: l).length := by
      by_cases h0 : ofCoeffs (a :: l) = 0
      · simp [h0]
      · exact (natDegree_lt_iff_degree_lt h0).mpr h
    simp at h' ⊢
    omega

/-! ## Products of linear factors -/

/-- The product of `X - x` over the list: the polynomial that vanishes exactly on `xs`. -/
noncomputable def nodal (xs : List F) : F[X] := (xs.map fun x => X - C x).prod

variable [DecidableEq F]

/-! ## Specifications of the field operations -/

section field
variable {fi : common.verified.VField F} [LawfulVField fi]

@[step] theorem VField.zero_spec : fi.zero ⦃ r => r = 0 ⦄ := by
  simp [LawfulVField.zero_eq]

@[step] theorem VField.one_spec : fi.one ⦃ r => r = 1 ⦄ := by
  simp [LawfulVField.one_eq]

@[step] theorem VField.add_spec (a b : F) : fi.add a b ⦃ r => r = a + b ⦄ := by
  simp [LawfulVField.add_eq]

@[step] theorem VField.sub_spec (a b : F) : fi.sub a b ⦃ r => r = a - b ⦄ := by
  simp [LawfulVField.sub_eq]

@[step] theorem VField.mul_spec (a b : F) : fi.mul a b ⦃ r => r = a * b ⦄ := by
  simp [LawfulVField.mul_eq]

@[step] theorem VField.neg_spec (a : F) : fi.neg a ⦃ r => r = -a ⦄ := by
  simp [LawfulVField.neg_eq]

@[step] theorem VField.inv_spec (a : F) :
    fi.inv a ⦃ r => r = if a = 0 then none else some a⁻¹ ⦄ := by
  simp [LawfulVField.inv_eq]

@[step] theorem VField.from_u64_spec (x : Std.U64) :
    fi.from_u64 x ⦃ r => r = ((x.val : ℕ) : F) ⦄ := by
  simp [LawfulVField.from_u64_eq]

@[step] theorem VField.eq_spec (a b : F) :
    fi.corecmpPartialEqInst.eq a b ⦃ r => r = decide (a = b) ⦄ := by
  simp [LawfulVField.eq_eq]

@[step] theorem VField.ne_spec (a b : F) :
    fi.corecmpPartialEqInst.ne a b ⦃ r => r = decide (a ≠ b) ⦄ := by
  simp [LawfulVField.ne_eq]

/-- Cloning a field element returns it. This is the side condition of `vec![x; n]`
(`alloc.vec.from_elem_global_spec`). -/
theorem VField.clone_eq (a : F) : fi.coremarkerCopyInst.cloneInst.clone a = ok a :=
  LawfulVField.clone_eq a

end field

/-! ## Specifications of the polynomial operations -/

section poly
variable {pi : common.verified.VPoly P F} [L : LawfulVPoly pi]

@[step] theorem VPoly.from_coeffs_spec (v : alloc.vec.Vec F) :
    pi.from_coeffs v ⦃ p => L.toPoly p = ofCoeffs v.val ⦄ := L.from_coeffs_spec v

@[step] theorem VPoly.coeffs_spec (p : P) (hfit : (L.toPoly p).natDegree < Std.Usize.max) :
    pi.coeffs p ⦃ s => ofCoeffs s.val = L.toPoly p ⦄ :=
  WP.spec_mono (L.coeffs_spec p hfit) fun _ h => h.1

/-- `coeffs`, with the fact that the list has no trailing zero. Not a `@[step]` lemma: use it
with `step with` where the length of the list matters. -/
theorem VPoly.coeffs_spec_normalized (p : P) (hfit : (L.toPoly p).natDegree < Std.Usize.max) :
    pi.coeffs p ⦃ s => ofCoeffs s.val = L.toPoly p ∧ s.val.getLast? ≠ some 0 ⦄ :=
  L.coeffs_spec p hfit

@[step] theorem VPoly.add_spec (p q : P) :
    pi.add p q ⦃ r => L.toPoly r = L.toPoly p + L.toPoly q ⦄ := L.add_spec p q

@[step] theorem VPoly.sub_spec (p q : P) :
    pi.sub p q ⦃ r => L.toPoly r = L.toPoly p - L.toPoly q ⦄ := L.sub_spec p q

@[step] theorem VPoly.mul_spec (p q : P) :
    pi.mul p q ⦃ r => L.toPoly r = L.toPoly p * L.toPoly q ⦄ := L.mul_spec p q

@[step] theorem VPoly.mul_scalar_spec (p : P) (c : F) :
    pi.mul_scalar p c ⦃ r => L.toPoly r = C c * L.toPoly p ⦄ := L.mul_scalar_spec p c

@[step] theorem VPoly.div_rem_spec (p q : P) :
    pi.div_rem p q ⦃ r =>
      match r with
      | none => L.toPoly q = 0
      | some (a, b) =>
        L.toPoly q ≠ 0 ∧ L.toPoly a = L.toPoly p / L.toPoly q ∧
          L.toPoly b = L.toPoly p % L.toPoly q ⦄ := L.div_rem_spec p q

@[step] theorem VPoly.eval_spec (p : P) (x : F) :
    pi.eval p x ⦃ r => r = (L.toPoly p).eval x ⦄ := by
  simp [L.eval_eq]

@[step] theorem VPoly.is_zero_spec (p : P) :
    pi.is_zero p ⦃ r => r = decide (L.toPoly p = 0) ⦄ := by
  simp [L.is_zero_eq]

@[step] theorem VPoly.degree_spec (p : P) (hfit : (L.toPoly p).natDegree < Std.Usize.max) :
    pi.degree p ⦃ d => d.val = (L.toPoly p).natDegree ⦄ := L.degree_spec p hfit

end poly

/-! ## Counting the shares that lie on a polynomial -/

/-- How many of the first `len` shares lie on `Q`. Share `j` is the value `vals[j]`, claimed
for the evaluation point `pts[ids[j]]` of party `ids[j]`. -/
noncomputable def matchCount (Q : F[X]) (pts : List F) (ids : List Std.Usize) (vals : List F)
    (len : ℕ) : ℕ :=
  ((Finset.range len).filter fun j => Q.eval (pts[(ids[j]!).val]!) = vals[j]!).card

theorem matchCount_mono (Q : F[X]) (pts : List F) (ids : List Std.Usize) (vals : List F)
    {len len' : ℕ} (h : len ≤ len') :
    matchCount Q pts ids vals len ≤ matchCount Q pts ids vals len' := by
  unfold matchCount
  apply Finset.card_le_card
  intro j hj
  simp only [Finset.mem_filter, Finset.mem_range] at hj ⊢
  exact ⟨by omega, hj.2⟩

theorem matchCount_le (Q : F[X]) (pts : List F) (ids : List Std.Usize) (vals : List F)
    (len : ℕ) : matchCount Q pts ids vals len ≤ len := by
  unfold matchCount
  exact (Finset.card_filter_le _ _).trans (by simp)

theorem matchCount_succ (Q : F[X]) (pts : List F) (ids : List Std.Usize) (vals : List F)
    (len : ℕ) :
    matchCount Q pts ids vals (len + 1) =
      matchCount Q pts ids vals len +
        if Q.eval (pts[(ids[len]!).val]!) = vals[len]! then 1 else 0 := by
  unfold matchCount
  rw [Finset.range_add_one, Finset.filter_insert]
  split_ifs with h
  · rw [Finset.card_insert_of_notMem (by simp)]
  · simp

/-! ## Sizes -/

/-- The number of parties is small enough that the decoder's index arithmetic cannot overflow
a `usize`. Any `n` below `2^16` satisfies it on every platform. -/
def SizeOk (n : ℕ) : Prop := n * n + 2 * n ≤ Std.Usize.max

/-! ## The two smallest kernel functions -/

section small
variable {fi : common.verified.VField F} [LawfulVField fi]
variable {pi : common.verified.VPoly P F} [L : LawfulVPoly pi]

/-- `x_minus a` is the polynomial `X - a`. -/
@[step] theorem x_minus_spec (a : F) :
    kernel.x_minus fi pi a ⦃ p => L.toPoly p = X - C a ⦄ := by
  unfold kernel.x_minus
  step*
  simp [p_post, y_post, t_post, t1_post, alloc.slice.Slice.into_vec, Array.to_slice, Array.make,
    alloc.vec.Vec.val, Slice.from_val]
  ring

omit [Field F] [DecidableEq F] in
/-- The loop of `copy_coeffs`: once `out` holds the first `i` coefficients, the loop returns
all of them. -/
theorem copy_coeffs_loop_spec (coeffs : Slice F) (out : alloc.vec.Vec F) (i : Std.Usize)
    (hi : i.val ≤ coeffs.length) (hout : out.val = coeffs.val.take i.val) :
    kernel.copy_coeffs_loop coeffs out i ⦃ r => r.val = coeffs.val ⦄ := by
  unfold kernel.copy_coeffs_loop
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => coeffs.length - p.2.val)
    (inv := fun p => p.2.val ≤ coeffs.length ∧ p.1.val = coeffs.val.take p.2.val)
  · rintro ⟨out, i⟩ ⟨hi, hout⟩
    simp only
    unfold kernel.copy_coeffs_loop.body
    step*
    · simp at hi hout
      split_conjs
      · scalar_tac
      · simp [out1_post, hout, t_post, i2_post]
      · scalar_tac
    · simp at hi hout
      have : i.val = coeffs.length := by scalar_tac
      simp [hout, this]
  · exact ⟨hi, hout⟩

omit [LawfulVField fi] in
/-- `copy_coeffs` returns the coefficients of its argument. -/
@[step] theorem copy_coeffs_spec (poly : P)
    (hfit : (L.toPoly poly).natDegree < Std.Usize.max) :
    kernel.copy_coeffs fi pi poly ⦃ v => ofCoeffs v.val = L.toPoly poly ⦄ := by
  unfold kernel.copy_coeffs
  step
  step with copy_coeffs_loop_spec
  case hout => simp
  rw [v_post, coeffs_post]

omit [LawfulVField fi] in
/-- `copy_coeffs`, with the fact that the list has no trailing zero. -/
theorem copy_coeffs_spec_normalized (poly : P)
    (hfit : (L.toPoly poly).natDegree < Std.Usize.max) :
    kernel.copy_coeffs fi pi poly ⦃ v =>
      ofCoeffs v.val = L.toPoly poly ∧ v.val.getLast? ≠ some 0 ⦄ := by
  unfold kernel.copy_coeffs
  step with VPoly.coeffs_spec_normalized as ⟨coeffs, coeffs_post, coeffs_last⟩
  step with copy_coeffs_loop_spec
  case hout => simp
  rw [v_post]
  exact ⟨coeffs_post, coeffs_last⟩

end small

end Hbmpc.Code
