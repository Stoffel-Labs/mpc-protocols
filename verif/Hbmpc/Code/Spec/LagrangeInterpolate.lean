module
public import Hbmpc.Code.Basic
@[expose] public section

/-!
# `lagrange_interpolate`

`kernel::lagrange_interpolate` returns the polynomial of degree below `xs.len()` through the
points `(xs[j], ys[j])`: Mathlib's `Lagrange.interpolate`. It succeeds exactly when the two
slices have the same length and the `xs` are distinct.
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

/-! ## The two products built by the inner loop -/

/-- The numerator of the `j`-th basis polynomial after `m` rounds of the inner loop: the
product of `X - xs[k]` over `k < m`, `k ≠ j`. -/
noncomputable def lagrange_interpolate_num (xs : List F) (j m : ℕ) : F[X] :=
  ∏ k ∈ (Finset.range m).erase j, (X - C (xs[k]!))

/-- The denominator of the `j`-th basis polynomial after `m` rounds of the inner loop: the
product of `xs[j] - xs[k]` over `k < m`, `k ≠ j`. -/
noncomputable def lagrange_interpolate_den (xs : List F) (j m : ℕ) : F :=
  ∏ k ∈ (Finset.range m).erase j, (xs[j]! - xs[k]!)

theorem lagrange_interpolate_num_zero (xs : List F) (j : ℕ) :
    lagrange_interpolate_num xs j 0 = 1 := by
  simp [lagrange_interpolate_num]

theorem lagrange_interpolate_den_zero (xs : List F) (j : ℕ) :
    lagrange_interpolate_den xs j 0 = 1 := by
  simp [lagrange_interpolate_den]

theorem lagrange_interpolate_num_succ_of_ne (xs : List F) {j m : ℕ} (h : m ≠ j) :
    lagrange_interpolate_num xs j (m + 1) =
      lagrange_interpolate_num xs j m * (X - C (xs[m]!)) := by
  unfold lagrange_interpolate_num
  rw [Finset.range_add_one, Finset.erase_insert_of_ne h, Finset.prod_insert (by simp), mul_comm]

theorem lagrange_interpolate_den_succ_of_ne (xs : List F) {j m : ℕ} (h : m ≠ j) :
    lagrange_interpolate_den xs j (m + 1) =
      lagrange_interpolate_den xs j m * (xs[j]! - xs[m]!) := by
  unfold lagrange_interpolate_den
  rw [Finset.range_add_one, Finset.erase_insert_of_ne h, Finset.prod_insert (by simp), mul_comm]

theorem lagrange_interpolate_num_succ_self (xs : List F) (j : ℕ) :
    lagrange_interpolate_num xs j (j + 1) = lagrange_interpolate_num xs j j := by
  unfold lagrange_interpolate_num
  rw [Finset.range_add_one, Finset.erase_insert (by simp), Finset.erase_eq_of_notMem (by simp)]

theorem lagrange_interpolate_den_succ_self (xs : List F) (j : ℕ) :
    lagrange_interpolate_den xs j (j + 1) = lagrange_interpolate_den xs j j := by
  unfold lagrange_interpolate_den
  rw [Finset.range_add_one, Finset.erase_insert (by simp), Finset.erase_eq_of_notMem (by simp)]

/-- One term of the sum the outer loop builds is one term of `Lagrange.interpolate`. -/
theorem lagrange_interpolate_term (xs ys : List F) (n j : ℕ) :
    C (ys[j]! * (lagrange_interpolate_den xs j n)⁻¹) * lagrange_interpolate_num xs j n =
      C (ys[j]!) * Lagrange.basis (Finset.range n) (fun i => xs[i]!) j := by
  have h : ∏ k ∈ (Finset.range n).erase j, C (xs[j]! - xs[k]!)⁻¹ =
      C (∏ k ∈ (Finset.range n).erase j, (xs[j]! - xs[k]!))⁻¹ := by
    rw [← Finset.prod_inv_distrib, map_prod]
  unfold lagrange_interpolate_den lagrange_interpolate_num Lagrange.basis Lagrange.basisDivisor
  rw [Finset.prod_mul_distrib, h, C_mul, mul_assoc]

/-- A denominator vanishes exactly when its point is repeated. -/
theorem lagrange_interpolate_den_eq_zero_iff (xs : List F) (j n : ℕ) :
    lagrange_interpolate_den xs j n = 0 ↔ ∃ k, k < n ∧ k ≠ j ∧ xs[j]! = xs[k]! := by
  unfold lagrange_interpolate_den
  rw [Finset.prod_eq_zero_iff]
  constructor
  · rintro ⟨k, hk, h⟩
    rw [Finset.mem_erase, Finset.mem_range] at hk
    exact ⟨k, hk.2, hk.1, sub_eq_zero.mp h⟩
  · rintro ⟨k, hk, hkj, h⟩
    exact ⟨k, by rw [Finset.mem_erase, Finset.mem_range]; exact ⟨hkj, hk⟩, sub_eq_zero.mpr h⟩

/-- The points are distinct exactly when no denominator vanishes. -/
theorem lagrange_interpolate_nodup_iff (xs : List F) :
    xs.Nodup ↔ ∀ j, j < xs.length → lagrange_interpolate_den xs j xs.length ≠ 0 := by
  constructor
  · intro hnd j hj h0
    obtain ⟨k, hk, hkj, h⟩ := (lagrange_interpolate_den_eq_zero_iff xs j xs.length).mp h0
    rw [← List.Inhabited_getElem_eq_getElem! xs j hj,
      ← List.Inhabited_getElem_eq_getElem! xs k hk] at h
    exact hkj (hnd.getElem_inj_iff.mp h).symm
  · intro h
    rw [List.Nodup, List.pairwise_iff_getElem]
    intro i k hi hk hik heq
    apply h i hi
    rw [lagrange_interpolate_den_eq_zero_iff]
    refine ⟨k, hk, by omega, ?_⟩
    rw [← List.Inhabited_getElem_eq_getElem! xs i hi,
      ← List.Inhabited_getElem_eq_getElem! xs k hk]
    exact heq

/-! ## The inner loop -/

/-- The inner loop, started after `m` rounds, returns the full numerator and denominator of
the `j`-th basis polynomial. -/
theorem lagrange_interpolate_loop0_loop0_spec (xs : Slice F) (j : Std.Usize) (numerator : P)
    (denominator : F) (m : Std.Usize) (hj : j.val < xs.length) (hm : m.val ≤ xs.length)
    (hnum : L.toPoly numerator = lagrange_interpolate_num xs.val j.val m.val)
    (hden : denominator = lagrange_interpolate_den xs.val j.val m.val) :
    kernel.lagrange_interpolate_loop0_loop0 fi pi xs j numerator denominator m ⦃ num den =>
      L.toPoly num = lagrange_interpolate_num xs.val j.val xs.length ∧
      den = lagrange_interpolate_den xs.val j.val xs.length ⦄ := by
  unfold kernel.lagrange_interpolate_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : P × F × Std.Usize) => xs.length - p.2.2.val)
    (inv := fun p => p.2.2.val ≤ xs.length ∧
      L.toPoly p.1 = lagrange_interpolate_num xs.val j.val p.2.2.val ∧
      p.2.1 = lagrange_interpolate_den xs.val j.val p.2.2.val)
  · rintro ⟨numerator, denominator, m⟩ ⟨hm, hnum, hden⟩
    simp only at hm hnum hden ⊢
    unfold kernel.lagrange_interpolate_loop0_loop0.body
    step*
    have hmlt : m.val < xs.length := by scalar_tac
    split
    · have hmj : m.val ≠ j.val := by scalar_tac
      step as ⟨t, ht⟩
      step as ⟨t1, ht1⟩
      step as ⟨num2, hnum2⟩
      step as ⟨t2, ht2⟩
      step as ⟨t3, ht3⟩
      step as ⟨den2, hden2⟩
      step as ⟨m1, hm1⟩
      have ht' : t = xs.val[m.val]! := by rw [ht, List.Inhabited_getElem_eq_getElem! _ _ hmlt]
      have ht2' : t2 = xs.val[j.val]! := by rw [ht2, List.Inhabited_getElem_eq_getElem! _ _ hj]
      rw [hm1]
      refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
      · rw [lagrange_interpolate_num_succ_of_ne _ hmj, hnum2, hnum, ht1, ht']
      · rw [lagrange_interpolate_den_succ_of_ne _ hmj, hden2, hden, ht3, ht2', ht']
    · have hmj : m.val = j.val := by scalar_tac
      step as ⟨m1, hm1⟩
      rw [hm1, hmj]
      rw [hmj] at hnum hden
      refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
      · rw [lagrange_interpolate_num_succ_self]; exact hnum
      · rw [lagrange_interpolate_den_succ_self]; exact hden
  · exact ⟨hm, hnum, hden⟩

/-! ## The outer loop -/

/-- The invariant of the outer loop after `j` rounds. While `failed` is unset, `result` is the
sum of the first `j` terms of `Lagrange.interpolate` and the first `j` denominators are
nonzero. Once `failed` is set, some denominator is zero. -/
def lagrange_interpolate_inv (xs ys : List F) (result : F[X]) (failed : Bool) (j : ℕ) : Prop :=
  (failed = true → ∃ i, i < xs.length ∧ lagrange_interpolate_den xs i xs.length = 0) ∧
  (failed = false →
    result = ∑ i ∈ Finset.range j,
      C (ys[i]!) * Lagrange.basis (Finset.range xs.length) (fun i => xs[i]!) i ∧
    ∀ i, i < j → lagrange_interpolate_den xs i xs.length ≠ 0)

/-- A zero denominator sets `failed`. -/
theorem lagrange_interpolate_inv_fail {xs : List F} {j : ℕ} (ys : List F) (result : F[X])
    (j' : ℕ) (hj : j < xs.length) (h0 : lagrange_interpolate_den xs j xs.length = 0) :
    lagrange_interpolate_inv xs ys result true j' :=
  ⟨fun _ => ⟨j, hj, h0⟩, fun h => by cases h⟩

/-- A nonzero denominator adds one term to the sum. -/
theorem lagrange_interpolate_inv_step {xs ys : List F} {result : F[X]} {j : ℕ}
    (h : lagrange_interpolate_inv xs ys result false j)
    (h0 : lagrange_interpolate_den xs j xs.length ≠ 0) :
    lagrange_interpolate_inv xs ys
      (result + C (ys[j]! * (lagrange_interpolate_den xs j xs.length)⁻¹) *
        lagrange_interpolate_num xs j xs.length) false (j + 1) := by
  obtain ⟨hres, hne⟩ := h.2 rfl
  refine ⟨fun h => (by cases h), fun _ => ⟨?_, ?_⟩⟩
  · rw [Finset.sum_range_succ, hres, lagrange_interpolate_term]
  · intro i hi
    rcases Nat.lt_succ_iff_lt_or_eq.mp hi with hi | rfl
    · exact hne i hi
    · exact h0

/-- The outer loop, started after `j` rounds, maintains its invariant up to `xs.len()`. -/
theorem lagrange_interpolate_loop0_spec (xs ys : Slice F) (result : P) (failed : Bool)
    (j : Std.Usize) (hlen : xs.length = ys.length) (hj : j.val ≤ xs.length)
    (hinv : lagrange_interpolate_inv xs.val ys.val (L.toPoly result) failed j.val) :
    kernel.lagrange_interpolate_loop0 fi pi xs ys result failed j ⦃ res fl =>
      (fl = true → ∃ i, i < xs.length ∧ lagrange_interpolate_den xs.val i xs.length = 0) ∧
      (fl = false →
        lagrange_interpolate_inv xs.val ys.val (L.toPoly res) false xs.length) ⦄ := by
  unfold kernel.lagrange_interpolate_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : P × Bool × Std.Usize) => xs.length - p.2.2.val)
    (inv := fun p => p.2.2.val ≤ xs.length ∧
      lagrange_interpolate_inv xs.val ys.val (L.toPoly p.1) p.2.1 p.2.2.val)
  · rintro ⟨result, failed, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    unfold kernel.lagrange_interpolate_loop0.body
    step*
    · -- `failed` is already set: the loop stops
      exact ⟨fun _ => hinv.1 ‹failed = true›, fun h => (by cases h)⟩
    · -- one more round
      have hf : failed = false := by simpa using ‹¬failed = true›
      subst hf
      have hjlt : j.val < xs.length := by scalar_tac
      step with lagrange_interpolate_loop0_loop0_spec as ⟨num, den, hnum, hden⟩
      case hnum =>
        rw [numerator_post, y_post, t_post]
        simp [lagrange_interpolate_num_zero, alloc.slice.Slice.into_vec, Array.to_slice,
          Array.make, alloc.vec.Vec.val, Slice.from_val]
      case hden =>
        rw [t_post]
        simp [lagrange_interpolate_den_zero]
      step as ⟨o, ho⟩
      by_cases hd : den = 0
      · -- zero denominator: set `failed`
        simp only [hd, ↓reduceIte] at ho
        subst ho
        simp only
        step as ⟨j1, hj1⟩
        rw [hj1]
        rw [hden] at hd
        exact ⟨by scalar_tac, lagrange_interpolate_inv_fail _ _ _ hjlt hd, by scalar_tac⟩
      · -- nonzero denominator: add the term
        simp only [hd, ↓reduceIte] at ho
        subst ho
        simp only
        step as ⟨t1, ht1⟩
        step as ⟨t2, ht2⟩
        step as ⟨t3, ht3⟩
        step as ⟨res2, hres2⟩
        step as ⟨j1, hj1⟩
        have ht1' : t1 = ys.val[j.val]! := by
          rw [ht1, List.Inhabited_getElem_eq_getElem! _ _ (by scalar_tac)]
        rw [hj1, hres2, ht3, ht2, ht1', hnum, hden]
        rw [hden] at hd
        exact ⟨by scalar_tac, lagrange_interpolate_inv_step hinv hd, by scalar_tac⟩
    · -- past the last point: the loop stops
      have hjn : j.val = xs.length := by scalar_tac
      rw [hjn] at hinv
      exact ⟨hinv.1, fun hf => by rw [hf] at hinv; exact hinv⟩
  · exact ⟨hj, hinv⟩

/-- `lagrange_interpolate` returns the Lagrange interpolant, and it succeeds whenever the
lengths agree and the points are distinct. -/
@[step] theorem lagrange_interpolate_spec (xs ys : Slice F) :
    kernel.lagrange_interpolate fi pi xs ys ⦃ r =>
      (∀ g, r = core.result.Result.Ok g →
        xs.length = ys.length ∧ xs.val.Nodup ∧
        L.toPoly g = Lagrange.interpolate (Finset.range xs.length)
          (fun i => xs.val[i]!) (fun i => ys.val[i]!)) ∧
      (xs.length = ys.length → xs.val.Nodup → ∃ g, r = core.result.Result.Ok g) ⦄ := by
  unfold kernel.lagrange_interpolate
  step*
  have hlen : xs.length = ys.length := by scalar_tac
  have hinv0 : lagrange_interpolate_inv xs.val ys.val (L.toPoly result) false (0#usize).val := by
    refine ⟨fun h => (by cases h), fun _ => ⟨?_, fun i hi => (by simp at hi)⟩⟩
    rw [result_post]
    simp
  step with lagrange_interpolate_loop0_spec as ⟨res, fl, hfail, hok⟩
  cases fl
  · -- no denominator was zero: the points are distinct and the sum is complete
    obtain ⟨hres, hne⟩ := (hok rfl).2 rfl
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    refine ⟨fun g hg => ?_, fun _ _ => ⟨res, rfl⟩⟩
    cases hg
    refine ⟨hlen, (lagrange_interpolate_nodup_iff xs.val).mpr hne, ?_⟩
    rw [hres, Lagrange.interpolate_apply]
  · -- some denominator was zero: the points are not distinct
    obtain ⟨i, hi, h0⟩ := hfail rfl
    simp only [↓reduceIte, WP.spec_ok]
    refine ⟨fun g hg => (by cases hg), fun _ hnd => ?_⟩
    exact absurd h0 ((lagrange_interpolate_nodup_iff xs.val).mp hnd i hi)

end Hbmpc.Code
