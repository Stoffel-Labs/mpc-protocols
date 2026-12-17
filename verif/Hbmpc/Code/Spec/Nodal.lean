module
public import Hbmpc.Code.Basic
@[expose] public section

/-!
# The product `A(X) = ∏ (X - x)` and the Lagrange basis built from it

Pure mathematics used by `robust_interpolate_fnt` and `batch_recover_secret`, which both build
`A`, its derivative, and the quotients `A / (X - x)`: the Lagrange basis polynomial of a point
`x` is `A / ((X - x) · A'(x))`.
-/

set_option linter.unusedSectionVars false

open Aeneas Aeneas.Std
open Polynomial

namespace Hbmpc.Code

variable {F : Type} [Field F]

/-- One more point multiplies the product by one more linear factor. -/
theorem nodal_concat (l : List F) (x : F) : nodal (l ++ [x]) = nodal l * (X - C x) := by
  simp [nodal]

/-- The product over the first `i + 1` points. -/
theorem nodal_take_succ (l : List F) (i : ℕ) (hi : i < l.length) :
    nodal (l.take (i + 1)) = nodal (l.take i) * (X - C l[i]) := by
  rw [List.take_succ_eq_append_getElem hi, nodal_concat]

/-- A product of `n` linear factors has degree at most `n`. -/
theorem natDegree_nodal_le (l : List F) : (nodal l).natDegree ≤ l.length := by
  induction l with
  | nil => simp [nodal]
  | cons x l ih =>
    have h : nodal (x :: l) = (X - C x) * nodal l := by simp [nodal]
    rw [h]
    calc ((X - C x) * nodal l).natDegree ≤ (X - C x).natDegree + (nodal l).natDegree :=
          natDegree_mul_le
      _ ≤ 1 + l.length := by rw [natDegree_X_sub_C]; omega
      _ = (x :: l).length := by simp only [List.length_cons]; omega

/-- Dividing the product by one linear factor leaves degree below the number of points. -/
theorem natDegree_nodal_div_le (xs : List F) (x : F) :
    (nodal xs / (X - C x)).natDegree ≤ xs.length - 1 := by
  rw [← divByMonic_eq_div _ (monic_X_sub_C x), natDegree_divByMonic _ (monic_X_sub_C x),
    natDegree_X_sub_C]
  have h := natDegree_nodal_le xs
  omega

/-- Every linear factor divides the product. -/
theorem dvd_nodal (l : List F) (x : F) (hx : x ∈ l) : (X - C x) ∣ nodal l := by
  unfold nodal
  exact List.dvd_prod (List.mem_map_of_mem hx)

/-- The product vanishes exactly on the points of the list. -/
theorem eval_nodal_eq_zero_iff (l : List F) (x : F) : (nodal l).eval x = 0 ↔ x ∈ l := by
  induction l with
  | nil => simp [nodal]
  | cons a l ih =>
    have hcons : nodal (a :: l) = (X - C a) * nodal l := by simp [nodal]
    rw [hcons, eval_mul, mul_eq_zero, ih]
    simp [sub_eq_zero]

/-- The derivative of a product of distinct linear factors does not vanish at any of its
roots: at a root, it is the product of the differences with the other roots. -/
theorem derivative_nodal_ne_zero (l : List F) (hl : l.Nodup) :
    ∀ x ∈ l, (derivative (nodal l)).eval x ≠ 0 := by
  induction l with
  | nil => simp
  | cons a l ih =>
    have hcons : nodal (a :: l) = (X - C a) * nodal l := by simp [nodal]
    rw [List.nodup_cons] at hl
    obtain ⟨ha, hl⟩ := hl
    intro x hx
    rw [hcons, derivative_mul]
    simp only [derivative_sub, derivative_X, derivative_C, sub_zero, one_mul, eval_add, eval_mul,
      eval_sub, eval_X, eval_C]
    rcases List.mem_cons.mp hx with rfl | hx'
    · -- at the new root, only the term without the new factor survives
      rw [sub_self, zero_mul, add_zero]
      exact fun h => ha ((eval_nodal_eq_zero_iff l x).mp h)
    · -- at an old root, only the term with the new factor survives
      have h0 : (nodal l).eval x = 0 := (eval_nodal_eq_zero_iff l x).mpr hx'
      have hxa : x ≠ a := by
        rintro rfl
        exact ha hx'
      rw [h0, zero_add]
      exact mul_ne_zero (sub_ne_zero.mpr hxa) (ih hl x hx')

/-- `X - x` times the quotient of the product by `X - x` is the product, when `x` is one of
the points. -/
theorem mul_nodal_div (xs : List F) (x : F) (hx : x ∈ xs) :
    (X - C x) * (nodal xs / (X - C x)) = nodal xs :=
  EuclideanDomain.mul_div_cancel' (X_sub_C_ne_zero x) (dvd_nodal xs x hx)

/-- At its own point, the quotient takes the value of the derivative of the product. -/
theorem eval_nodal_div_self (xs : List F) (x : F) (hx : x ∈ xs) :
    (nodal xs / (X - C x)).eval x = (derivative (nodal xs)).eval x := by
  conv_rhs => rw [← mul_nodal_div xs x hx]
  simp [derivative_mul]

/-- At any other point of the list, the quotient vanishes. -/
theorem eval_nodal_div_other (xs : List F) (x z : F) (hx : x ∈ xs) (hz : z ∈ xs)
    (hne : z ≠ x) : (nodal xs / (X - C x)).eval z = 0 := by
  have h := congrArg (eval z) (mul_nodal_div xs x hx)
  rw [eval_mul, (eval_nodal_eq_zero_iff xs z).mpr hz] at h
  simp only [eval_sub, eval_X, eval_C] at h
  exact (mul_eq_zero.mp h).resolve_left (sub_ne_zero.mpr hne)

/-- The sum of `y_j / A'(x_j) * A / (X - x_j)` over distinct points `x_j` is the polynomial
of degree below their number that takes the values `y_j`: if `p` is such a polynomial, the sum
is `p`. -/
theorem lagrange_sum_eq (xs : List F) (hnd : xs.Nodup) (y : ℕ → F)
    (p : F[X]) (hp : p.natDegree < xs.length)
    (hy : ∀ j < xs.length, y j = p.eval xs[j]!) :
    ∑ j ∈ Finset.range xs.length,
      C (y j * ((derivative (nodal xs)).eval xs[j]!)⁻¹) * (nodal xs / (X - C xs[j]!)) = p := by
  have hmem : ∀ j < xs.length, xs[j]! ∈ xs := fun j hj => by
    rw [getElem!_pos xs j hj]
    exact List.getElem_mem hj
  have hinj : Set.InjOn (fun j => xs[j]!) (Finset.range xs.length : Set ℕ) := by
    intro i hi j hj hij
    simp only [Finset.coe_range, Set.mem_Iio] at hi hj
    simp only at hij
    rw [getElem!_pos xs i hi, getElem!_pos xs j hj] at hij
    exact hnd.getElem_inj_iff.mp hij
  refine eq_of_degrees_lt_of_eval_index_eq (Finset.range xs.length) hinj ?_ ?_ ?_
  · -- every quotient has degree below the number of points
    rw [Finset.card_range, ← mem_degreeLT]
    refine Submodule.sum_mem _ fun j hj => ?_
    rw [Finset.mem_range] at hj
    rw [← smul_eq_C_mul]
    refine Submodule.smul_mem _ _ ?_
    rw [mem_degreeLT]
    have h := natDegree_nodal_div_le xs (xs[j]!)
    have h' : (nodal xs / (X - C xs[j]!)).natDegree < xs.length := by omega
    exact lt_of_le_of_lt degree_le_natDegree (by exact_mod_cast h')
  · rw [Finset.card_range]
    exact lt_of_le_of_lt degree_le_natDegree (by exact_mod_cast hp)
  · intro i hi
    rw [Finset.mem_range] at hi
    rw [eval_finsetSum, Finset.sum_eq_single i]
    · rw [eval_mul, eval_C, eval_nodal_div_self xs _ (hmem i hi),
        inv_mul_cancel_right₀ (derivative_nodal_ne_zero xs hnd _ (hmem i hi)), hy i hi]
    · intro j hj hji
      rw [Finset.mem_range] at hj
      have hne : xs[i]! ≠ xs[j]! := fun h =>
        hji (hinj (by simpa using hj) (by simpa using hi) h.symm)
      rw [eval_mul, eval_nodal_div_other xs _ _ (hmem j hj) (hmem i hi) hne, mul_zero]
    · intro h
      exact absurd (Finset.mem_range.mpr hi) h

variable [DecidableEq F]

/-- When all the first `len` shares lie on `Q`, all of them are counted. -/
theorem matchCount_eq_of_all (Q : F[X]) (pts : List F) (ids : List Std.Usize) (vals : List F)
    (len : ℕ) (h : ∀ j < len, vals[j]! = Q.eval (pts[(ids[j]!).val]!)) :
    matchCount Q pts ids vals len = len := by
  unfold matchCount
  rw [Finset.filter_true_of_mem (fun j hj => (h j (Finset.mem_range.mp hj)).symm),
    Finset.card_range]

/-- Counting over the first `n` entries of the lists is counting over their first `n`
entries. -/
theorem matchCount_take (Q : F[X]) (pts : List F) (ids : List Std.Usize) (vals : List F)
    (n : ℕ) (hids : n ≤ ids.length) (hvals : n ≤ vals.length) :
    matchCount Q pts (ids.take n) (vals.take n) n = matchCount Q pts ids vals n := by
  unfold matchCount
  congr 1
  refine Finset.filter_congr fun j hj => ?_
  rw [Finset.mem_range] at hj
  rw [getElem!_pos (ids.take n) j (by simp; omega), getElem!_pos ids j (by omega),
    getElem!_pos (vals.take n) j (by simp; omega), getElem!_pos vals j (by omega)]
  simp

end Hbmpc.Code
