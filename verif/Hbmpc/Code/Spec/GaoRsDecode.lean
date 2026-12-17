module
public import Hbmpc.Code.Spec.LagrangeInterpolate
@[expose] public section

/-!
# `gao_rs_decode`: Reed-Solomon decoding with erasures

The statement here is the soundness half, and it is all that the security argument needs from
Gao's decoder: it always returns (no panic, no infinite loop), and a polynomial it returns has
fewer than `k` coefficients. Nothing is assumed about `g0_all`: a wrong `g0_all` can make the
decoder fail or return a useless polynomial, but every caller re-checks the result against the
shares before accepting it.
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

/-- The first loop of `gao_rs_decode` goes over the `n` positions: an erased position is counted
and its factor multiplied into the locator, a received one has its point and its value pushed
to `xs` and `ys`. The loop always returns; the count it returns is at most `n`, which is what
`n - erased_count` needs afterwards, and so is the number of received points. -/
theorem gao_rs_decode_loop0_spec (pts received : Slice F) (erased : Slice Bool) (n : Std.Usize)
    (erased_count : Std.Usize) (locator : P) (xs ys : alloc.vec.Vec F) (i : Std.Usize)
    (hpts : pts.length = n.val) (hreceived : received.length = n.val)
    (herased : erased.length = n.val) (hi : i.val ≤ n.val)
    (hcount : erased_count.val ≤ i.val) (hxs : xs.length ≤ i.val) (hys : ys.length ≤ i.val) :
    kernel.gao_rs_decode_loop0 fi pi pts received erased n erased_count locator xs ys i ⦃ r =>
      r.1.val ≤ n.val ∧ r.2.2.1.length ≤ n.val ⦄ := by
  unfold kernel.gao_rs_decode_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, _, _, _, i) :
      Std.Usize × P × alloc.vec.Vec F × alloc.vec.Vec F × Std.Usize) => n.val - i.val)
    (inv := fun (erased_count, _, xs, ys, i) =>
      i.val ≤ n.val ∧ erased_count.val ≤ i.val ∧ xs.length ≤ i.val ∧ ys.length ≤ i.val)
  · rintro ⟨erased_count, locator, xs, ys, i⟩ ⟨hi, hcount, hxs, hys⟩
    simp only
    unfold kernel.gao_rs_decode_loop0.body
    spec_split
    · -- `i < n`
      step as ⟨b, hb⟩
      split
      · -- `erased[i]`: the count grows by one, `xs` and `ys` are unchanged
        step*
      · -- otherwise `xs` and `ys` each grow by one
        step as ⟨x, hx⟩
        step as ⟨xs1, hxs1⟩
        step as ⟨y, hy⟩
        step as ⟨ys1, hys1⟩
        step as ⟨i1, hi1⟩
        have hxs1' : xs1.length = xs.length + 1 := by simp [hxs1]
        have hys1' : ys1.length = ys.length + 1 := by simp [hys1]
        scalar_tac
    · -- `i = n`: the loop returns
      simp only [step_simps]
      constructor <;> scalar_tac
  · exact ⟨hi, hcount, hxs, hys⟩

/-- The extended Euclid loop of `gao_rs_decode` always returns, and the remainder it returns has
degree at most that of the remainder it started from.

An iteration that does not stop either sets `failed` or replaces `r1` by `r0 % r1`, which is
zero or of smaller degree than `r1`. So the degree of `r1` never grows, and the following
quantity decreases: `0` once `failed` is set, `1` when `r1` is zero, and the degree of `r1`
plus `2` otherwise. The bound is what lets the loop ask for `r1.degree()` (a `usize`). -/
theorem gao_rs_decode_loop1_spec (threshold : Std.Usize) (r0 r1 t0 t1 : P) (failed : Bool)
    (hfit : (L.toPoly r1).natDegree < Std.Usize.max) :
    kernel.gao_rs_decode_loop1 pi threshold r0 r1 t0 t1 failed ⦃ r =>
      (L.toPoly r.1).natDegree ≤ (L.toPoly r1).natDegree ⦄ := by
  unfold kernel.gao_rs_decode_loop1
  have hB := hfit
  generalize hBdef : (L.toPoly r1).natDegree = B at hB ⊢
  have h1 : (L.toPoly r1).natDegree ≤ B := hBdef.le
  clear hfit hBdef
  apply loop.spec_decr_nat
    (measure := fun ((_, r1, _, _, failed) : P × P × P × P × Bool) =>
      if failed then 0 else if L.toPoly r1 = 0 then 1 else (L.toPoly r1).natDegree + 2)
    (inv := fun ((_, r1, _, _, _) : P × P × P × P × Bool) => (L.toPoly r1).natDegree ≤ B)
  · rintro ⟨r0, r1, t0, t1, failed⟩ h1
    simp only at h1 ⊢
    unfold kernel.gao_rs_decode_loop1.body
    spec_split
    · -- `failed`: the loop returns
      simp [h1]
    · step as ⟨b, hb⟩
      spec_split
      · -- `r1.is_zero()`: the loop returns
        simp [h1]
      · have hr1fit : (L.toPoly r1).natDegree < Std.Usize.max := lt_of_le_of_lt h1 hB
        step as ⟨d, hd⟩
        spec_split
        · -- `r1.degree() >= threshold`: one more division
          step as ⟨o, ho⟩
          rcases o with _ | ⟨quotient, remainder⟩
          · -- `None`: `failed` is set; `r1` is unchanged
            simp only [step_simps]
            exact ⟨h1, by split_ifs <;> omega⟩
          · -- `Some((quotient, remainder))`: the new `r1` is `r0 % r1`
            obtain ⟨hr1, -, hrem⟩ := ho
            step as ⟨t, ht⟩
            step as ⟨t2, ht2⟩
            simp only [Bool.false_eq_true, ite_false, hr1, hrem]
            split_ifs with h0
            · exact ⟨by rw [h0]; simp, by omega⟩
            · have hlt := natDegree_lt_natDegree h0 (degree_mod_lt (L.toPoly r0) hr1)
              exact ⟨by omega, by omega⟩
        · -- `r1.degree() < threshold`: the loop returns
          simp [h1]
  · exact h1

/-- `gao_rs_decode` always returns, and a polynomial it returns has degree below `k`. -/
@[step] theorem gao_rs_decode_spec (pts received : Slice F) (erased : Slice Bool) (k : Std.Usize)
    (g0_all : P) (hsize : 2 * pts.length ≤ Std.Usize.max) :
    kernel.gao_rs_decode fi pi pts received erased k g0_all ⦃ r =>
      ∀ Q, r = core.result.Result.Ok Q → (L.toPoly Q).natDegree < k.val ⦄ := by
  unfold kernel.gao_rs_decode
  -- The entry checks. Past them, `k ≤ n` and `received.len() = erased.len() = n`.
  step*
  -- The first loop returns `erased_count ≤ n`, and at most `n` received points.
  step with gao_rs_decode_loop0_spec as ⟨erased_count, locator1, xs, ys, hcount, hxslen⟩
  -- Step 1. `lagrange_interpolate` returns `Ok` or `Err`, and an `Err` is passed on.
  step with lagrange_interpolate_spec as ⟨r, hok, _⟩
  rcases r with g1 | e
  · -- `g1` interpolates the received points, which are distinct, so it has fewer
    -- coefficients than there are points, hence at most `n`. This bound is what the
    -- `degree()` calls below need.
    obtain ⟨-, hnodup, hg1⟩ := hok g1 rfl
    have hinj : Set.InjOn (fun i => (↑xs.deref : List F)[i]!)
        (↑(Finset.range xs.deref.length) : Set ℕ) := by
      intro i hi j hj hij
      simp only [Finset.coe_range, Set.mem_Iio] at hi hj
      simp only at hij
      rw [getElem!_pos _ i hi, getElem!_pos _ j hj] at hij
      exact hnodup.getElem_inj_iff.mp hij
    have hg1deg : (L.toPoly g1).natDegree ≤ xs.deref.length := by
      rw [hg1]
      apply natDegree_le_iff_degree_le.mpr
      have h := Lagrange.degree_interpolate_lt (r := fun i => (↑ys.deref : List F)[i]!) hinj
      rw [Finset.card_range] at h
      exact le_of_lt h
    have hxsle : xs.deref.length ≤ pts.length := by
      simp only [alloc.vec.Vec.deref, Slice.len_val] at hxslen ⊢
      simpa [Slice.from_val] using hxslen
    have hptsfit : pts.length < Std.Usize.max := by scalar_tac
    have hg1fit : (L.toPoly g1).natDegree < Std.Usize.max := by omega
    -- Step 2. `g0_all.div_rem(&locator)`, where `None` is returned as `Err(DivisionFailed)`.
    step as ⟨o⟩
    rcases o with _ | ⟨g0, rem0⟩
    · simp
    · -- Step 3. `(n - erased_count + k) / 2` does not underflow because `erased_count ≤ n`,
      -- and does not overflow because `k ≤ n` and `2 * n ≤ usize::MAX` (`hsize`). Then the
      -- Euclid loop returns, with a remainder no larger than `g1`.
      step*
      step with gao_rs_decode_loop1_spec as ⟨r1, t11, failed, hr1deg⟩
      spec_split
      · simp
      · step as ⟨o1, ho1⟩
        rcases o1 with _ | ⟨quotient, remainder⟩
        · simp
        · -- `Ok(quotient)` is returned only after the test `quotient.degree() < k`. The
          -- quotient `r1 / t1` is no larger than `r1`, so its degree fits in a `usize`.
          simp only at ho1
          obtain ⟨-, hq, -⟩ := ho1
          have hqfit : (L.toPoly quotient).natDegree < Std.Usize.max := by
            rw [hq]
            exact lt_of_le_of_lt (natDegree_le_natDegree (degree_div_le _ _))
              (lt_of_le_of_lt hr1deg hg1fit)
          step*
  · simp

end Hbmpc.Code
