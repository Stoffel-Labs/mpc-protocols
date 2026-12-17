module
public import Hbmpc.Code.Spec.PolyDerivative
public import Hbmpc.Code.Spec.Nodal
@[expose] public section

/-!
# `robust_interpolate_fnt`: the optimistic attempt

`kernel::robust_interpolate_fnt` interpolates through the first `degree + 1` of the shares it
is given and accepts the result only if at least `degree + t + 1` of them lie on it. Its four
loops:

* loop 0 collects the points `xs` of the first `degree + 1` shares;
* loop 1 builds `A = ∏ (X - x)` over `xs`;
* loop 2 adds up `y_j / A'(x_j) · A / (X - x_j)`, stopping at a zero of `A'`;
* loop 3 counts the shares that lie on the result.

The statement here is the soundness half: whatever it accepts has degree at most `degree` and
matches at least `degree + t + 1` of the shares. The loop lemmas are exact, so the completeness
half (`Hbmpc.Code.Complete.RobustInterpolateFnt`) reuses them.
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

/-! ## What loop 2 has established -/

section invariant
omit [DecidableEq F]

/-- The `i`-th term of the Lagrange sum: `y_i / A'(x_i) · A / (X - x_i)`. -/
noncomputable def fntTerm (vals xs : List F) (i : ℕ) : F[X] :=
  C (vals[i]! * ((derivative (nodal xs)).eval xs[i]!)⁻¹) * (nodal xs / (X - C xs[i]!))

/-- What loop 2 has established after `i` points: the accumulator has degree below the number
of points; if the `failed` flag is set, the loop has met a zero of `A'`; otherwise the
accumulator is the sum of the first `i` terms. -/
def fntInvariant (vals xs : List F) (interp : F[X]) (failed : Bool) (i : ℕ) : Prop :=
  interp.natDegree ≤ xs.length - 1 ∧
  (failed = true → ∃ x ∈ xs, (derivative (nodal xs)).eval x = 0) ∧
  (failed = false → interp = ∑ j ∈ Finset.range i, fntTerm vals xs j)

theorem fntInvariant_zero (vals xs : List F) : fntInvariant vals xs 0 false 0 := by
  simp [fntInvariant]

/-- A zero of `A'` justifies the flag; the accumulator is left as it was. -/
theorem fntInvariant_fail {vals xs : List F} {interp : F[X]} {failed : Bool} {i : ℕ} (j : ℕ)
    (h : fntInvariant vals xs interp failed i) (x : F) (hx : x ∈ xs)
    (h0 : (derivative (nodal xs)).eval x = 0) : fntInvariant vals xs interp true j :=
  ⟨h.1, fun _ => ⟨x, hx, h0⟩, fun h => Bool.noConfusion h⟩

/-- Once the flag is set, the step count does not matter. -/
theorem fntInvariant_failed_of {vals xs : List F} {interp : F[X]} {i : ℕ} (j : ℕ)
    (h : fntInvariant vals xs interp true i) : fntInvariant vals xs interp true j :=
  ⟨h.1, h.2.1, fun h => Bool.noConfusion h⟩

/-- One successful iteration adds the `i`-th term. -/
theorem fntInvariant_step {vals xs : List F} {interp : F[X]} {i : ℕ} (hi : i < xs.length)
    (h : fntInvariant vals xs interp false i) :
    fntInvariant vals xs (interp + fntTerm vals xs i) false (i + 1) := by
  obtain ⟨hdeg, -, hsum⟩ := h
  refine ⟨?_, fun h => Bool.noConfusion h, fun _ => ?_⟩
  · apply natDegree_add_le_of_degree_le hdeg
    unfold fntTerm
    exact (natDegree_C_mul_le _ _).trans (natDegree_nodal_div_le _ _)
  · rw [hsum rfl, Finset.sum_range_succ]

end invariant

/-! ## The loops -/

/-- Loop 0 returns the evaluation points of the first `degree + 1` shares, in order. -/
theorem robust_interpolate_fnt_loop0_spec (pts : Slice F) (ids : Slice Std.Usize)
    (degree : Std.Usize) (xs : alloc.vec.Vec F) (i : Std.Usize)
    (hdeg : degree.val < ids.length)
    (hrange : ∀ j ≤ degree.val, (ids.val[j]!).val < pts.length)
    (hi : i.val ≤ degree.val + 1)
    (hxs : xs.val = (List.range i.val).map (fun j => pts.val[(ids.val[j]!).val]!)) :
    kernel.robust_interpolate_fnt_loop0 pts ids degree xs i ⦃ r =>
      r.val = (List.range (degree.val + 1)).map (fun j => pts.val[(ids.val[j]!).val]!) ⦄ := by
  unfold kernel.robust_interpolate_fnt_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => degree.val + 1 - p.2.val)
    (inv := fun p => p.2.val ≤ degree.val + 1 ∧ p.1.val.length = p.2.val ∧
      p.1.val = (List.range p.2.val).map (fun j => pts.val[(ids.val[j]!).val]!))
  · rintro ⟨xs, i⟩ ⟨hi, hlen, hxs⟩
    simp only at hi hlen hxs ⊢
    unfold kernel.robust_interpolate_fnt_loop0.body
    step*
    · -- `ids[i]` is a valid index into `pts`
      have h1 := hrange i.val (by scalar_tac)
      rw [getElem!_pos ids.val i.val (by scalar_tac)] at h1
      rw [i1_post]
      exact h1
    · -- one more point: `pts[ids[i]]` is appended
      have hlt : i.val < ids.val.length := by scalar_tac
      have hb : i1.val < pts.val.length := by
        have h1 := hrange i.val (by scalar_tac)
        rw [getElem!_pos ids.val i.val hlt, ← i1_post] at h1
        exact h1
      have hf : pts.val[(ids.val[i.val]!).val]! = t := by
        rw [getElem!_pos ids.val i.val hlt, ← i1_post, getElem!_pos pts.val i1.val hb, t_post]
      refine ⟨by scalar_tac, by simp [xs1_post, hlen, i2_post], ?_, by scalar_tac⟩
      rw [xs1_post, hxs, i2_post, List.range_succ, List.map_append]
      simp only [List.map_cons, List.map_nil, hf]
  · exact ⟨hi, by simp [hxs], hxs⟩

/-- Loop 1: once `a` is the product over the first `i` points, the loop returns the product
over all of them. -/
theorem robust_interpolate_fnt_loop1_spec (xs : alloc.vec.Vec F) (a : P) (i : Std.Usize)
    (hi : i.val ≤ xs.length) (ha : L.toPoly a = nodal (xs.val.take i.val)) :
    kernel.robust_interpolate_fnt_loop1 fi pi xs a i ⦃ r => L.toPoly r = nodal xs.val ⦄ := by
  unfold kernel.robust_interpolate_fnt_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : P × Std.Usize) => xs.length - p.2.val)
    (inv := fun p => p.2.val ≤ xs.length ∧ L.toPoly p.1 = nodal (xs.val.take p.2.val))
  · rintro ⟨a, i⟩ ⟨hi, ha⟩
    simp only at hi ha ⊢
    unfold kernel.robust_interpolate_fnt_loop1.body
    step*
    · -- one more factor
      have hlt : i.val < xs.val.length := by scalar_tac
      split_conjs
      · scalar_tac
      · rw [a_poly1_post, ha, t1_post, t_post, i2_post, nodal_take_succ _ _ hlt]
      · scalar_tac
    · -- all the points have been used
      have hlen : i.val = xs.val.length := by scalar_tac
      rw [ha, hlen, List.take_length]
  · exact ⟨hi, ha⟩

/-- Loop 2 keeps `fntInvariant`: it ends either with the flag set at a zero of `A'`, or with the
whole Lagrange sum. The division by `X - x` never fails and never leaves a remainder. -/
theorem robust_interpolate_fnt_loop2_spec (vals : Slice F) (xs : alloc.vec.Vec F)
    (a a_derivative interpolated : P) (failed : Bool) (error : kernel.KernelError)
    (i : Std.Usize)
    (ha : L.toPoly a = nodal xs.val)
    (had : L.toPoly a_derivative = derivative (nodal xs.val))
    (hvals : xs.length ≤ vals.length)
    (hi : i.val ≤ xs.length)
    (hinv : fntInvariant vals.val xs.val (L.toPoly interpolated) failed i.val) :
    kernel.robust_interpolate_fnt_loop2 fi pi vals xs a a_derivative interpolated failed error i
      ⦃ r => fntInvariant vals.val xs.val (L.toPoly r.1) r.2.1 xs.length ⦄ := by
  unfold kernel.robust_interpolate_fnt_loop2
  apply loop.spec_decr_nat
    (measure := fun (p : P × Bool × kernel.KernelError × Std.Usize) =>
      xs.length - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ xs.length ∧
      fntInvariant vals.val xs.val (L.toPoly p.1) p.2.1 p.2.2.2.val)
  · rintro ⟨interp, failed, error, i⟩ ⟨hi, hinv⟩
    simp only at hi hinv ⊢
    unfold kernel.robust_interpolate_fnt_loop2.body
    step*
    · -- the flag is already set: the loop stops
      have hfailed : failed = true := by assumption
      subst hfailed
      exact fntInvariant_failed_of _ hinv
    · have hfailed : failed = false := by simpa using ‹¬failed = true›
      subst hfailed
      have hlt : i.val < xs.val.length := by scalar_tac
      have hmem : t ∈ xs.val := by
        rw [t_post]
        exact List.getElem_mem _
      have hxi : xs.val[i.val]! = t := by
        rw [getElem!_pos xs.val i.val hlt, t_post]
      rw [had] at t1_post
      rcases o with _ | inverse
      · -- `A'(xs[i]) = 0`: the flag is set
        simp only
        have h0 : t1 = 0 := by
          by_contra hne
          simp [hne] at o_post
        step as ⟨i2, i2_post⟩
        split_conjs
        · scalar_tac
        · exact fntInvariant_fail _ hinv t hmem (by rw [← t1_post, h0])
        · scalar_tac
      · -- `A'(xs[i]) ≠ 0`, with inverse `inverse`
        simp only
        have hne : t1 ≠ 0 := by
          intro h0
          simp [h0] at o_post
        have hinverse : inverse = t1⁻¹ := by
          simpa [hne] using o_post
        step as ⟨t2, t2_post⟩
        step as ⟨o1, o1_post⟩
        rcases o1 with _ | ⟨quotient, remainder⟩
        · -- the divisor `X - xs[i]` is not zero, so the division returns
          simp only at o1_post
          rw [t2_post] at o1_post
          exact absurd o1_post (X_sub_C_ne_zero t)
        · simp only at o1_post ⊢
          obtain ⟨-, hquot, hrem⟩ := o1_post
          rw [ha, t2_post] at hquot hrem
          step as ⟨b, b_post⟩
          -- `X - xs[i]` divides the product, so the remainder is zero
          have hrem0 : L.toPoly remainder = 0 := by
            rw [hrem, EuclideanDomain.mod_eq_zero]
            exact dvd_nodal _ _ hmem
          have hb : b = true := by simp [b_post, hrem0]
          simp only [hb, ite_true]
          have hlt_v : i.val < vals.val.length := by scalar_tac
          step as ⟨t3, t3_post⟩
          step as ⟨scalar, scalar_post⟩
          step as ⟨t4, t4_post⟩
          step as ⟨interpolated2, interpolated2_post⟩
          step as ⟨i2, i2_post⟩
          have hterm : L.toPoly t4 = fntTerm vals.val xs.val i.val := by
            unfold fntTerm
            rw [t4_post, hquot, scalar_post, hinverse, t1_post, t3_post, hxi,
              getElem!_pos vals.val i.val hlt_v]
          split_conjs
          · scalar_tac
          · rw [interpolated2_post, hterm, i2_post]
            exact fntInvariant_step hlt hinv
          · scalar_tac
  · exact ⟨hi, hinv⟩

/-- Loop 3 counts the shares that lie on `poly`. -/
theorem robust_interpolate_fnt_loop3_spec (poly : P) (pts : Slice F) (ids : Slice Std.Usize)
    (vals : Slice F) (matched i : Std.Usize)
    (hvals : ids.length ≤ vals.length)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hi : i.val ≤ ids.length)
    (hmatched : matched.val = matchCount (L.toPoly poly) pts.val ids.val vals.val i.val) :
    kernel.robust_interpolate_fnt_loop3 fi pi pts ids vals poly matched i ⦃ c =>
      c.val = matchCount (L.toPoly poly) pts.val ids.val vals.val ids.length ⦄ := by
  unfold kernel.robust_interpolate_fnt_loop3
  apply loop.spec_decr_nat
    (measure := fun (p : Std.Usize × Std.Usize) => ids.length - p.2.val)
    (inv := fun p => p.2.val ≤ ids.length ∧
      p.1.val = matchCount (L.toPoly poly) pts.val ids.val vals.val p.2.val)
  · rintro ⟨matched, i⟩ ⟨hi, hmatched⟩
    simp only at hi hmatched ⊢
    unfold kernel.robust_interpolate_fnt_loop3.body
    simp only [step_simps]
    spec_split
    · -- `i < len`: share `i` is read and compared, then the loop continues
      have hlt_ids : i.val < ids.val.length := by scalar_tac
      have hlt_vals : i.val < vals.val.length := by scalar_tac
      let* ⟨ i2, i2_post ⟩ ← Slice.index_usize_spec
      have e1 : ids.val[i.val]! = i2 := by rw [i2_post, getElem!_pos ids.val i.val hlt_ids]
      have hi2 : i2.val < pts.val.length := by
        have h := hrange i.val (by scalar_tac)
        rw [e1] at h
        exact h
      let* ⟨ t, t_post ⟩ ← Slice.index_usize_spec
      let* ⟨ t1, t1_post ⟩ ← VPoly.eval_spec
      let* ⟨ t2, t2_post ⟩ ← Slice.index_usize_spec
      let* ⟨ b, b_post ⟩ ← VField.eq_spec
      have e2 : pts.val[i2.val]! = t := by rw [t_post, getElem!_pos pts.val i2.val hi2]
      have e3 : vals.val[i.val]! = t2 := by rw [t2_post, getElem!_pos vals.val i.val hlt_vals]
      -- `matched ≤ i < len`, so `matched + 1` does not overflow
      have hle := matchCount_le (L.toPoly poly) pts.val ids.val vals.val i.val
      have hsucc := matchCount_succ (L.toPoly poly) pts.val ids.val vals.val i.val
      rw [e1, e2, e3, ← t1_post] at hsucc
      rw [b_post]
      simp only [decide_eq_true_eq]
      split
      · -- share `i` lies on the polynomial
        rename_i heq
        rw [ite_eq_left heq] at hsucc
        let* ⟨ matched1, matched1_post ⟩ ← Usize.add_spec
        let* ⟨ i3, i3_post ⟩ ← Usize.add_spec
        agrind
      · -- share `i` does not lie on the polynomial
        rename_i hne
        rw [ite_eq_right hne] at hsucc
        simp only [step_simps]
        let* ⟨ i3, i3_post ⟩ ← Usize.add_spec
        agrind
    · -- `i = len`: all the shares have been counted
      simp only [step_simps]
      agrind
  · exact ⟨hi, hmatched⟩

/-! ## The function -/

/-- Soundness of the optimistic attempt: an accepted polynomial has degree at most `degree`
and at least `degree + t + 1` of the shares lie on it. -/
@[step] theorem robust_interpolate_fnt_spec (pts : Slice F) (ids : Slice Std.Usize)
    (vals : Slice F) (degree t : Std.Usize)
    (hdeg : degree.val < ids.length) (hvals : ids.length ≤ vals.length)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hsum : degree.val + t.val + 1 ≤ Std.Usize.max)
    (hfit : degree.val + 1 < Std.Usize.max) :
    kernel.robust_interpolate_fnt fi pi pts ids vals degree t ⦃ r =>
      ∀ Q, r = core.result.Result.Ok Q →
        (L.toPoly Q).natDegree ≤ degree.val ∧
        degree.val + t.val + 1 ≤ matchCount (L.toPoly Q) pts.val ids.val vals.val ids.length ⦄ := by
  unfold kernel.robust_interpolate_fnt
  have hrange_deg : ∀ j ≤ degree.val, (ids.val[j]!).val < pts.length :=
    fun j hj => hrange j (by omega)
  step with robust_interpolate_fnt_loop0_spec as ⟨xs, xs_post⟩
  case hxs => simp
  have hxs_len : xs.val.length = degree.val + 1 := by simp [xs_post]
  step as ⟨t1, t1_post⟩
  step as ⟨y, y_post⟩
  step as ⟨a_poly, a_poly_post⟩
  step with robust_interpolate_fnt_loop1_spec as ⟨a_poly1, a_poly1_post⟩
  · -- the starting value is the constant polynomial `1`, the empty product
    simp [a_poly_post, y_post, t1_post, alloc.slice.Slice.into_vec, Array.to_slice, Array.make,
      alloc.vec.Vec.val, Slice.from_val, nodal]
  -- the product has degree at most `degree + 1`, so its coefficients can be listed
  have hafit : (L.toPoly a_poly1).natDegree < Std.Usize.max := by
    rw [a_poly1_post]
    exact lt_of_le_of_lt (natDegree_nodal_le _) (by rw [hxs_len]; exact hfit)
  step as ⟨a_derivative, a_derivative_post⟩
  rw [a_poly1_post] at a_derivative_post
  step as ⟨interpolated, interpolated_post⟩
  have hxs_vals : xs.length ≤ vals.length := by
    show xs.val.length ≤ vals.length
    omega
  have hinv0 : fntInvariant vals.val xs.val (L.toPoly interpolated) false (0#usize).val := by
    simpa [interpolated_post] using fntInvariant_zero vals.val xs.val
  step with robust_interpolate_fnt_loop2_spec as ⟨interpolated1, failed, error, hinv⟩
  cases failed
  · simp only [Bool.false_eq_true, ↓reduceIte]
    step with robust_interpolate_fnt_loop3_spec as ⟨c, hc⟩
    · simp [matchCount]
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    split
    · -- accepted: the count passed the test `c ≥ degree + t + 1`
      simp only [WP.spec_ok]
      intro Q hQ
      cases hQ
      refine ⟨?_, by scalar_tac⟩
      have h := hinv.1
      simp only [alloc.vec.Vec.length, hxs_len] at h
      omega
    · simp
  · simp

end Hbmpc.Code
