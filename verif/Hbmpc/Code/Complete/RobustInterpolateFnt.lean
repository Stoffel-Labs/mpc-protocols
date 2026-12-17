module
public import Hbmpc.Code.Spec.RobustInterpolateFnt
@[expose] public section

/-!
# `robust_interpolate_fnt` succeeds when nothing is wrong

Completeness of the optimistic attempt: when all the shares it is given are correct for a
polynomial `p` of degree at most `degree`, and there are at least `degree + t + 1` of them, it
returns `p`.

This is the code-level counterpart of `Hbmpc.ReedSolomon.optimistic_complete`.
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

/-- Completeness of the optimistic attempt: when all the shares are correct, it returns the
polynomial that was shared. -/
theorem robust_interpolate_fnt_complete (pts : Slice F) (ids : Slice Std.Usize)
    (vals : Slice F) (degree t : Std.Usize)
    (hvals : ids.length ≤ vals.length)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hsum : degree.val + t.val + 1 ≤ Std.Usize.max)
    (hfit : degree.val + 1 < Std.Usize.max)
    (hpts : pts.val.Nodup)
    (hdistinct : ∀ i < ids.length, ∀ j < ids.length, i ≠ j →
      (ids.val[i]!).val ≠ (ids.val[j]!).val)
    (henough : degree.val + t.val + 1 ≤ ids.length)
    (p : F[X]) (hp : p.natDegree ≤ degree.val)
    (hcorrect : ∀ j < ids.length, vals.val[j]! = p.eval (pts.val[(ids.val[j]!).val]!)) :
    kernel.robust_interpolate_fnt fi pi pts ids vals degree t ⦃ r =>
      ∃ Q, r = core.result.Result.Ok Q ∧ L.toPoly Q = p ⦄ := by
  unfold kernel.robust_interpolate_fnt
  have hdeg : degree.val < ids.length := by omega
  have hrange_deg : ∀ j ≤ degree.val, (ids.val[j]!).val < pts.length :=
    fun j hj => hrange j (by omega)
  step with robust_interpolate_fnt_loop0_spec as ⟨xs, xs_post⟩
  case hxs => simp
  have hxs_len : xs.val.length = degree.val + 1 := by simp [xs_post]
  have hxs_get : ∀ j < degree.val + 1, xs.val[j]! = pts.val[(ids.val[j]!).val]! := by
    intro j hj
    rw [xs_post, getElem!_pos _ j (by simpa using hj), List.getElem_map, List.getElem_range]
  -- the points are distinct: distinct parties, distinct evaluation points
  have hnodup : xs.val.Nodup := by
    rw [xs_post]
    refine List.Nodup.map_on ?_ List.nodup_range
    intro a ha b hb hab
    rw [List.mem_range] at ha hb
    have ha' : (ids.val[a]!).val < pts.val.length := hrange_deg a (by omega)
    have hb' : (ids.val[b]!).val < pts.val.length := hrange_deg b (by omega)
    rw [getElem!_pos pts.val _ ha', getElem!_pos pts.val _ hb'] at hab
    have hid := hpts.getElem_inj_iff.mp hab
    by_contra hne
    exact hdistinct a (by omega) b (by omega) hne hid
  step as ⟨t1, t1_post⟩
  step as ⟨y, y_post⟩
  step as ⟨a_poly, a_poly_post⟩
  step with robust_interpolate_fnt_loop1_spec as ⟨a_poly1, a_poly1_post⟩
  · -- the starting value is the constant polynomial `1`, the empty product
    simp [a_poly_post, y_post, t1_post, alloc.slice.Slice.into_vec, Array.to_slice, Array.make,
      alloc.vec.Vec.val, Slice.from_val, nodal]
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
  · -- the sum is the Lagrange interpolant, which is `p`
    have hy : ∀ j < xs.val.length, vals.val[j]! = p.eval xs.val[j]! := by
      intro j hj
      rw [hxs_get j (by omega)]
      exact hcorrect j (by omega)
    have hSp : L.toPoly interpolated1 = p := by
      rw [hinv.2.2 rfl]
      exact lagrange_sum_eq xs.val hnodup (fun j => vals.val[j]!) p (by omega) hy
    simp only [Bool.false_eq_true, ↓reduceIte]
    step with robust_interpolate_fnt_loop3_spec as ⟨c, hc⟩
    · simp [matchCount]
    -- every share lies on it
    have hc' : c.val = ids.length := by
      rw [hc, hSp]
      exact matchCount_eq_of_all p pts.val ids.val vals.val ids.length hcorrect
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    split
    · simp only [WP.spec_ok]
      exact ⟨interpolated1, rfl, hSp⟩
    · -- rejection is impossible: the count is `ids.len() ≥ degree + t + 1`
      rename_i hlt
      exact absurd ((UScalar.le_equiv i2 c).mpr (by omega)) hlt
  · -- the flag is set only at a zero of `A'`, and `A'` has none at distinct points
    obtain ⟨x, hx, h0⟩ := hinv.2.1 rfl
    exact absurd h0 (derivative_nodal_ne_zero _ hnodup x hx)

end Hbmpc.Code
