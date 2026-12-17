module
public import Hbmpc.Code.Spec.GaoRsDecode
@[expose] public section

/-!
# `oec_decode`: online error correction

For `r = 1, 2, ..` the function decodes the first `degree + t + 1 + r` shares with Gao's
decoder and accepts a polynomial only if at least `degree + t + 1` of those shares lie on it.

The statement here is the soundness half: whatever it accepts has degree at most `degree` and
matches at least `degree + t + 1` of the shares it was given.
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

omit [Field F] [DecidableEq F] in
/-- The inner loop of `oec_decode` copies the first `required` shares into `received` and clears
their erasure flags: `received[ids[i]] = vals[i]; erased[ids[i]] = false`. Every party index
`ids[i]` it reads is below `n`, the common length of the two vectors, so no write is out of
range, and the two vectors keep their length. -/
theorem oec_decode_loop0_loop0_spec (ids : Slice Std.Usize) (vals : Slice F)
    (required : Std.Usize) (received : alloc.vec.Vec F) (erased : alloc.vec.Vec Bool)
    (i : Std.Usize) (n : ℕ)
    (hids : required.val ≤ ids.length) (hvals : required.val ≤ vals.length)
    (hrange : ∀ j < required.val, (ids.val[j]!).val < n)
    (hrec : received.val.length = n) (hera : erased.val.length = n) :
    kernel.oec_decode_loop0_loop0 ids vals required received erased i ⦃ r =>
      r.1.val.length = n ∧ r.2.val.length = n ⦄ := by
  unfold kernel.oec_decode_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × alloc.vec.Vec Bool × Std.Usize) =>
      required.val - p.2.2.val)
    (inv := fun p => p.1.val.length = n ∧ p.2.1.val.length = n)
  · rintro ⟨rcv, ers, i⟩ ⟨hrcv, hers⟩
    simp only at hrcv hers ⊢
    unfold kernel.oec_decode_loop0_loop0.body
    simp only [step_simps]
    spec_split as hi
    · -- `i < required`: share `i` is written at position `ids[i]`, which is below `n`
      have hlt_ids : i.val < ids.val.length := by scalar_tac
      let* ⟨ v, v_post ⟩ ← Slice.index_usize_spec
      let* ⟨ i1, i1_post ⟩ ← Slice.index_usize_spec
      have hi1 : i1.val < n := by
        have h := hrange i.val (by scalar_tac)
        rw [getElem!_pos ids.val i.val hlt_ids, ← i1_post] at h
        exact h
      let* ⟨ x, back, x_post, back_post ⟩ ← alloc.vec.Vec.index_mut_usize_spec
      let* ⟨ x1, back1, x1_post, back1_post ⟩ ← alloc.vec.Vec.index_mut_usize_spec
      let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
      -- writing one entry does not change the length of a vector
      split_conjs
      · rw [back_post]
        exact (alloc.vec.Vec.set_length rcv i1 v).trans hrcv
      · rw [back1_post]
        exact (alloc.vec.Vec.set_length ers i1 false).trans hers
      · scalar_tac
    · -- `i = required`: the loop stops
      simp only [step_simps]
      exact ⟨hrcv, hers⟩
  · exact ⟨hrec, hera⟩

/-- The second inner loop of `oec_decode`: once `matched` counts the matching shares among the
first `i`, the loop returns the count among the first `required`. -/
theorem oec_decode_loop0_loop1_spec (pts : Slice F) (ids : Slice Std.Usize) (vals : Slice F)
    (required : Std.Usize) (poly : P) (matched i : Std.Usize)
    (hids : required.val ≤ ids.length) (hvals : required.val ≤ vals.length)
    (hrange : ∀ j < required.val, (ids.val[j]!).val < pts.length)
    (hi : i.val ≤ required.val)
    (hmatched : matched.val = matchCount (L.toPoly poly) pts.val ids.val vals.val i.val) :
    kernel.oec_decode_loop0_loop1 fi pi pts ids vals required poly matched i ⦃ c =>
      c.val = matchCount (L.toPoly poly) pts.val ids.val vals.val required.val ⦄ := by
  unfold kernel.oec_decode_loop0_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : Std.Usize × Std.Usize) => required.val - p.2.val)
    (inv := fun p => p.2.val ≤ required.val ∧
      p.1.val = matchCount (L.toPoly poly) pts.val ids.val vals.val p.2.val)
  · rintro ⟨matched, i⟩ ⟨hi, hmatched⟩
    simp only at hi hmatched ⊢
    unfold kernel.oec_decode_loop0_loop1.body
    simp only [step_simps]
    spec_split
    · -- `i < required`: share `i` is read and compared, then the loop continues
      have hlt_ids : i.val < ids.val.length := by scalar_tac
      have hlt_vals : i.val < vals.val.length := by scalar_tac
      let* ⟨ i1, i1_post ⟩ ← Slice.index_usize_spec
      have e1 : ids.val[i.val]! = i1 := by rw [i1_post, getElem!_pos ids.val i.val hlt_ids]
      have hi1 : i1.val < pts.val.length := by
        have h := hrange i.val (by scalar_tac)
        rw [e1] at h
        exact h
      let* ⟨ t, t_post ⟩ ← Slice.index_usize_spec
      let* ⟨ t1, t1_post ⟩ ← VPoly.eval_spec
      let* ⟨ t2, t2_post ⟩ ← Slice.index_usize_spec
      let* ⟨ b, b_post ⟩ ← VField.eq_spec
      have e2 : pts.val[i1.val]! = t := by rw [t_post, getElem!_pos pts.val i1.val hi1]
      have e3 : vals.val[i.val]! = t2 := by rw [t2_post, getElem!_pos vals.val i.val hlt_vals]
      -- `matched ≤ i < required`, so `matched + 1` does not overflow
      have hle := matchCount_le (L.toPoly poly) pts.val ids.val vals.val i.val
      have hsucc := matchCount_succ (L.toPoly poly) pts.val ids.val vals.val i.val
      rw [e1, e2, e3, ← t1_post] at hsucc
      rw [b_post]
      simp only [decide_eq_true_eq]
      split
      · rename_i heq
        rw [ite_eq_left heq] at hsucc
        let* ⟨ matched1, matched1_post ⟩ ← Usize.add_spec
        let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
        agrind
      · rename_i hne
        rw [ite_eq_right hne] at hsucc
        simp only [step_simps]
        let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
        agrind
    · simp only [step_simps]
      agrind
  · exact ⟨hi, hmatched⟩

/-- The second inner loop of `oec_decode`, from the start: it counts the shares, among the
first `required`, that lie on `poly`. -/
@[step] theorem oec_decode_count_spec (pts : Slice F) (ids : Slice Std.Usize) (vals : Slice F)
    (required : Std.Usize) (poly : P)
    (hids : required.val ≤ ids.length) (hvals : required.val ≤ vals.length)
    (hrange : ∀ j < required.val, (ids.val[j]!).val < pts.length) :
    kernel.oec_decode_loop0_loop1 fi pi pts ids vals required poly 0#usize 0#usize ⦃ c =>
      c.val = matchCount (L.toPoly poly) pts.val ids.val vals.val required.val ⦄ :=
  oec_decode_loop0_loop1_spec pts ids vals required poly 0#usize 0#usize hids hvals hrange
    (by simp) (by simp [matchCount])

/-- The outer loop of `oec_decode`, one decoding round per `r ≤ t`. Its invariant is about the
`found` flag: whenever it is set, the polynomial held next to it has degree at most `degree` and
at least `degree + t + 1` of the given shares lie on it. A round sets the flag only for a
polynomial returned by Gao's decoder with `k = degree + 1`, and only after the counting loop has
counted at least `needed = degree + t + 1` matching shares among the first `needed + r`. -/
theorem oec_decode_loop0_spec (pts : Slice F) (ids : Slice Std.Usize) (vals : Slice F)
    (degree t : Std.Usize) (n needed : Std.Usize) (g0 : P) (found : Bool) (decoded : P)
    (r : Std.Usize)
    (hlen : ids.length = vals.length)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hsize : 2 * pts.length ≤ Std.Usize.max)
    (hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max)
    (hn : n.val = pts.length)
    (hneeded : needed.val = degree.val + t.val + 1)
    (hfound : found = true →
      (L.toPoly decoded).natDegree ≤ degree.val ∧
      degree.val + t.val + 1 ≤
        matchCount (L.toPoly decoded) pts.val ids.val vals.val ids.length) :
    kernel.oec_decode_loop0 fi pi pts ids vals degree t n needed g0 found decoded r ⦃ res =>
      res.1 = true →
        (L.toPoly res.2).natDegree ≤ degree.val ∧
        degree.val + t.val + 1 ≤
          matchCount (L.toPoly res.2) pts.val ids.val vals.val ids.length ⦄ := by
  unfold kernel.oec_decode_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × P × Std.Usize) => t.val + 1 - p.2.2.val)
    (inv := fun p => p.1 = true →
      (L.toPoly p.2.1).natDegree ≤ degree.val ∧
      degree.val + t.val + 1 ≤
        matchCount (L.toPoly p.2.1) pts.val ids.val vals.val ids.length)
  · rintro ⟨fnd, dec, rd⟩ hinv
    simp only at hinv ⊢
    unfold kernel.oec_decode_loop0.body
    simp only [step_simps]
    spec_split as hrd
    · -- `rd ≤ t`
      spec_split as hf
      · -- a polynomial was accepted in an earlier round: the loop stops
        simp only [step_simps]
        exact fun _ => hinv hf
      · -- nothing accepted yet: this round would use the first `needed + rd` shares.
        -- `needed + rd ≤ degree + 2 * t + 1`, so the sum does not overflow
        let* ⟨ i, i_post ⟩ ← Usize.add_spec
        spec_split as hi
        · -- there are enough shares for this round: all the indices it reads are in range
          have hi_ids : i.val ≤ ids.length := by scalar_tac
          have hi_vals : i.val ≤ vals.length := by scalar_tac
          have hi_range : ∀ j < i.val, (ids.val[j]!).val < pts.length :=
            fun j hj => hrange j (Nat.lt_of_lt_of_le hj hi_ids)
          -- `received = vec![F::zero(); n]` and `erased = vec![true; n]`
          let* ⟨ t1, t1_post ⟩ ← VField.zero_spec
          let* ⟨ received, received_post, received_post1 ⟩ ← alloc.vec.from_elem_global_spec
          · exact VField.clone_eq t1
          let* ⟨ erased, erased_post, erased_post1 ⟩ ← alloc.vec.from_elem_global_spec
          step with oec_decode_loop0_loop0_spec ids vals i received erased 0#usize pts.length
            hi_ids hi_vals hi_range (received_post1.trans hn) (erased_post1.trans hn)
            as ⟨ received1, erased1, received1_post, erased1_post ⟩
          let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
          let* ⟨ r1, r1_post ⟩ ← gao_rs_decode_spec
          rcases r1 with poly | e
          · -- Gao's decoder returned a polynomial, of degree below `degree + 1`
            have hdeg := r1_post poly rfl
            simp only
            let* ⟨ i3, i3_post ⟩ ← oec_decode_count_spec
            split
            · -- accepted: at least `needed` of the first `needed + rd` shares lie on it
              rename_i hge
              simp only [step_simps]
              let* ⟨ r2, r2_post ⟩ ← Usize.add_spec
              -- the shares counted in this round are among all the shares
              have hmono := matchCount_mono (L.toPoly poly) pts.val ids.val vals.val hi_ids
              refine ⟨fun _ => ⟨?_, ?_⟩, ?_⟩
              · scalar_tac
              · scalar_tac
              · scalar_tac
            · -- rejected: the flag stays unset
              simp only [step_simps]
              let* ⟨ r2, r2_post ⟩ ← Usize.add_spec
              exact ⟨fun h => absurd h Bool.false_ne_true, by scalar_tac⟩
          · -- Gao's decoder failed: the flag stays unset
            simp only [step_simps]
            let* ⟨ r2, r2_post ⟩ ← Usize.add_spec
            exact ⟨fun h => absurd h Bool.false_ne_true, by scalar_tac⟩
        · -- too few shares for this round: the loop stops, with the flag unset
          simp only [step_simps]
          exact fun h => absurd h Bool.false_ne_true
    · -- `rd > t`: the loop stops
      simp only [step_simps]
      exact hinv
  · exact hfound

/-- Soundness of online error correction: an accepted polynomial has degree at most `degree`
and at least `degree + t + 1` of the given shares lie on it. Nothing is assumed about the value
of `g0`, only that fetching it returns. -/
@[step] theorem oec_decode_spec (pts : Slice F) (ids : Slice Std.Usize) (vals : Slice F)
    (degree t : Std.Usize)
    (hlen : ids.length = vals.length)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hsize : 2 * pts.length ≤ Std.Usize.max)
    (hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max)
    (hvan : pi.domain_vanishing (Slice.len pts) ⦃ _ => True ⦄) :
    kernel.oec_decode fi pi pts ids vals degree t ⦃ r =>
      ∀ Q, r = core.result.Result.Ok Q →
        (L.toPoly Q).natDegree ≤ degree.val ∧
        degree.val + t.val + 1 ≤
          matchCount (L.toPoly Q) pts.val ids.val vals.val ids.length ⦄ := by
  unfold kernel.oec_decode
  simp only [step_simps]
  let* ⟨ i, i_post ⟩ ← Usize.add_spec
  let* ⟨ needed, needed_post ⟩ ← Usize.add_spec
  have hneeded : needed.val = degree.val + t.val + 1 := by scalar_tac
  spec_split
  · -- `t = 0`: no round can run
    simp only [step_simps]
    intro Q hQ
    cases hQ
  · spec_split
    · -- too few shares for any round
      simp only [step_simps]
      intro Q hQ
      cases hQ
    · -- the rounds run, after `g0` is fetched, starting from `r = 1` with the flag unset
      step with hvan as ⟨ g0, _ ⟩
      let* ⟨ decoded, decoded_post ⟩ ← VPoly.from_coeffs_spec
      step with oec_decode_loop0_spec as ⟨ found, decoded1, hres ⟩
      spec_split as hf
      · -- some round accepted `decoded1`
        simp only [step_simps]
        intro Q hQ
        cases hQ
        exact hres hf
      · -- every round failed: an error is returned
        simp only [step_simps]
        intro Q hQ
        cases hQ

end Hbmpc.Code
