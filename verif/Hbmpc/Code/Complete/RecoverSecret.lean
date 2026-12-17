module
public import Hbmpc.Code.Complete.CheckShares
public import Hbmpc.Code.Complete.RobustInterpolateFnt
public import Hbmpc.Code.Complete.OecDecode
public import Hbmpc.Code.Spec.RecoverSecret
@[expose] public section

/-!
# `recover_secret` is complete

This is the completeness half of the connection theorem for `kernel::recover_secret`, the
function behind `RobustShare::recover_secret`. Together with `recover_secret_sound` it says
that the decoder returns exactly the shared polynomial whenever there are enough shares.

Setting: `n = pts.len() ≥ 3t + 1` distinct evaluation points; well-formed shares (one degree
`degree` for all of them, identifiers below `n` that `order` lists in strictly increasing
order); `p` the shared polynomial, of degree at most `degree`; the shares outside `B` correct,
with `|B| ≤ t`; and at least `degree + t + 1 + |B|` shares.

Claim: the function returns `Ok (coeffs, p(0))` with `coeffs` the coefficients of `p`. Error
correction fetches `g0` through `domain_vanishing`, which must return the product of `X - x`
over all `n` points (`hg0`; that is what `compute_g0_from_domain` returns).

For `degree = t` and all `n = 3t + 1` shares the condition reads `|B| ≤ t`: up to `t` wrong
shares are corrected. For `degree = 2t` at `n = 3t + 1` it forces `B` to be empty: the decoder
is guaranteed to succeed only when every share is correct.

Source of the claim: the Perfect-Open Lemma (section 2, degree-`t` robustness, AL17 Thm 5.1)
and the step 5 theorems `Hbmpc.ReedSolomon.optimistic_complete`,
`Hbmpc.ReedSolomon.gaoDecode_eq_some` and `Hbmpc.ReedSolomon.oec_round_complete`.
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

/-- The sorted positions that hold a share of `B` are at most as many as `B`: sorted position
`s` holds the share of position `order[s]`, and distinct sorted positions hold distinct
positions. -/
theorem recover_secret_complete_card_le (ids order : List Std.Usize) (len : ℕ) (B : Finset ℕ)
    (hsorted : ∀ i j, i < j → j < len →
      (ids[(order[i]!).val]!).val < (ids[(order[j]!).val]!).val) :
    ((Finset.range len).filter fun s => (order[s]!).val ∈ B).card ≤ B.card := by
  have hinj := recover_secret_injOn (fun j => (ids[(order[j]!).val]!).val) len hsorted
  refine Finset.card_le_card_of_injOn (fun j => (order[j]!).val) ?_ ?_
  · intro j hj
    exact Finset.mem_coe.mpr (Finset.mem_filter.mp (Finset.mem_coe.mp hj)).2
  · intro i hi j hj hij
    have hi' := (Finset.mem_filter.mp (Finset.mem_coe.mp hi)).1
    have hj' := (Finset.mem_filter.mp (Finset.mem_coe.mp hj)).1
    exact hinj (Finset.mem_coe.mpr hi') (Finset.mem_coe.mpr hj')
      (congrArg (fun k => (ids[k]!).val) hij)

/-- Completeness of `recover_secret`, without identifying the result: it returns `Ok` with a
coefficient list that has no trailing zero. With no
wrong share among the sorted shares the optimistic attempt succeeds; otherwise online error
correction does. -/
theorem recover_secret_complete_ok (ids degrees : Slice Std.Usize) (vals : Slice F)
    (order : Slice Std.Usize) (pts : Slice F) (t degree : Std.Usize)
    (hpts : pts.val.Nodup) (hsize : SizeOk pts.length)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max) (hn : 3 * t.val + 1 ≤ pts.length)
    (hdeglen : degrees.length = ids.length) (hdegs : ∀ d ∈ degrees.val, d = degree)
    (hvals : vals.length = ids.length) (hordlen : order.length = ids.length)
    (hord : ∀ j < ids.length, (order.val[j]!).val < ids.length)
    (hsorted : ∀ i j, i < j → j < ids.length →
      (ids.val[(order.val[i]!).val]!).val < (ids.val[(order.val[j]!).val]!).val)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hg0 : pi.domain_vanishing (Slice.len pts) ⦃ g0 => L.toPoly g0 = nodal pts.val ⦄)
    (p : F[X]) (hp : p.natDegree ≤ degree.val)
    (B : Finset ℕ) (hBt : B.card ≤ t.val)
    (henough : degree.val + t.val + 1 + B.card ≤ ids.length)
    (hhonest : ∀ j < ids.length, j ∉ B →
      vals.val[j]! = p.eval (pts.val[(ids.val[j]!).val]!)) :
    kernel.recover_secret fi pi ids degrees vals order pts t ⦃ r =>
      ∃ coeffs secret, r = core.result.Result.Ok (coeffs, secret) ∧
          coeffs.val.getLast? ≠ some 0 ⦄ := by
  unfold kernel.recover_secret
  simp only [step_simps]
  spec_split as hcond
  · -- `vals` and `ids` have the same length
    exfalso
    simp [hvals] at hcond
  · have hn' : 3 * t.val + 1 ≤ (Slice.len pts).val := by rw [Slice.len_val]; exact hn
    have hrange' : ∀ j < ids.length, (ids.val[j]!).val < (Slice.len pts).val := by
      rw [Slice.len_val]; exact hrange
    have henough' : degree.val + t.val + 1 ≤ ids.length := by omega
    step with check_shares_complete ids degrees order (Slice.len pts) t degree ht hn' hdeglen
      hordlen hdegs hord hsorted hrange' henough' as ⟨r, hr⟩
    subst hr
    simp only
    step with recover_secret_loop_spec as ⟨sorted_ids, sorted_vals, hsi, hsv⟩
    · -- the loop starts with no identifier collected
      simp
    · -- the loop starts with no value collected
      simp
    -- the sorted lists, entry by entry: sorted position `j` holds the share of position
    -- `order[j]`
    have hlen_ids : sorted_ids.val.length = ids.length := by
      rw [hsi, List.length_map, List.length_range, Slice.len_val]
    have hlen_vals : sorted_vals.val.length = ids.length := by
      rw [hsv, List.length_map, List.length_range, Slice.len_val]
    have hsids : ∀ j < ids.length, sorted_ids.val[j]! = ids.val[(order.val[j]!).val]! := by
      intro j hj
      rw [hsi]
      exact recover_secret_getElem!_map_range _ _ j (by rw [Slice.len_val]; exact hj)
    have hsvals : ∀ j < ids.length, sorted_vals.val[j]! = vals.val[(order.val[j]!).val]! := by
      intro j hj
      rw [hsv]
      exact recover_secret_getElem!_map_range _ _ j (by rw [Slice.len_val]; exact hj)
    -- the identifiers are distinct and below `n`, so there are at most `n` shares
    have hlen_le : ids.length ≤ pts.length :=
      recover_secret_len_le (fun j => (ids.val[(order.val[j]!).val]!).val) ids.length
        pts.length hsorted (fun j hj => hrange _ (hord j hj))
    have hsize2 : 2 * pts.length ≤ Std.Usize.max := Nat.le_trans (Nat.le_add_left _ _) hsize
    have hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max := by
      unfold SizeOk at hsize
      nlinarith
    have hinj := recover_secret_injOn (fun j => (ids.val[(order.val[j]!).val]!).val)
      ids.length hsorted
    -- `B'`: the sorted positions that hold a share of `B`
    have hB'card := recover_secret_complete_card_le ids.val order.val ids.length B hsorted
    have hrange_s : ∀ j < ids.length, (sorted_ids.val[j]!).val < pts.length := fun j hj => by
      rw [hsids j hj]; exact hrange _ (hord j hj)
    have hdistinct_s : ∀ i < ids.length, ∀ j < ids.length, i ≠ j →
        (sorted_ids.val[i]!).val ≠ (sorted_ids.val[j]!).val := by
      intro i hi j hj hij heq
      rw [hsids i hi, hsids j hj] at heq
      exact hij (hinj (by simpa using hi) (by simpa using hj) heq)
    have hhonest_s : ∀ j < ids.length,
        j ∉ (Finset.range ids.length).filter (fun s => (order.val[s]!).val ∈ B) →
        sorted_vals.val[j]! = p.eval (pts.val[(sorted_ids.val[j]!).val]!) := by
      intro j hj hjB
      have hnB : (order.val[j]!).val ∉ B := fun h =>
        hjB (Finset.mem_filter.mpr ⟨Finset.mem_range.mpr hj, h⟩)
      rw [hsvals j hj, hsids j hj]
      exact hhonest _ (hord j hj) hnB
    -- Step 1: the optimistic attempt on the first `needed = degree + t + 1` sorted shares
    step as ⟨i2, hi2⟩
    step as ⟨needed, hneeded⟩
    have hneeded_val : needed.val = degree.val + t.val + 1 := by scalar_tac
    have hn_ids : needed.val ≤ sorted_ids.length := by
      show needed.val ≤ sorted_ids.val.length; omega
    have hn_vals : needed.val ≤ sorted_vals.length := by
      show needed.val ≤ sorted_vals.val.length; omega
    step as ⟨s, hs, hslen⟩
    step as ⟨s1, hs1, hs1len⟩
    simp only [List.slice_zero_j] at hs hs1
    have hs_get : ∀ j < s.length, s.val[j]! = sorted_ids.val[j]! := by
      intro j hj
      rw [hs, getElem!_pos _ j (by simp; omega), List.getElem_take,
        ← getElem!_pos sorted_ids.val j (by omega)]
    have hs1_get : ∀ j < s.length, s1.val[j]! = sorted_vals.val[j]! := by
      intro j hj
      rw [hs1, getElem!_pos _ j (by simp; omega), List.getElem_take,
        ← getElem!_pos sorted_vals.val j (by omega)]
    have hdeg_s : degree.val < s.length := by omega
    have hvals_s : s.length ≤ s1.length := by omega
    have hrange_s' : ∀ j < s.length, (s.val[j]!).val < pts.length := by
      intro j hj
      rw [hs_get j hj]
      exact hrange_s j (by omega)
    have hsum_s : degree.val + t.val + 1 ≤ Std.Usize.max := by omega
    have hfit_s : degree.val + 1 < Std.Usize.max := by omega
    by_cases hB0 : ((Finset.range ids.length).filter fun s => (order.val[s]!).val ∈ B).card = 0
    · -- no wrong share among the sorted ones: the optimistic attempt returns `p`
      have hBe := Finset.card_eq_zero.mp hB0
      have hdistinct1 : ∀ i < s.length, ∀ j < s.length, i ≠ j →
          (s.val[i]!).val ≠ (s.val[j]!).val := by
        intro i hi j hj hij
        rw [hs_get i hi, hs_get j hj]
        exact hdistinct_s i (by omega) j (by omega) hij
      have hcorrect1 : ∀ j < s.length, s1.val[j]! = p.eval (pts.val[(s.val[j]!).val]!) := by
        intro j hj
        rw [hs_get j hj, hs1_get j hj]
        exact hhonest_s j (by omega) (by rw [hBe]; exact Finset.notMem_empty j)
      have hen1 : degree.val + t.val + 1 ≤ s.length := by omega
      step with robust_interpolate_fnt_complete (fi := fi) (pi := pi) (p := p) as ⟨r, Q, hr, hQ⟩
      subst hr
      simp only
      have hQfit : (L.toPoly Q).natDegree < Std.Usize.max := by rw [hQ]; omega
      step with copy_coeffs_spec_normalized as ⟨v, hv, hvlast⟩
      step as ⟨t1, ht1⟩
      step as ⟨t2, ht2⟩
      exact ⟨v, t2, rfl, hvlast⟩
    · -- at least one wrong share
      have hB1 : 1 ≤ ((Finset.range ids.length).filter fun s =>
          (order.val[s]!).val ∈ B).card := by omega
      step with robust_interpolate_fnt_spec as ⟨r, hr⟩
      rcases r with poly | e
      · obtain ⟨hdeg, -⟩ := hr poly rfl
        have hpolyfit : (L.toPoly poly).natDegree < Std.Usize.max := by omega
        simp only
        step with copy_coeffs_spec_normalized as ⟨v, hv, hvlast⟩
        step as ⟨t1, ht1⟩
        step as ⟨t2, ht2⟩
        exact ⟨v, t2, rfl, hvlast⟩
      · -- Step 2: online error correction on all the sorted shares
        have hderef_ids : (alloc.vec.Vec.deref sorted_ids).val = sorted_ids.val := by
          simp only [alloc.vec.Vec.deref, Slice.from_val]
        have hderef_vals : (alloc.vec.Vec.deref sorted_vals).val = sorted_vals.val := by
          simp only [alloc.vec.Vec.deref, Slice.from_val]
        have hlen_s : (alloc.vec.Vec.deref sorted_ids).length = ids.length := by
          simp only [Slice.length, hderef_ids, hlen_ids]
        have hlen_eq : (alloc.vec.Vec.deref sorted_ids).length =
            (alloc.vec.Vec.deref sorted_vals).length := by
          simp only [Slice.length, hderef_ids, hderef_vals, hlen_ids, hlen_vals]
        have hrange_d : ∀ j < (alloc.vec.Vec.deref sorted_ids).length,
            ((alloc.vec.Vec.deref sorted_ids).val[j]!).val < pts.length := by
          intro j hj
          rw [hlen_s] at hj
          rw [hderef_ids]
          exact hrange_s j hj
        have hdistinct_d : ∀ i < (alloc.vec.Vec.deref sorted_ids).length,
            ∀ j < (alloc.vec.Vec.deref sorted_ids).length, i ≠ j →
            ((alloc.vec.Vec.deref sorted_ids).val[i]!).val ≠
              ((alloc.vec.Vec.deref sorted_ids).val[j]!).val := by
          intro i hi j hj
          rw [hlen_s] at hi hj
          rw [hderef_ids]
          exact hdistinct_s i hi j hj
        have hhonest_d : ∀ j < (alloc.vec.Vec.deref sorted_ids).length,
            j ∉ (Finset.range ids.length).filter (fun s => (order.val[s]!).val ∈ B) →
            (alloc.vec.Vec.deref sorted_vals).val[j]! =
              p.eval (pts.val[((alloc.vec.Vec.deref sorted_ids).val[j]!).val]!) := by
          intro j hj hjB
          rw [hlen_s] at hj
          rw [hderef_ids, hderef_vals]
          exact hhonest_s j hj hjB
        have hspec := WP.spec_and
          (oec_decode_spec (fi := fi) (pi := pi) pts (alloc.vec.Vec.deref sorted_ids)
            (alloc.vec.Vec.deref sorted_vals) degree t hlen_eq hrange_d hsize2 hsum
            (WP.spec_mono hg0 fun _ _ => trivial))
          (oec_decode_complete (fi := fi) (pi := pi) pts (alloc.vec.Vec.deref sorted_ids)
            (alloc.vec.Vec.deref sorted_vals) degree t hlen_eq hrange_d hsize2 hsum hpts
            hdistinct_d hg0 p hp _ _ le_rfl hB1 (hB'card.trans hBt) (by rw [hlen_s]; omega)
            hhonest_d)
        simp only
        step with hspec as ⟨r1, hr1, Q, hQr⟩
        subst hQr
        obtain ⟨hdeg, -⟩ := hr1 Q rfl
        have hQfit : (L.toPoly Q).natDegree < Std.Usize.max := by omega
        simp only
        step with copy_coeffs_spec_normalized as ⟨v, hv, hvlast⟩
        step as ⟨t1, ht1⟩
        step as ⟨t2, ht2⟩
        exact ⟨v, t2, rfl, hvlast⟩

/-- **`recover_secret` is complete.** With at most `t` wrong shares and at least
`degree + t + 1 + |B|` shares, it returns the shared polynomial and its value at `0`. -/
theorem recover_secret_complete (ids degrees : Slice Std.Usize) (vals : Slice F)
    (order : Slice Std.Usize) (pts : Slice F) (t degree : Std.Usize)
    (hpts : pts.val.Nodup) (hsize : SizeOk pts.length)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max) (hn : 3 * t.val + 1 ≤ pts.length)
    (hdeglen : degrees.length = ids.length) (hdegs : ∀ d ∈ degrees.val, d = degree)
    (hvals : vals.length = ids.length) (hordlen : order.length = ids.length)
    (hord : ∀ j < ids.length, (order.val[j]!).val < ids.length)
    (hsorted : ∀ i j, i < j → j < ids.length →
      (ids.val[(order.val[i]!).val]!).val < (ids.val[(order.val[j]!).val]!).val)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hg0 : pi.domain_vanishing (Slice.len pts) ⦃ g0 => L.toPoly g0 = nodal pts.val ⦄)
    (p : F[X]) (hp : p.natDegree ≤ degree.val)
    (B : Finset ℕ) (hBt : B.card ≤ t.val)
    (henough : degree.val + t.val + 1 + B.card ≤ ids.length)
    (hhonest : ∀ j < ids.length, j ∉ B →
      vals.val[j]! = p.eval (pts.val[(ids.val[j]!).val]!)) :
    kernel.recover_secret fi pi ids degrees vals order pts t ⦃ r =>
      ∃ coeffs, r = core.result.Result.Ok (coeffs, p.eval 0) ∧ ofCoeffs coeffs.val = p ⦄ := by
  -- the hypotheses of the soundness theorem
  have hlenmax : ids.length ≤ Std.Usize.max := Slice.length_ineq ids
  have hdeg : ∀ d ∈ degrees.val, d.val + t.val + 1 ≤ Std.Usize.max := by
    intro d hd
    rw [hdegs d hd]
    omega
  have hp' : ∀ j < ids.length, j ∉ B → p.natDegree ≤ (degrees.val[j]!).val := by
    intro j hj _
    have hj' : j < degrees.val.length := by
      have : degrees.val.length = ids.length := hdeglen
      omega
    have hmem : degrees.val[j]! ∈ degrees.val := by
      rw [getElem!_pos degrees.val j hj']
      exact List.getElem_mem hj'
    rw [hdegs _ hmem]
    exact hp
  apply WP.spec_mono (WP.spec_and
    (recover_secret_sound (fi := fi) (pi := pi) ids degrees vals order pts t hpts hsize
      ht hdeg (WP.spec_mono hg0 fun _ _ => trivial) p B hBt hp' hhonest)
    (recover_secret_complete_ok (fi := fi) (pi := pi) ids degrees vals order pts t degree
      hpts hsize ht hn hdeglen hdegs hvals hordlen hord hsorted hrange hg0 p hp B hBt henough
      hhonest))
  rintro r ⟨hs, coeffs, secret, rfl, -⟩
  obtain ⟨hQ, hsec⟩ := hs coeffs secret rfl
  exact ⟨coeffs, by rw [hsec], hQ⟩

end Hbmpc.Code
