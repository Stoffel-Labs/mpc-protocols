module
public import Hbmpc.Code.Complete.GaoRsDecode
public import Hbmpc.Code.Spec.OecDecode
@[expose] public section

/-!
# `oec_decode` succeeds with enough shares

Completeness of online error correction: with at most `e` wrong shares, `1 ≤ e ≤ t`, and at
least `degree + t + 1 + e` shares, the round `r = e` decodes the shared polynomial
(`Hbmpc.ReedSolomon.oec_round_complete` with `gao_rs_decode_refines`), so the function returns a
polynomial; by `oec_decode_spec` it is the shared one.

Called without `g0_all` it cannot run a round, and asks for `g0_all` instead (`NeedG0`).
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

/-! ## The positions a round fills in -/

/-- `Vec::deref` gives a slice with the same elements. -/
theorem oec_complete_deref_val {α : Type} (v : alloc.vec.Vec α) :
    (alloc.vec.Vec.deref v).val = v.val := by
  simp [alloc.vec.Vec.deref]

/-- The positions not marked as erased are the parties `ids[j]`, `j < required`. -/
theorem oec_complete_received_eq (ids : Slice Std.Usize) (erased : Slice Bool)
    (n required : ℕ)
    (hrange : ∀ j < required, (ids.val[j]!).val < n)
    (hE : ∀ pos < n, erased.val[pos]! = false ↔ ∃ j < required, (ids.val[j]!).val = pos) :
    gaoReceived erased n = (Finset.range required).image (fun j => (ids.val[j]!).val) := by
  ext pos
  simp only [gaoReceived, Finset.mem_filter, Finset.mem_range, Finset.mem_image]
  constructor
  · rintro ⟨hpos, hfalse⟩
    exact (hE pos hpos).mp hfalse
  · rintro ⟨j, hj, rfl⟩
    exact ⟨hrange j hj, (hE _ (hrange j hj)).mpr ⟨j, hj, rfl⟩⟩

/-- The parties `ids[j]`, `j < required`, are `required` distinct positions. -/
theorem oec_complete_card_image (ids : Slice Std.Usize) (required : ℕ)
    (hreq : required ≤ ids.length)
    (hdistinct : ∀ i < ids.length, ∀ j < ids.length, i ≠ j →
      (ids.val[i]!).val ≠ (ids.val[j]!).val) :
    ((Finset.range required).image (fun j => (ids.val[j]!).val)).card = required := by
  rw [Finset.card_image_of_injOn, Finset.card_range]
  intro a ha b hb hab
  simp only [Finset.coe_range, Set.mem_Iio] at ha hb
  by_contra hne
  exact hdistinct a (by omega) b (by omega) hne hab

/-- Distinct positions have distinct evaluation points. -/
theorem oec_complete_injOn (pts : Slice F) (hpts : pts.val.Nodup) (A : Finset ℕ)
    (hA : ∀ pos ∈ A, pos < pts.length) :
    Set.InjOn (fun k => pts.val[k]!) (A : Set ℕ) := by
  intro a ha b hb hab
  have ha' := hA a (Finset.mem_coe.mp ha)
  have hb' := hA b (Finset.mem_coe.mp hb)
  simp only at hab
  rw [getElem!_pos pts.val a ha', getElem!_pos pts.val b hb'] at hab
  exact hpts.getElem_inj_iff.mp hab

/-- Among the first `len` shares, all but those in `B` lie on `p`. -/
theorem oec_complete_matchCount (pts : List F) (ids : List Std.Usize) (vals : List F)
    (p : F[X]) (B : Finset ℕ) (len : ℕ) (hlen : len ≤ ids.length)
    (hhonest : ∀ j < ids.length, j ∉ B → vals[j]! = p.eval (pts[(ids[j]!).val]!)) :
    len - B.card ≤ matchCount p pts ids vals len := by
  unfold matchCount
  have hsub : Finset.range len \ B ⊆ (Finset.range len).filter
      (fun j => p.eval (pts[(ids[j]!).val]!) = vals[j]!) := by
    intro j hj
    rw [Finset.mem_sdiff, Finset.mem_range] at hj
    rw [Finset.mem_filter, Finset.mem_range]
    exact ⟨hj.1, (hhonest j (by omega) hj.2).symm⟩
  have h1 : (Finset.range len).card - B.card ≤ (Finset.range len \ B).card :=
    Finset.le_card_sdiff _ _
  rw [Finset.card_range] at h1
  exact h1.trans (Finset.card_le_card hsub)

/-- **The round `r = e` in the model.** The received positions `A` are the parties of the first
`required = degree + t + 1 + e` shares, which carry their values, and at most `e` of those
shares are wrong. Then Gao's decoder (the model) returns `p`. -/
theorem oec_complete_round_model (pts : Slice F) (ids : Slice Std.Usize) (vals : Slice F)
    (y : ℕ → F) (A : Finset ℕ) (degree t e required : ℕ) (p : F[X]) (B : Finset ℕ)
    (hpts : pts.val.Nodup)
    (hreq_ids : required ≤ ids.length)
    (hrange : ∀ j < required, (ids.val[j]!).val < pts.length)
    (hdistinct : ∀ i < ids.length, ∀ j < ids.length, i ≠ j →
      (ids.val[i]!).val ≠ (ids.val[j]!).val)
    (hA : A = (Finset.range required).image (fun j => (ids.val[j]!).val))
    (hy : ∀ j < required, y (ids.val[j]!).val = vals.val[j]!)
    (hp : p.natDegree ≤ degree) (hB : B.card ≤ e) (het : e ≤ t)
    (hreq : required = degree + t + 1 + e)
    (hhonest : ∀ j < ids.length, j ∉ B →
      vals.val[j]! = p.eval (pts.val[(ids.val[j]!).val]!)) :
    Hbmpc.ReedSolomon.gaoDecode (fun k => pts.val[k]!) A y (degree + 1) = some p := by
  have hcard := oec_complete_card_image ids required hreq_ids hdistinct
  rw [← hA] at hcard
  have hAlt : ∀ pos ∈ A, pos < pts.length := by
    intro pos hpos
    rw [hA, Finset.mem_image] at hpos
    obtain ⟨j, hj, rfl⟩ := hpos
    exact hrange j (Finset.mem_range.mp hj)
  have hinj := oec_complete_injOn pts hpts A hAlt
  have hEcard : ((B ∩ Finset.range required).image (fun j => (ids.val[j]!).val)).card ≤ e :=
    Finset.card_image_le.trans ((Finset.card_le_card Finset.inter_subset_left).trans hB)
  have hhon : ∀ pos ∈ A,
      pos ∉ (B ∩ Finset.range required).image (fun j => (ids.val[j]!).val) →
      y pos = p.eval (pts.val[pos]!) := by
    intro pos hpos hposE
    rw [hA, Finset.mem_image] at hpos
    obtain ⟨j, hj, rfl⟩ := hpos
    have hj' := Finset.mem_range.mp hj
    have hjB : j ∉ B := by
      intro hjB
      exact hposE (Finset.mem_image.mpr ⟨j, Finset.mem_inter.mpr ⟨hjB, hj⟩, rfl⟩)
    rw [hy j hj']
    exact hhonest j (by omega) hjB
  exact (Hbmpc.ReedSolomon.oec_round_complete (y := y) hinj hp het (by omega) hEcard hhon).1

/-! ## The inner loop -/

/-- The inner loop of `oec_decode` copies the first `required` shares: afterwards the positions
not marked as erased are exactly the parties `ids[j]`, `j < required`, and position `ids[j]`
holds `vals[j]`. The parties are distinct, so no write overwrites an earlier one. -/
theorem oec_complete_inner_spec (ids : Slice Std.Usize) (vals : Slice F)
    (required : Std.Usize) (received : alloc.vec.Vec F) (erased : alloc.vec.Vec Bool)
    (i : Std.Usize) (n : ℕ)
    (hids : required.val ≤ ids.length) (hvals : required.val ≤ vals.length)
    (hrange : ∀ j < required.val, (ids.val[j]!).val < n)
    (hdistinct : ∀ a < ids.length, ∀ b < ids.length, a ≠ b →
      (ids.val[a]!).val ≠ (ids.val[b]!).val)
    (hi : i.val ≤ required.val)
    (hrec : received.val.length = n) (hera : erased.val.length = n)
    (hE : ∀ pos < n, erased.val[pos]! = false ↔ ∃ j < i.val, (ids.val[j]!).val = pos)
    (hR : ∀ j < i.val, received.val[(ids.val[j]!).val]! = vals.val[j]!) :
    kernel.oec_decode_loop0_loop0 ids vals required received erased i ⦃ r =>
      r.1.val.length = n ∧ r.2.val.length = n ∧
      (∀ pos < n, r.2.val[pos]! = false ↔ ∃ j < required.val, (ids.val[j]!).val = pos) ∧
      (∀ j < required.val, r.1.val[(ids.val[j]!).val]! = vals.val[j]!) ⦄ := by
  unfold kernel.oec_decode_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × alloc.vec.Vec Bool × Std.Usize) =>
      required.val - p.2.2.val)
    (inv := fun p => p.2.2.val ≤ required.val ∧ p.1.val.length = n ∧ p.2.1.val.length = n ∧
      (∀ pos < n, p.2.1.val[pos]! = false ↔ ∃ j < p.2.2.val, (ids.val[j]!).val = pos) ∧
      (∀ j < p.2.2.val, p.1.val[(ids.val[j]!).val]! = vals.val[j]!))
  · rintro ⟨rcv, ers, k⟩ ⟨hk, hrcv, hers, hE, hR⟩
    simp only at hk hrcv hers hE hR ⊢
    unfold kernel.oec_decode_loop0_loop0.body
    simp only [step_simps]
    spec_split as hkr
    · -- `k < required`: share `k` is written at position `ids[k]`
      have hlt_ids : k.val < ids.val.length := by scalar_tac
      have hlt_vals : k.val < vals.val.length := by scalar_tac
      let* ⟨ v, v_post ⟩ ← Slice.index_usize_spec
      let* ⟨ i1, i1_post ⟩ ← Slice.index_usize_spec
      have e1 : ids.val[k.val]! = i1 := by rw [i1_post, getElem!_pos ids.val k.val hlt_ids]
      have ev : vals.val[k.val]! = v := by rw [v_post, getElem!_pos vals.val k.val hlt_vals]
      have hi1 : i1.val < n := by
        have h := hrange k.val (by scalar_tac)
        rw [e1] at h
        exact h
      let* ⟨ x, back, x_post, back_post ⟩ ← alloc.vec.Vec.index_mut_usize_spec
      let* ⟨ x1, back1, x1_post, back1_post ⟩ ← alloc.vec.Vec.index_mut_usize_spec
      let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
      subst back_post back1_post
      simp only [alloc.vec.Vec.set_val_eq]
      refine ⟨by scalar_tac, by simp [hrcv], by simp [hers], ?_, ?_, by scalar_tac⟩
      · -- the erased flags: position `ids[k]` is now cleared, the others are unchanged
        intro pos hpos
        rw [i2_post]
        by_cases hpi : pos = i1.val
        · subst hpi
          rw [List.set_getElem!_eq ers.val i1.val i1.val false ⟨by omega, rfl⟩]
          exact iff_of_true rfl ⟨k.val, by omega, by rw [e1]⟩
        · rw [List.set_getElem!_ne ers.val i1.val pos false (Or.inl (Ne.symm hpi)), hE pos hpos]
          constructor
          · rintro ⟨j, hj, hjp⟩
            exact ⟨j, by omega, hjp⟩
          · rintro ⟨j, hj, hjp⟩
            refine ⟨j, ?_, hjp⟩
            by_contra hjk
            have hjeq : j = k.val := by omega
            apply hpi
            rw [← hjp, hjeq, e1]
      · -- the values: position `ids[k]` now holds `vals[k]`; the parties are distinct, so the
        -- earlier positions are unchanged
        intro j hj
        rw [i2_post] at hj
        by_cases hjk : j = k.val
        · subst hjk
          rw [e1, List.set_getElem!_eq rcv.val i1.val i1.val v ⟨by omega, rfl⟩, ev]
        · have hjk' : j < k.val := by omega
          have hne : (ids.val[j]!).val ≠ i1.val := by
            rw [← e1]
            exact hdistinct j (by scalar_tac) k.val (by scalar_tac) hjk
          rw [List.set_getElem!_ne rcv.val i1.val _ v (Or.inl (Ne.symm hne))]
          exact hR j hjk'
    · -- `k = required`: the loop stops
      simp only [step_simps]
      have hkeq : k.val = required.val := by scalar_tac
      rw [hkeq] at hE hR
      exact ⟨hrcv, hers, hE, hR⟩
  · exact ⟨hi, hrec, hera, hE, hR⟩

/-- The inner loop of `oec_decode` as a round starts it: from share `0`, with every position
marked as erased. -/
theorem oec_complete_inner_init_spec (ids : Slice Std.Usize) (vals : Slice F)
    (required : Std.Usize) (received : alloc.vec.Vec F) (erased : alloc.vec.Vec Bool) (n : ℕ)
    (hids : required.val ≤ ids.length) (hvals : required.val ≤ vals.length)
    (hrange : ∀ j < required.val, (ids.val[j]!).val < n)
    (hdistinct : ∀ a < ids.length, ∀ b < ids.length, a ≠ b →
      (ids.val[a]!).val ≠ (ids.val[b]!).val)
    (hrec : received.val.length = n) (hera : erased.val = List.replicate n true) :
    kernel.oec_decode_loop0_loop0 ids vals required received erased 0#usize ⦃ r =>
      r.1.val.length = n ∧ r.2.val.length = n ∧
      (∀ pos < n, r.2.val[pos]! = false ↔ ∃ j < required.val, (ids.val[j]!).val = pos) ∧
      (∀ j < required.val, r.1.val[(ids.val[j]!).val]! = vals.val[j]!) ⦄ := by
  apply oec_complete_inner_spec ids vals required received erased 0#usize n hids hvals hrange
    hdistinct (by simp) hrec (by rw [hera]; simp)
  · intro pos hpos
    rw [hera, List.getElem!_replicate true hpos]
    simp
  · intro j hj
    simp at hj

/-! ## The rounds -/

/-- The outer loop of `oec_decode` ends with the flag set, provided the flag is already set or
the round `r = e` is still to come (`found ∨ r ≤ e`). A round `r < e` keeps this whatever
Gao's decoder returns. The round `r = e` has enough shares (`degree + t + 1 + e ≤ ids.len()`),
and at most `e` of them are wrong, so Gao's decoder returns `p` (`oec_complete_round_model`,
`gao_rs_decode_refines`) and at least `degree + t + 1 + e - e = needed` of those shares lie on
`p`: the round sets the flag. -/
theorem oec_complete_loop0_spec (pts : Slice F) (ids : Slice Std.Usize) (vals : Slice F)
    (degree t : Std.Usize) (n needed : Std.Usize) (g0 : P) (found : Bool) (decoded : P)
    (r : Std.Usize)
    (hlen : ids.length = vals.length)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hsize : 2 * pts.length ≤ Std.Usize.max)
    (hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max)
    (hpts : pts.val.Nodup)
    (hdistinct : ∀ i < ids.length, ∀ j < ids.length, i ≠ j →
      (ids.val[i]!).val ≠ (ids.val[j]!).val)
    (hg0 : L.toPoly g0 = nodal pts.val)
    (hn : n.val = pts.length)
    (hneeded : needed.val = degree.val + t.val + 1)
    (p : F[X]) (hp : p.natDegree ≤ degree.val)
    (B : Finset ℕ) (e : ℕ) (hB : B.card ≤ e) (het : e ≤ t.val)
    (henough : degree.val + t.val + 1 + e ≤ ids.length)
    (hhonest : ∀ j < ids.length, j ∉ B →
      vals.val[j]! = p.eval (pts.val[(ids.val[j]!).val]!))
    (hinv0 : found = true ∨ r.val ≤ e) :
    kernel.oec_decode_loop0 fi pi pts ids vals degree t n needed g0 found decoded r ⦃ res =>
      res.1 = true ⦄ := by
  unfold kernel.oec_decode_loop0
  apply loop.spec_decr_nat
    (measure := fun (q : Bool × P × Std.Usize) => t.val + 1 - q.2.2.val)
    (inv := fun q => q.1 = true ∨ q.2.2.val ≤ e)
  · rintro ⟨fnd, dec, rd⟩ hinv
    simp only at hinv ⊢
    unfold kernel.oec_decode_loop0.body
    simp only [step_simps]
    spec_split as hrd
    · -- `rd ≤ t`
      spec_split as hf
      · -- a polynomial was accepted in an earlier round: the loop stops
        simp only [step_simps]
      · -- nothing accepted yet, so the round `e` is still to come: `rd ≤ e`
        have hrde : rd.val ≤ e := by
          rcases hinv with h | h
          · exact absurd h hf
          · exact h
        let* ⟨ i, i_post ⟩ ← Usize.add_spec
        spec_split as hi
        · -- the round reads the first `i = needed + rd` shares
          have hi_ids : i.val ≤ ids.length := by scalar_tac
          have hi_vals : i.val ≤ vals.length := by scalar_tac
          have hi_range : ∀ j < i.val, (ids.val[j]!).val < pts.length :=
            fun j hj => hrange j (Nat.lt_of_lt_of_le hj hi_ids)
          have hi_range' : ∀ j < i.val, (ids.val[j]!).val < n.val :=
            fun j hj => hn ▸ hi_range j hj
          let* ⟨ t1, t1_post ⟩ ← VField.zero_spec
          let* ⟨ received, received_post, received_post1 ⟩ ← alloc.vec.from_elem_global_spec
          · exact VField.clone_eq t1
          let* ⟨ erased, erased_post, erased_post1 ⟩ ← alloc.vec.from_elem_global_spec
          step with oec_complete_inner_init_spec ids vals i received erased n.val
            hi_ids hi_vals hi_range' hdistinct received_post1 erased_post
            as ⟨ received1, erased1, hrec1, hers1, hE1, hR1 ⟩
          let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
          -- Gao's decoder returns; in the round `e` it returns `p`
          have hgao : kernel.gao_rs_decode fi pi pts (alloc.vec.Vec.deref received1)
              (alloc.vec.Vec.deref erased1) i2 g0 ⦃ r1 =>
                rd.val = e → ∃ Q, r1 = core.result.Result.Ok Q ∧ L.toPoly Q = p ⦄ := by
            by_cases hre : rd.val = e
            · -- the round `e`: the received positions are the parties of the first
              -- `degree + t + 1 + e` shares, at most `e` of which are wrong
              have hrecl : (alloc.vec.Vec.deref received1).length = pts.length := by
                simp only [Slice.length, oec_complete_deref_val]
                rw [hrec1, hn]
              have hersl : (alloc.vec.Vec.deref erased1).length = pts.length := by
                simp only [Slice.length, oec_complete_deref_val]
                rw [hers1, hn]
              have hA := oec_complete_received_eq ids (alloc.vec.Vec.deref erased1) pts.length
                i.val hi_range
                (fun pos hpos => by rw [oec_complete_deref_val]; exact hE1 pos (by omega))
              have hcard := oec_complete_card_image ids i.val hi_ids hdistinct
              have hq : Hbmpc.ReedSolomon.gaoDecode (fun k => pts.val[k]!)
                  (gaoReceived (alloc.vec.Vec.deref erased1) pts.length)
                  (fun k => (alloc.vec.Vec.deref received1).val[k]!) i2.val = some p := by
                rw [i2_post]
                exact oec_complete_round_model pts ids vals _ _ degree.val t.val e i.val p B hpts
                  hi_ids hi_range hdistinct hA
                  (fun j hj => by rw [oec_complete_deref_val]; exact hR1 j hj)
                  hp hB het (by scalar_tac) hhonest
              apply WP.spec_mono (gao_rs_decode_refines (fi := fi) (pi := pi) pts
                (alloc.vec.Vec.deref received1) (alloc.vec.Vec.deref erased1) i2 g0 hsize hpts
                hrecl hersl (by scalar_tac) (by rw [hA, hcard]; scalar_tac) hg0 p hq)
              intro r1 h _
              exact h
            · -- an earlier round: nothing is claimed about the result
              apply WP.spec_mono (gao_rs_decode_spec (fi := fi) (pi := pi) pts
                (alloc.vec.Vec.deref received1) (alloc.vec.Vec.deref erased1) i2 g0 hsize)
              intro r1 _ h
              exact absurd h hre
          step with hgao as ⟨ r1, hr1 ⟩
          rcases r1 with poly | err
          · -- Gao's decoder returned a polynomial
            simp only
            let* ⟨ i3, i3_post ⟩ ← oec_decode_count_spec
            split
            · -- accepted: the flag is set
              simp only [step_simps]
              let* ⟨ r2, r2_post ⟩ ← Usize.add_spec
              exact ⟨Or.inl trivial, by scalar_tac⟩
            · -- rejected: not the round `e`, where `p` is returned and enough shares lie on it
              rename_i hlt
              have hne : rd.val ≠ e := by
                intro hre
                obtain ⟨Q, hQ, hQp⟩ := hr1 hre
                cases hQ
                have hm := oec_complete_matchCount pts.val ids.val vals.val p B i.val hi_ids
                  hhonest
                rw [← hQp] at hm
                scalar_tac
              simp only [step_simps]
              let* ⟨ r2, r2_post ⟩ ← Usize.add_spec
              exact ⟨Or.inr (by omega), by scalar_tac⟩
          · -- Gao's decoder failed: not the round `e`
            have hne : rd.val ≠ e := by
              intro hre
              obtain ⟨Q, hQ, _⟩ := hr1 hre
              cases hQ
            simp only [step_simps]
            let* ⟨ r2, r2_post ⟩ ← Usize.add_spec
            exact ⟨Or.inr (by omega), by scalar_tac⟩
        · -- too few shares for this round: impossible, the round `e` has enough
          exfalso
          scalar_tac
    · -- `rd > t`: the loop stops; the round `e ≤ t` has run, so the flag is set
      simp only [step_simps]
      rcases hinv with h | h
      · exact h
      · exfalso
        scalar_tac
  · exact hinv0

/-- Completeness of online error correction: with at most `e` wrong shares, `1 ≤ e ≤ t`, and
at least `degree + t + 1 + e` shares, it returns a polynomial. `g0` is fetched through
`domain_vanishing`, which must return the product of `X - x` over the points. -/
theorem oec_decode_complete (pts : Slice F) (ids : Slice Std.Usize) (vals : Slice F)
    (degree t : Std.Usize)
    (hlen : ids.length = vals.length)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < pts.length)
    (hsize : 2 * pts.length ≤ Std.Usize.max)
    (hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max)
    (hpts : pts.val.Nodup)
    (hdistinct : ∀ i < ids.length, ∀ j < ids.length, i ≠ j →
      (ids.val[i]!).val ≠ (ids.val[j]!).val)
    (hg0 : pi.domain_vanishing (Slice.len pts) ⦃ g0 => L.toPoly g0 = nodal pts.val ⦄)
    (p : F[X]) (hp : p.natDegree ≤ degree.val)
    (B : Finset ℕ) (e : ℕ) (hB : B.card ≤ e) (he : 1 ≤ e) (het : e ≤ t.val)
    (henough : degree.val + t.val + 1 + e ≤ ids.length)
    (hhonest : ∀ j < ids.length, j ∉ B →
      vals.val[j]! = p.eval (pts.val[(ids.val[j]!).val]!)) :
    kernel.oec_decode fi pi pts ids vals degree t ⦃ r => ∃ Q, r = core.result.Result.Ok Q ⦄ := by
  unfold kernel.oec_decode
  simp only [step_simps]
  let* ⟨ i, i_post ⟩ ← Usize.add_spec
  let* ⟨ needed, needed_post ⟩ ← Usize.add_spec
  have hneeded : needed.val = degree.val + t.val + 1 := by scalar_tac
  spec_split as ht
  · -- `t = 0` is impossible: `1 ≤ e ≤ t`
    exfalso
    scalar_tac
  · spec_split as hlt
    · -- too few shares is impossible: there are at least `needed + e > needed`
      exfalso
      scalar_tac
    · -- `g0` is fetched, then the rounds run from `r = 1`, and the round `e` sets the flag
      step with hg0 as ⟨ g0, hg0' ⟩
      let* ⟨ decoded, decoded_post ⟩ ← VPoly.from_coeffs_spec
      step with oec_complete_loop0_spec (fi := fi) (pi := pi) pts ids vals degree t
        (Slice.len pts) needed g0 false decoded 1#usize hlen hrange hsize hsum hpts hdistinct hg0'
        (by simp) hneeded p hp B e hB het henough hhonest (Or.inr (by scalar_tac))
        as ⟨ found, decoded1, hres ⟩
      spec_split as hf
      · simp only [step_simps]
        exact ⟨decoded1, rfl⟩
      · exfalso
        exact hf hres

end Hbmpc.Code
