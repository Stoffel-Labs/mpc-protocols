module
public import Hbmpc.Code.Spec.CheckShares
@[expose] public section

/-!
# `check_shares` accepts well-formed input

Completeness of the input checks of `recover_secret`: when the inputs have matching lengths,
`n ≥ 3t + 1`, every share carries the same degree, `order` lists the shares by strictly
increasing identifier, every identifier is below `n`, and there are at least `degree + t + 1`
shares, `check_shares` returns that degree.
-/

set_option linter.unusedSectionVars false

open Aeneas Aeneas.Std Result
open Polynomial
open stoffelcrypto
open stoffelcrypto.honeybadger.robust_interpolate

namespace Hbmpc.Code

/-! ## The three loops keep their flags in the good state -/

/-- Loop 0 of `check_shares`: when every degree equals `degree`, the flag stays set. -/
theorem check_shares_complete_loop0 (degrees : Slice Std.Usize) (len degree : Std.Usize)
    (j : Std.Usize)
    (hlen : len.val ≤ degrees.length) (hj : j.val ≤ len.val)
    (hdegs : ∀ d ∈ degrees.val, d = degree) :
    kernel.check_shares_loop0 degrees len degree true j ⦃ r => r = true ⦄ := by
  unfold kernel.check_shares_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × Std.Usize) => len.val - p.2.val)
    (inv := fun p => p.2.val ≤ len.val ∧ p.1 = true)
  · rintro ⟨same_degree, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    unfold kernel.check_shares_loop0.body
    simp only [step_simps]
    spec_split as hjlt
    · -- `j < len`: degree `j` equals `degree`
      have hjd : j.val < degrees.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
      have hi : i = degree := by
        rw [i_post]
        exact hdegs _ (List.getElem_mem _)
      split
      · rename_i hne
        exfalso
        simp [hi] at hne
      · simp only [step_simps]
        let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
        refine ⟨by scalar_tac, hinv, by scalar_tac⟩
    · -- `j = len`: the loop ends with the flag set
      simp only [step_simps]
      exact hinv
  · exact ⟨hj, rfl⟩

/-- Loop 1 of `check_shares`: when `order` lists positions of `ids` by strictly increasing
identifier, no round fails. -/
theorem check_shares_complete_loop1 (ids order : Slice Std.Usize) (len previous : Std.Usize)
    (error : kernel.KernelError) (j : Std.Usize)
    (hids : len.val = ids.length) (horder : len.val = order.length)
    (hj : j.val ≤ len.val)
    (hord : ∀ j < ids.length, (order.val[j]!).val < ids.length)
    (hsorted : ∀ i j, i < j → j < ids.length →
      (ids.val[(order.val[i]!).val]!).val < (ids.val[(order.val[j]!).val]!).val)
    (hprev : 0 < j.val → previous = ids.val[(order.val[j.val - 1]!).val]!) :
    kernel.check_shares_loop1 ids order len previous false error j ⦃ r => r.1 = false ⦄ := by
  unfold kernel.check_shares_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : Std.Usize × Bool × kernel.KernelError × Std.Usize) =>
      len.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ len.val ∧ p.2.1 = false ∧
      (0 < p.2.2.2.val → p.1 = ids.val[(order.val[p.2.2.2.val - 1]!).val]!))
  · rintro ⟨previous, failed, error, j⟩ ⟨hj, hf, hprev⟩
    simp only at hj hf hprev ⊢
    subst hf
    unfold kernel.check_shares_loop1.body
    simp only [step_simps]
    spec_split as hjlt
    · -- round `j`
      have hjo : j.val < order.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
      have e1 : order.val[j.val]! = i := by rw [i_post, getElem!_pos order.val j.val hjo]
      have hilt : i.val < len.val := by
        rw [← e1, hids]
        exact hord j.val (by scalar_tac)
      split
      · -- `order[j] ≥ len` is impossible
        exfalso
        scalar_tac
      · have hii : i.val < ids.val.length := by scalar_tac
        let* ⟨ x, x_post ⟩ ← Slice.index_usize_spec
        have e2 : ids.val[(order.val[j.val]!).val]! = x := by
          rw [e1, x_post, getElem!_pos ids.val i.val hii]
        by_cases hj0 : j > 0#usize
        · simp only [ite_eq_left hj0]
          have hlt : previous.val < x.val := by
            have h0 : 0 < j.val := by scalar_tac
            rw [hprev h0, ← e2]
            exact hsorted (j.val - 1) j.val (by omega) (by scalar_tac)
          split
          · -- the identifier of the previous round again: impossible
            rename_i heq
            exfalso
            have : x.val = previous.val := by simp [heq]
            omega
          · split
            · -- a smaller identifier than in the previous round: impossible
              exfalso
              scalar_tac
            · simp only [step_simps]
              let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
              refine ⟨by scalar_tac, fun _ => ?_, by scalar_tac⟩
              rw [j1_post, Nat.add_sub_cancel, e2]
        · -- the first round: nothing to compare with
          simp only [ite_eq_right hj0, step_simps]
          let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
          refine ⟨by scalar_tac, fun _ => ?_, by scalar_tac⟩
          rw [j1_post, Nat.add_sub_cancel, e2]
    · -- `j = len`: all the rounds are done
      simp only [step_simps]
  · exact ⟨hj, rfl, hprev⟩

/-- Loop 2 of `check_shares`: when every identifier is below `n`, the flag stays set. -/
theorem check_shares_complete_loop2 (ids : Slice Std.Usize) (n len : Std.Usize)
    (bad_id j : Std.Usize)
    (hids : len.val ≤ ids.length) (hj : j.val ≤ len.val)
    (hrange : ∀ i < len.val, (ids.val[i]!).val < n.val) :
    kernel.check_shares_loop2 ids n len true bad_id j ⦃ r => r.1 = true ⦄ := by
  unfold kernel.check_shares_loop2
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × Std.Usize × Std.Usize) => len.val - p.2.2.val)
    (inv := fun p => p.2.2.val ≤ len.val ∧ p.1 = true)
  · rintro ⟨in_range, bad_id, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    subst hinv
    unfold kernel.check_shares_loop2.body
    simp only [step_simps]
    spec_split as hjlt
    · -- round `j`
      have hji : j.val < ids.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
      have e1 : ids.val[j.val]! = i := by rw [i_post, getElem!_pos ids.val j.val hji]
      have hin : i.val < n.val := by
        rw [← e1]
        exact hrange j.val (by scalar_tac)
      split
      · -- an identifier that is not below `n`: impossible
        exfalso
        scalar_tac
      · simp only [step_simps]
        let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
        refine ⟨by scalar_tac, by scalar_tac⟩
    · -- `j = len`: the loop ends with the flag set
      simp only [step_simps]
  · exact ⟨hj, rfl⟩

/-! ## The function -/

/-- `check_shares` accepts well-formed input and returns the common degree. -/
theorem check_shares_complete (ids degrees order : Slice Std.Usize) (n t degree : Std.Usize)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max) (hn : 3 * t.val + 1 ≤ n.val)
    (hdeglen : degrees.length = ids.length) (hordlen : order.length = ids.length)
    (hdegs : ∀ d ∈ degrees.val, d = degree)
    (hord : ∀ j < ids.length, (order.val[j]!).val < ids.length)
    (hsorted : ∀ i j, i < j → j < ids.length →
      (ids.val[(order.val[i]!).val]!).val < (ids.val[(order.val[j]!).val]!).val)
    (hrange : ∀ j < ids.length, (ids.val[j]!).val < n.val)
    (henough : degree.val + t.val + 1 ≤ ids.length) :
    kernel.check_shares ids degrees order n t ⦃ r => r = core.result.Result.Ok degree ⦄ := by
  unfold kernel.check_shares
  simp only [step_simps]
  have hlen : (Slice.len ids).val = ids.length := Slice.len_val ids
  spec_split as hdl
  · -- `degrees` and `ids` have the same length
    exfalso
    simp [hdeglen] at hdl
  · spec_split as hol
    · -- `order` and `ids` have the same length
      exfalso
      simp [hordlen] at hol
    · let* ⟨ i2, i2_post ⟩ ← Usize.mul_spec
      let* ⟨ i3, i3_post ⟩ ← Usize.add_spec
      spec_split as hn'
      · -- `n ≥ 3t + 1`
        exfalso
        scalar_tac
      · spec_split as hlen0
        · -- there is at least one share
          exfalso
          scalar_tac
        · have hpos : 0 < degrees.length := by scalar_tac
          let* ⟨ d0, d0_post ⟩ ← Slice.index_usize_spec
          have hd0 : d0 = degree := by
            rw [d0_post]
            exact hdegs _ (List.getElem_mem _)
          have hdegs0 : ∀ d ∈ degrees.val, d = d0 := fun d hd => (hdegs d hd).trans hd0.symm
          have hlen1 : (Slice.len ids).val ≤ degrees.length := by scalar_tac
          let* ⟨ same_degree, same_degree_post ⟩ ← check_shares_complete_loop0
          spec_split as hsame
          · have hids1 : (Slice.len ids).val = ids.length := hlen
            have hord1 : (Slice.len ids).val = order.length := by scalar_tac
            let* ⟨ failed, error, failed_post ⟩ ← check_shares_complete_loop1
            spec_split as hfailed
            · exfalso
              simp [failed_post] at hfailed
            · have hrange1 : ∀ i < (Slice.len ids).val, (ids.val[i]!).val < n.val := by
                rw [hlen]
                exact hrange
              let* ⟨ in_range, bad_id, in_range_post ⟩ ← check_shares_complete_loop2
              spec_split as hin
              · let* ⟨ i4, i4_post ⟩ ← Usize.add_spec
                let* ⟨ i5, i5_post ⟩ ← Usize.add_spec
                spec_split as hfew
                · -- there are enough shares
                  exfalso
                  scalar_tac
                · simp only [step_simps]
                  rw [hd0]
              · exfalso
                simp [in_range_post] at hin
          · exfalso
            simp [same_degree_post] at hsame

end Hbmpc.Code
