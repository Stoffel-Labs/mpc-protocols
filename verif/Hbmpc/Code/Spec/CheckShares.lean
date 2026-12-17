module
public import Hbmpc.Code.Basic
@[expose] public section

/-!
# `check_shares`: the input checks of `recover_secret`

If the checks pass, then: the three inputs have the same length; `n ≥ 3t + 1`; all shares
carry the same degree; `order` lists positions of `ids` by strictly increasing identifier (so
the identifiers are distinct); every identifier is below `n`; and there are at least
`degree + t + 1` shares.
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

/-! ## The order check, on lists -/

/-- A sequence that increases at every step increases between any two positions. -/
theorem check_shares_lt_of_adjacent (f : ℕ → ℕ) (len : ℕ)
    (h : ∀ i, i + 1 < len → f i < f (i + 1)) :
    ∀ i j, i < j → j < len → f i < f j := by
  intro i j hij
  induction j with
  | zero => omega
  | succ j ih =>
    intro hj
    have h1 : i < j ∨ i = j := by omega
    rcases h1 with h1 | h1
    · exact lt_trans (ih h1 (by omega)) (h j hj)
    · subst h1
      exact h i hj

/-- What the second loop of `check_shares` knows after `j` rounds without a failure: the first
`j` entries of `order` are positions below `len`, the identifiers at these positions increase
at every step, and `previous` is the last of them. -/
def check_shares_sorted (ids order : List Std.Usize) (len : ℕ) (previous : Std.Usize)
    (j : ℕ) : Prop :=
  (∀ i < j, (order[i]!).val < len) ∧
  (∀ i, i + 1 < j → (ids[(order[i]!).val]!).val < (ids[(order[i + 1]!).val]!).val) ∧
  (0 < j → previous = ids[(order[j - 1]!).val]!)

/-- Before the first round nothing is claimed. -/
theorem check_shares_sorted_zero (ids order : List Std.Usize) (len : ℕ)
    (previous : Std.Usize) : check_shares_sorted ids order len previous 0 := by
  refine ⟨?_, ?_, ?_⟩
  · intro i hi
    omega
  · intro i hi
    omega
  · intro h
    omega

/-- One more round: position `order[j]` is below `len`, and its identifier is above the
previous one (there is no previous one in the first round). -/
theorem check_shares_sorted_succ (ids order : List Std.Usize) (len : ℕ)
    (previous : Std.Usize) (j : ℕ)
    (h : check_shares_sorted ids order len previous j)
    (hlen : (order[j]!).val < len)
    (hprev : 0 < j → previous.val < (ids[(order[j]!).val]!).val) :
    check_shares_sorted ids order len (ids[(order[j]!).val]!) (j + 1) := by
  obtain ⟨hA, hB, hC⟩ := h
  refine ⟨?_, ?_, ?_⟩
  · intro i hi
    have h1 : i < j ∨ i = j := by omega
    rcases h1 with h1 | h1
    · exact hA i h1
    · rw [h1]
      exact hlen
  · intro i hi
    have h1 : i + 1 < j ∨ i + 1 = j := by omega
    rcases h1 with h1 | h1
    · exact hB i h1
    · subst h1
      have hC' := hC (by omega)
      rw [Nat.add_sub_cancel] at hC'
      rw [← hC']
      exact hprev (by omega)
  · intro _
    rw [Nat.add_sub_cancel]

/-- After all the rounds, the identifiers increase between any two positions of `order`. -/
theorem check_shares_sorted_lt (ids order : List Std.Usize) (len : ℕ) (previous : Std.Usize)
    (h : check_shares_sorted ids order len previous len) :
    ∀ i j, i < j → j < len →
      (ids[(order[i]!).val]!).val < (ids[(order[j]!).val]!).val :=
  check_shares_lt_of_adjacent (fun i => (ids[(order[i]!).val]!).val) len h.2.1

/-! ## The three loops -/

/-- Loop 0 of `check_shares`: the flag is still set at the end only if every degree equals
`degree`. -/
theorem check_shares_loop0_spec (degrees : Slice Std.Usize) (len degree : Std.Usize)
    (same_degree : Bool) (j : Std.Usize)
    (hlen : len.val ≤ degrees.length) (hj : j.val ≤ len.val)
    (hinv : same_degree = true → ∀ i < j.val, degrees.val[i]! = degree) :
    kernel.check_shares_loop0 degrees len degree same_degree j ⦃ r =>
      r = true → ∀ i < len.val, degrees.val[i]! = degree ⦄ := by
  unfold kernel.check_shares_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × Std.Usize) => len.val - p.2.val)
    (inv := fun p => p.2.val ≤ len.val ∧
      (p.1 = true → ∀ i < p.2.val, degrees.val[i]! = degree))
  · rintro ⟨same_degree, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    unfold kernel.check_shares_loop0.body
    simp only [step_simps]
    spec_split as hjlt
    · -- `j < len`: degree `j` is compared with the first one
      have hjd : j.val < degrees.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
      have e1 : degrees.val[j.val]! = i := by rw [i_post, getElem!_pos degrees.val j.val hjd]
      split
      · -- a different degree: the flag is cleared
        simp only [step_simps]
        let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
        refine ⟨by scalar_tac, by simp, by scalar_tac⟩
      · -- the same degree: the flag is kept
        rename_i heq
        have heq' : i = degree := UScalar.eq_of_val_eq (by simpa using heq)
        simp only [step_simps]
        let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
        refine ⟨by scalar_tac, fun hs k hk => ?_, by scalar_tac⟩
        have hk' : k < j.val ∨ k = j.val := by scalar_tac
        rcases hk' with hk' | hk'
        · exact hinv hs k hk'
        · rw [hk', e1, heq']
    · -- `j = len`: all the degrees have been compared
      simp only [step_simps]
      intro hs k hk
      exact hinv hs k (by scalar_tac)
  · exact ⟨hj, hinv⟩

/-- Loop 1 of `check_shares`: if it does not fail, `order` holds positions of `ids`, and the
identifiers at these positions increase at every step. -/
theorem check_shares_loop1_spec (ids order : Slice Std.Usize) (len previous : Std.Usize)
    (failed : Bool) (error : kernel.KernelError) (j : Std.Usize)
    (hids : len.val = ids.length) (horder : len.val = order.length)
    (hj : j.val ≤ len.val)
    (hinv : failed = false → check_shares_sorted ids.val order.val len.val previous j.val) :
    kernel.check_shares_loop1 ids order len previous failed error j ⦃ r =>
      r.1 = false →
        ∃ last, check_shares_sorted ids.val order.val len.val last len.val ⦄ := by
  unfold kernel.check_shares_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : Std.Usize × Bool × kernel.KernelError × Std.Usize) =>
      len.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ len.val ∧
      (p.2.1 = false → check_shares_sorted ids.val order.val len.val p.1 p.2.2.2.val))
  · rintro ⟨previous, failed, error, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    unfold kernel.check_shares_loop1.body
    simp only [step_simps]
    spec_split as hjlt
    · spec_split as hfailed
      · -- a failure was recorded in the previous round: the loop stops
        simp only [step_simps]
        simp
      · -- round `j`
        have hjo : j.val < order.val.length := by scalar_tac
        let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
        have e1 : order.val[j.val]! = i := by rw [i_post, getElem!_pos order.val j.val hjo]
        split
        · -- `order[j]` is not a position of `ids`
          simp only [step_simps]
          let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
          refine ⟨by scalar_tac, by simp, by scalar_tac⟩
        · rename_i hilt
          have hii : i.val < ids.val.length := by scalar_tac
          let* ⟨ x, x_post ⟩ ← Slice.index_usize_spec
          have e2 : ids.val[(order.val[j.val]!).val]! = x := by
            rw [e1, x_post, getElem!_pos ids.val i.val hii]
          have hf : failed = false := by simpa using hfailed
          have hpos : (order.val[j.val]!).val < len.val := by
            rw [e1]
            scalar_tac
          -- what remains to be shown when round `j` succeeds
          have hround : ∀ j1 : Std.Usize, j1.val = j.val + 1 →
              (0 < j.val → previous.val < x.val) →
              check_shares_sorted ids.val order.val len.val x j1.val := by
            intro j1 hj1 hprev
            rw [hj1, ← e2]
            refine check_shares_sorted_succ _ _ _ _ _ (hinv hf) hpos ?_
            rw [e2]
            exact hprev
          by_cases hj0 : j > 0#usize
          · simp only [ite_eq_left hj0]
            split
            · -- the identifier of the previous round again
              simp only [step_simps]
              let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
              refine ⟨by scalar_tac, by simp, by scalar_tac⟩
            · rename_i hne
              split
              · -- a smaller identifier than in the previous round
                simp only [step_simps]
                let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
                refine ⟨by scalar_tac, by simp, by scalar_tac⟩
              · -- a larger identifier than in the previous round
                rename_i hnlt
                simp only [step_simps]
                let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
                refine ⟨by scalar_tac, fun _ => hround j1 j1_post fun _ => ?_, by scalar_tac⟩
                scalar_tac
          · -- the first round: nothing to compare with
            simp only [ite_eq_right hj0, step_simps]
            let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
            refine ⟨by scalar_tac, fun _ => hround j1 j1_post fun h0 => ?_, by scalar_tac⟩
            scalar_tac
    · -- `j = len`: all the rounds are done
      simp only [step_simps]
      intro hf
      have hjl : j.val = len.val := by scalar_tac
      exact ⟨previous, hjl ▸ hinv hf⟩
  · exact ⟨hj, hinv⟩

/-- Loop 2 of `check_shares`: the flag is still set at the end only if every identifier is
below `n`. -/
theorem check_shares_loop2_spec (ids : Slice Std.Usize) (n len : Std.Usize)
    (in_range : Bool) (bad_id j : Std.Usize)
    (hids : len.val ≤ ids.length) (hj : j.val ≤ len.val)
    (hinv : in_range = true → ∀ i < j.val, (ids.val[i]!).val < n.val) :
    kernel.check_shares_loop2 ids n len in_range bad_id j ⦃ r =>
      r.1 = true → ∀ i < len.val, (ids.val[i]!).val < n.val ⦄ := by
  unfold kernel.check_shares_loop2
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × Std.Usize × Std.Usize) => len.val - p.2.2.val)
    (inv := fun p => p.2.2.val ≤ len.val ∧
      (p.1 = true → ∀ i < p.2.2.val, (ids.val[i]!).val < n.val))
  · rintro ⟨in_range, bad_id, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    unfold kernel.check_shares_loop2.body
    simp only [step_simps]
    spec_split as hjlt
    · spec_split as hr
      · -- round `j`
        have hji : j.val < ids.val.length := by scalar_tac
        let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
        have e1 : ids.val[j.val]! = i := by rw [i_post, getElem!_pos ids.val j.val hji]
        split
        · -- an identifier that is not below `n`: the flag is cleared
          simp only [step_simps]
          let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
          refine ⟨by scalar_tac, by simp, by scalar_tac⟩
        · -- an identifier below `n`: the flag is kept
          rename_i hin
          simp only [step_simps]
          let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
          refine ⟨by scalar_tac, fun _ k hk => ?_, by scalar_tac⟩
          have hk' : k < j.val ∨ k = j.val := by scalar_tac
          rcases hk' with hk' | hk'
          · exact hinv hr k hk'
          · rw [hk', e1]
            scalar_tac
      · -- the flag was cleared in the previous round: the loop stops
        simp only [step_simps]
        simp
    · -- `j = len`: all the identifiers have been compared
      simp only [step_simps]
      intro hs k hk
      exact hinv hs k (by scalar_tac)
  · exact ⟨hj, hinv⟩

/-! ## The function -/

/-- What a successful `check_shares` establishes. -/
@[step] theorem check_shares_spec (ids degrees order : Slice Std.Usize) (n t : Std.Usize)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max)
    (hdeg : ∀ d ∈ degrees.val, d.val + t.val + 1 ≤ Std.Usize.max) :
    kernel.check_shares ids degrees order n t ⦃ r =>
      ∀ degree, r = core.result.Result.Ok degree →
        degrees.length = ids.length ∧ order.length = ids.length ∧
        3 * t.val + 1 ≤ n.val ∧
        degrees.val ≠ [] ∧ (∀ d ∈ degrees.val, d = degree) ∧
        (∀ j < ids.length, (order.val[j]!).val < ids.length) ∧
        (∀ i j, i < j → j < ids.length →
          (ids.val[(order.val[i]!).val]!).val < (ids.val[(order.val[j]!).val]!).val) ∧
        (∀ j < ids.length, (ids.val[j]!).val < n.val) ∧
        degree.val + t.val + 1 ≤ ids.length ⦄ := by
  unfold kernel.check_shares
  simp only [step_simps]
  spec_split as hdl
  · -- `degrees` and `ids` have different lengths
    simp only [step_simps]
    intro d hd
    cases hd
  · spec_split as hol
    · -- `order` and `ids` have different lengths
      simp only [step_simps]
      intro d hd
      cases hd
    · let* ⟨ i2, i2_post ⟩ ← Usize.mul_spec
      let* ⟨ i3, i3_post ⟩ ← Usize.add_spec
      spec_split as hn
      · -- `n < 3t + 1`
        simp only [step_simps]
        intro d hd
        cases hd
      · spec_split as hlen0
        · -- no shares
          simp only [step_simps]
          intro d hd
          cases hd
        · have hlen : (Slice.len ids).val = ids.length := Slice.len_val ids
          have hdlen : degrees.length = ids.length := by simpa using hdl
          have holen : order.length = ids.length := by simpa using hol
          have hpos : 0 < ids.length := by scalar_tac
          let* ⟨ degree, degree_post ⟩ ← Slice.index_usize_spec
          let* ⟨ same_degree, same_degree_post ⟩ ← check_shares_loop0_spec
          spec_split as hsame
          · let* ⟨ failed, error, failed_post ⟩ ← check_shares_loop1_spec
            · intro _
              exact check_shares_sorted_zero _ _ _ _
            spec_split as hfailed
            · -- the order check failed
              simp only [step_simps]
              intro d hd
              cases hd
            · let* ⟨ in_range, bad_id, in_range_post ⟩ ← check_shares_loop2_spec
              spec_split as hrange
              · have hdmax : degree.val + t.val + 1 ≤ Std.Usize.max :=
                  hdeg degree (by rw [degree_post]; exact List.getElem_mem _)
                let* ⟨ i4, i4_post ⟩ ← Usize.add_spec
                let* ⟨ i5, i5_post ⟩ ← Usize.add_spec
                spec_split as hfew
                · -- fewer than `degree + t + 1` shares
                  simp only [step_simps]
                  intro d hd
                  cases hd
                · -- all the checks passed
                  simp only [step_simps]
                  intro d hd
                  cases hd
                  obtain ⟨last, hs⟩ := failed_post (by simpa using hfailed)
                  rw [hlen] at same_degree_post in_range_post hs
                  refine ⟨hdlen, holen, by scalar_tac, List.ne_nil_of_length_pos (by scalar_tac),
                    ?_, hs.1, check_shares_sorted_lt _ _ _ _ hs, in_range_post hrange,
                    by scalar_tac⟩
                  intro d hd
                  obtain ⟨k, hk, rfl⟩ := List.mem_iff_getElem.mp hd
                  rw [← getElem!_pos degrees.val k hk]
                  exact same_degree_post hsame k (by scalar_tac)
              · -- an identifier that is not below `n`
                simp only [step_simps]
                intro d hd
                cases hd
          · -- two shares with different degrees
            simp only [step_simps]
            intro d hd
            cases hd

end Hbmpc.Code
