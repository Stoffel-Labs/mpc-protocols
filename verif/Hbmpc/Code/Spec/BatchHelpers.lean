module
public import Hbmpc.Code.Basic
@[expose] public section

/-!
# Helpers of `batch_recover_secret`: `width_at`, `value_at`, `check_batch`

`evals[j]` is `(sender id, values)`, where `values[c]` is that sender's evaluation of the
`c`-th polynomial.

If `check_batch` passes, then: `order` has the length of `evals`; `n ≥ 3t + 1`; all senders
sent the same positive number of values; `order` lists positions of `evals` by strictly
increasing sender id (so the ids are distinct); every id is below `n`; and there are at least
`degree + t + 1` senders.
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

/-- `width_at` returns the number of values sent by the sender at position `j`. -/
@[step] theorem width_at_spec (evals : Slice (Std.Usize × alloc.vec.Vec F)) (j : Std.Usize)
    (hj : j.val < evals.length) :
    kernel.width_at fi evals j ⦃ w => w.val = (evals.val[j.val]!).2.length ⦄ := by
  unfold kernel.width_at
  have h : evals.val[j.val]! = evals.val[j.val] := getElem!_pos evals.val j.val hj
  step as ⟨id, v, hv⟩
  rw [h, ← hv]
  simp

/-- `value_at` returns the value for chunk `c` sent by the sender at position `j`. -/
@[step] theorem value_at_spec (evals : Slice (Std.Usize × alloc.vec.Vec F)) (j c : Std.Usize)
    (hj : j.val < evals.length) (hc : c.val < (evals.val[j.val]!).2.length) :
    kernel.value_at fi evals j c ⦃ v => v = (evals.val[j.val]!).2.val[c.val]! ⦄ := by
  unfold kernel.value_at
  have h : evals.val[j.val]! = evals.val[j.val] := getElem!_pos evals.val j.val hj
  step as ⟨id, v, hv⟩
  rw [h, ← hv] at hc ⊢
  simp only at hc ⊢
  step as ⟨x, hx⟩
  rw [hx]
  exact (getElem!_pos v.val c.val hc).symm

/-- A sequence that increases at every step increases between any two positions. -/
theorem check_batch_lt_of_adjacent (f : ℕ → ℕ) (len : ℕ)
    (h : ∀ i, i + 1 < len → f i < f (i + 1)) :
    ∀ i j, i < j → j < len → f i < f j := by
  intro i j hij
  induction j with
  | zero => omega
  | succ j ih =>
    intro hj
    rcases Nat.lt_succ_iff_lt_or_eq.mp hij with h1 | h1
    · exact lt_trans (ih h1 (by omega)) (h j hj)
    · subst h1
      exact h i hj

/-- An injective map of `{0, …, len - 1}` into itself reaches every element. -/
theorem check_batch_surj (f : ℕ → ℕ) (len : ℕ)
    (hlt : ∀ j < len, f j < len)
    (hinj : ∀ i < len, ∀ j < len, f i = f j → i = j) :
    ∀ p < len, ∃ j < len, f j = p := by
  intro p hp
  have hs : Set.SurjOn f (Finset.range len : Set ℕ) (Finset.range len : Set ℕ) := by
    apply Finset.surjOn_of_injOn_of_card_le
    · intro j hj
      simp only [Finset.coe_range, Set.mem_Iio] at hj ⊢
      exact hlt j hj
    · intro i hi j hj hij
      simp only [Finset.coe_range, Set.mem_Iio] at hi hj
      exact hinj i hi j hj hij
    · exact le_rfl
  obtain ⟨j, hj, hjp⟩ := hs (by simpa using hp)
  exact ⟨j, by simpa using hj, hjp⟩

/-- If `order` maps the positions of `evals` to positions of `evals` and the ids it lists are
strictly increasing, then it lists every position, so a bound on the listed ids is a bound on
all ids. -/
theorem check_batch_ids_lt (evals : List (Std.Usize × alloc.vec.Vec F))
    (order : List Std.Usize) (n : ℕ)
    (h1 : ∀ i < evals.length, (order[i]!).val < evals.length)
    (h2 : ∀ i j, i < j → j < evals.length →
      ((evals[(order[i]!).val]!).1).val < ((evals[(order[j]!).val]!).1).val)
    (h3 : ∀ i < evals.length, ((evals[(order[i]!).val]!).1).val < n) :
    ∀ e ∈ evals, e.1.val < n := by
  intro e he
  obtain ⟨p, hp, rfl⟩ := List.getElem_of_mem he
  have hinj : ∀ a < evals.length, ∀ b < evals.length,
      (order[a]!).val = (order[b]!).val → a = b := by
    intro a ha b hb hab
    rcases Nat.lt_trichotomy a b with h | h | h
    · have := h2 a b h hb
      rw [hab] at this
      exact absurd this (lt_irrefl _)
    · exact h
    · have := h2 b a h ha
      rw [hab] at this
      exact absurd this (lt_irrefl _)
  obtain ⟨k, hk, hkp⟩ := check_batch_surj (fun k => (order[k]!).val) evals.length h1 hinj p hp
  have hkp' : (order[k]!).val = p := hkp
  have := h3 k hk
  rw [hkp', getElem!_pos evals p hp] at this
  exact this

/-- Loop 0 of `check_batch`: the flag is still set at the end only if every sender sent
`batch_len` values. -/
theorem check_batch_loop0_spec (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (len batch_len : Std.Usize) (same_width : Bool) (j : Std.Usize)
    (hlen : len.val = evals.length) (hj : j.val ≤ len.val)
    (hinv : same_width = true → ∀ i < j.val, (evals.val[i]!).2.length = batch_len.val) :
    kernel.check_batch_loop0 fi evals len batch_len same_width j ⦃ r =>
      r = true → ∀ i < len.val, (evals.val[i]!).2.length = batch_len.val ⦄ := by
  unfold kernel.check_batch_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × Std.Usize) => len.val - p.2.val)
    (inv := fun p => p.2.val ≤ len.val ∧
      (p.1 = true → ∀ i < p.2.val, (evals.val[i]!).2.length = batch_len.val))
  · rintro ⟨same_width, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    unfold kernel.check_batch_loop0.body
    step*
    by_cases hne : (i != batch_len) = true
    · rw [ite_eq_left hne]
      step*
    · rw [ite_eq_right hne]
      step*
      have hib : i.val = batch_len.val := by simpa using hne
      split_conjs
      · scalar_tac
      · intro hs k hk
        rcases Nat.lt_succ_iff_lt_or_eq.mp (by omega : k < j.val + 1) with h1 | h1
        · exact hinv hs k h1
        · rw [h1, ← i_post, hib]
      · scalar_tac
  · exact ⟨hj, hinv⟩

/-- One iteration of loop 1 of `check_batch` that does not fail keeps the loop invariant:
position `j` of `order` is in range, and the id found there is above the previous one and
below `n`. -/
theorem check_batch_loop1_step (evals : List (Std.Usize × alloc.vec.Vec F))
    (order : List Std.Usize) (n len j : ℕ) (previous id : Std.Usize)
    (h1 : ∀ i < j, (order[i]!).val < len)
    (h2 : ∀ i, i + 1 < j →
      ((evals[(order[i]!).val]!).1).val < ((evals[(order[i + 1]!).val]!).1).val)
    (h3 : ∀ i < j, ((evals[(order[i]!).val]!).1).val < n)
    (h4 : 0 < j → previous = (evals[(order[j - 1]!).val]!).1)
    (hil : (order[j]!).val < len)
    (hid : (evals[(order[j]!).val]!).1 = id)
    (hprev : 0 < j → previous.val < id.val) (hn : id.val < n) :
    (∀ i < j + 1, (order[i]!).val < len) ∧
    (∀ i, i + 1 < j + 1 →
      ((evals[(order[i]!).val]!).1).val < ((evals[(order[i + 1]!).val]!).1).val) ∧
    (∀ i < j + 1, ((evals[(order[i]!).val]!).1).val < n) ∧
    (0 < j + 1 → id = (evals[(order[j + 1 - 1]!).val]!).1) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro i hi
    rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h | h
    · exact h1 i h
    · rw [h]
      exact hil
  · intro i hi
    rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h | h
    · exact h2 i h
    · subst h
      have hp := h4 (Nat.succ_pos i)
      simp only [Nat.add_sub_cancel] at hp
      rw [hid, ← hp]
      exact hprev (Nat.succ_pos i)
  · intro i hi
    rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h | h
    · exact h3 i h
    · rw [h, hid]
      exact hn
  · intro _
    simp only [Nat.add_sub_cancel]
    exact hid.symm

/-- Loop 1 of `check_batch`: if it does not fail, `order` holds positions of `evals`, the
sender ids at these positions increase at every step, and each of them is below `n`. -/
theorem check_batch_loop1_spec (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (n len previous : Std.Usize)
    (failed : Bool) (error : kernel.KernelError) (j : Std.Usize)
    (hevals : len.val = evals.length) (horder : len.val = order.length)
    (hj : j.val ≤ len.val)
    (hinv : failed = false →
      (∀ i < j.val, (order.val[i]!).val < len.val) ∧
      (∀ i, i + 1 < j.val →
        ((evals.val[(order.val[i]!).val]!).1).val <
          ((evals.val[(order.val[i + 1]!).val]!).1).val) ∧
      (∀ i < j.val, ((evals.val[(order.val[i]!).val]!).1).val < n.val) ∧
      (0 < j.val → previous = (evals.val[(order.val[j.val - 1]!).val]!).1)) :
    kernel.check_batch_loop1 evals order n len previous failed error j ⦃ r =>
      r.1 = false →
        (∀ i < len.val, (order.val[i]!).val < len.val) ∧
        (∀ i, i + 1 < len.val →
          ((evals.val[(order.val[i]!).val]!).1).val <
            ((evals.val[(order.val[i + 1]!).val]!).1).val) ∧
        (∀ i < len.val, ((evals.val[(order.val[i]!).val]!).1).val < n.val) ⦄ := by
  unfold kernel.check_batch_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : Std.Usize × Bool × kernel.KernelError × Std.Usize) =>
      len.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ len.val ∧
      (p.2.1 = false →
        (∀ i < p.2.2.2.val, (order.val[i]!).val < len.val) ∧
        (∀ i, i + 1 < p.2.2.2.val →
          ((evals.val[(order.val[i]!).val]!).1).val <
            ((evals.val[(order.val[i + 1]!).val]!).1).val) ∧
        (∀ i < p.2.2.2.val, ((evals.val[(order.val[i]!).val]!).1).val < n.val) ∧
        (0 < p.2.2.2.val → p.1 = (evals.val[(order.val[p.2.2.2.val - 1]!).val]!).1)))
  · rintro ⟨previous, failed, error, j⟩ ⟨hj, hinv⟩
    simp only at hj hinv ⊢
    unfold kernel.check_batch_loop1.body
    cases failed
    · -- not failed so far
      obtain ⟨h1, h2, h3, h4⟩ := hinv rfl
      step*
      · by_cases hge : i ≥ len
        · rw [ite_eq_left hge]
          step*
        · rw [ite_eq_right hge]
          step as ⟨x, hx⟩
          obtain ⟨id, w⟩ := x
          simp only [Aeneas.Std.uncurry_apply_pair]
          have hoi : order.val[j.val]! = i := by
            rw [i_post]; exact getElem!_pos order.val j.val (by scalar_tac)
          have hil : i.val < len.val := by scalar_tac
          have hid : (evals.val[i.val]!).1 = id := by
            rw [getElem!_pos evals.val i.val (by scalar_tac), ← hx]
          by_cases hj0 : j > 0#usize
          · simp only [hj0, ↓reduceIte]
            by_cases hip : id = previous
            · rw [ite_eq_left hip]
              step*
            · rw [ite_eq_right hip]
              by_cases hlt : id < previous
              · rw [ite_eq_left hlt]
                step*
              · rw [ite_eq_right hlt]
                by_cases hn : id ≥ n
                · rw [ite_eq_left hn]
                  step*
                · rw [ite_eq_right hn]
                  step*
                  refine ⟨by scalar_tac, fun _ => ?_, by scalar_tac⟩
                  rw [j1_post]
                  exact check_batch_loop1_step evals.val order.val n.val len.val j.val previous
                    id h1 h2 h3 h4 (by rw [hoi]; exact hil) (by rw [hoi]; exact hid)
                    (fun _ => by scalar_tac) (by scalar_tac)
          · simp only [hj0, ↓reduceIte]
            by_cases hn : id ≥ n
            · rw [ite_eq_left hn]
              step*
            · rw [ite_eq_right hn]
              step*
              refine ⟨by scalar_tac, fun _ => ?_, by scalar_tac⟩
              rw [j1_post]
              exact check_batch_loop1_step evals.val order.val n.val len.val j.val previous
                id h1 h2 h3 h4 (by rw [hoi]; exact hil) (by rw [hoi]; exact hid)
                (fun _ => by scalar_tac) (by scalar_tac)
      · intro _
        have hjl : j.val = len.val := by scalar_tac
        rw [hjl] at h1 h2 h3
        exact ⟨h1, h2, h3⟩
    · -- already failed
      step*
  · exact ⟨hj, hinv⟩

/-- What a successful `check_batch` establishes. -/
@[step] theorem check_batch_spec (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (n degree t : Std.Usize)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max)
    (hdeg : degree.val + t.val + 1 ≤ Std.Usize.max) :
    kernel.check_batch fi evals order n degree t ⦃ r =>
      ∀ batch_len, r = core.result.Result.Ok batch_len →
        order.length = evals.length ∧
        3 * t.val + 1 ≤ n.val ∧
        evals.val ≠ [] ∧ 0 < batch_len.val ∧
        (∀ e ∈ evals.val, e.2.length = batch_len.val) ∧
        (∀ j < evals.length, (order.val[j]!).val < evals.length) ∧
        (∀ i j, i < j → j < evals.length →
          ((evals.val[(order.val[i]!).val]!).1).val <
            ((evals.val[(order.val[j]!).val]!).1).val) ∧
        (∀ e ∈ evals.val, e.1.val < n.val) ∧
        degree.val + t.val + 1 ≤ evals.length ⦄ := by
  unfold kernel.check_batch
  step*
  have hlen : order.length = evals.length := by scalar_tac
  have hn : 3 * t.val + 1 ≤ n.val := by scalar_tac
  have hne : evals.length ≠ 0 := by scalar_tac
  have hbl : 0 < batch_len.val := by scalar_tac
  step with check_batch_loop0_spec as ⟨same_width, hsw⟩
  by_cases hs : same_width = true
  · rw [ite_eq_left hs]
    step with check_batch_loop1_spec as ⟨failed, error, hpost⟩
    step*
    have hf : failed = false := by simpa using ‹¬failed = true›
    have hdl : degree.val + t.val + 1 ≤ evals.length := by scalar_tac
    obtain ⟨hp1, hp2, hp3⟩ := hpost hf
    have hsw' := hsw hs
    simp only [Slice.len_val] at hp1 hp2 hp3 hsw'
    have hmono := check_batch_lt_of_adjacent
      (fun k => ((evals.val[(order.val[k]!).val]!).1).val) evals.length hp2
    intro bl hbl'
    cases hbl'
    refine ⟨hlen, hn, ?_, hbl, ?_, hp1, hmono,
      check_batch_ids_lt evals.val order.val n.val hp1 hmono hp3, hdl⟩
    · exact List.ne_nil_of_length_pos (Nat.pos_of_ne_zero hne)
    · intro e he
      obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem he
      have := hsw' i hi
      rwa [getElem!_pos evals.val i hi] at this
  · rw [ite_eq_right hs]
    step*

end Hbmpc.Code
