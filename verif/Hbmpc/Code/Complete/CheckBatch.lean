module
public import Hbmpc.Code.Spec.BatchHelpers
@[expose] public section

/-!
# `check_batch` accepts well-formed input

Completeness of the input checks of `batch_recover_secret`: when `order` has the length of
`evals`, `n ≥ 3t + 1`, every sender sent the same positive number of values, `order` lists the
senders by strictly increasing id, every id is below `n`, and there are at least
`degree + t + 1` senders, `check_batch` returns the number of chunks.
-/

set_option linter.unusedSectionVars false

open Aeneas Aeneas.Std Result
open Polynomial
open stoffelcrypto
open stoffelcrypto.honeybadger.robust_interpolate

namespace Hbmpc.Code

variable {F : Type} [Field F] [DecidableEq F]
variable {fi : common.verified.VField F} [LawfulVField fi]

/-- Loop 0 of `check_batch` keeps its flag set when every sender sent `batch_len` values. -/
theorem check_batch_complete_loop0 (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (len batch_len : Std.Usize) (j : Std.Usize)
    (hlen : len.val = evals.length) (hj : j.val ≤ len.val)
    (hw : ∀ i < len.val, (evals.val[i]!).2.length = batch_len.val) :
    kernel.check_batch_loop0 fi evals len batch_len true j ⦃ r => r = true ⦄ := by
  unfold kernel.check_batch_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × Std.Usize) => len.val - p.2.val)
    (inv := fun p => p.2.val ≤ len.val ∧ p.1 = true)
  · rintro ⟨same_width, j⟩ ⟨hj, hs⟩
    simp only at hj hs ⊢
    subst hs
    unfold kernel.check_batch_loop0.body
    step*
    by_cases hne : (i != batch_len) = true
    · exfalso
      have h1 := hw j.val (by scalar_tac)
      have h2 : i = batch_len := by scalar_tac
      simp [h2] at hne
    · rw [ite_eq_right hne]
      step*
  · exact ⟨hj, rfl⟩

/-- Loop 1 of `check_batch` never sets its failure flag on well-formed input. -/
theorem check_batch_complete_loop1 (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (n len previous : Std.Usize)
    (error : kernel.KernelError) (j : Std.Usize)
    (hevals : len.val = evals.length) (horder : len.val = order.length)
    (hj : j.val ≤ len.val)
    (hord : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hsorted : ∀ i j, i < j → j < evals.length →
      ((evals.val[(order.val[i]!).val]!).1).val < ((evals.val[(order.val[j]!).val]!).1).val)
    (hrange : ∀ j < evals.length, ((evals.val[j]!).1).val < n.val)
    (hprev : 0 < j.val → previous = (evals.val[(order.val[j.val - 1]!).val]!).1) :
    kernel.check_batch_loop1 evals order n len previous false error j ⦃ r => r.1 = false ⦄ := by
  unfold kernel.check_batch_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : Std.Usize × Bool × kernel.KernelError × Std.Usize) =>
      len.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ len.val ∧ p.2.1 = false ∧
      (0 < p.2.2.2.val → p.1 = (evals.val[(order.val[p.2.2.2.val - 1]!).val]!).1))
  · rintro ⟨previous, failed, error, j⟩ ⟨hj, hf, hprev⟩
    simp only at hj hf hprev ⊢
    subst hf
    unfold kernel.check_batch_loop1.body
    step*
    have hoi : order.val[j.val]! = i := by
      rw [i_post]; exact getElem!_pos order.val j.val (by scalar_tac)
    have hil : i.val < len.val := by
      have := hord j.val (by scalar_tac)
      rw [hoi] at this
      scalar_tac
    have hge : ¬ i ≥ len := by scalar_tac
    rw [ite_eq_right hge]
    step as ⟨x, hx⟩
    obtain ⟨id, w⟩ := x
    simp only [Aeneas.Std.uncurry_apply_pair]
    have hid : (evals.val[i.val]!).1 = id := by
      rw [getElem!_pos evals.val i.val (by scalar_tac), ← hx]
    have hidn : id.val < n.val := by
      have := hrange i.val (by scalar_tac)
      rw [hid] at this
      exact this
    by_cases hj0 : j > 0#usize
    · simp only [hj0, ↓reduceIte]
      have hpj : previous.val < id.val := by
        have h1 := hprev (by scalar_tac)
        have h2 := hsorted (j.val - 1) j.val (by scalar_tac) (by scalar_tac)
        rw [← h1, hoi, hid] at h2
        exact h2
      have hip : ¬ id = previous := by scalar_tac
      have hlt : ¬ id < previous := by scalar_tac
      have hn' : ¬ id ≥ n := by scalar_tac
      rw [ite_eq_right hip, ite_eq_right hlt, ite_eq_right hn']
      step*
      refine ⟨by scalar_tac, fun _ => ?_, by scalar_tac⟩
      rw [j1_post, Nat.add_sub_cancel, hoi, hid]
    · simp only [hj0, ↓reduceIte]
      have hn' : ¬ id ≥ n := by scalar_tac
      rw [ite_eq_right hn']
      step*
  · exact ⟨hj, rfl, hprev⟩

/-- `check_batch` accepts well-formed input and returns the number of chunks. -/
theorem check_batch_complete (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (n degree t : Std.Usize) (batch_len : ℕ)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max) (hn : 3 * t.val + 1 ≤ n.val)
    (hordlen : order.length = evals.length)
    (hbl : 0 < batch_len)
    (hwidth : ∀ j < evals.length, (evals.val[j]!).2.length = batch_len)
    (hord : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hsorted : ∀ i j, i < j → j < evals.length →
      ((evals.val[(order.val[i]!).val]!).1).val < ((evals.val[(order.val[j]!).val]!).1).val)
    (hrange : ∀ j < evals.length, ((evals.val[j]!).1).val < n.val)
    (henough : degree.val + t.val + 1 ≤ evals.length) :
    kernel.check_batch fi evals order n degree t ⦃ r =>
      ∃ bl : Std.Usize, r = core.result.Result.Ok bl ∧ bl.val = batch_len ⦄ := by
  unfold kernel.check_batch
  have hlen0 : 0 < evals.length := by omega
  step*
  have hlen : evals.len.val = evals.length := by simp
  have hbw : ∀ i < evals.len.val, (evals.val[i]!).2.length = batch_len.val := by
    intro i hi
    rw [batch_len_post, hwidth i (by simpa using hi), hwidth 0 hlen0]
  step with check_batch_complete_loop0 as ⟨same_width, hsw⟩
  rw [hsw]
  simp only [↓reduceIte]
  step with check_batch_complete_loop1 as ⟨failed, error, hfailed⟩
  simp only [hfailed, Bool.false_eq_true, ↓reduceIte]
  step*

end Hbmpc.Code
