module
public import Hbmpc.Code.Spec.GaoRsDecode
public import Hbmpc.Math.ReedSolomon
@[expose] public section

/-!
# `gao_rs_decode` computes the step 5 decoder

`Hbmpc.ReedSolomon.gaoDecode` is the mathematical model of Gao's decoder used in step 5, where
`gaoDecode_eq_some` proves that it finds the shared polynomial when there are few enough
errors. This file connects the code to that model: given the right `g0_all` (the product of
`X - x` over all `n` evaluation points), whenever the model returns a polynomial, the code
returns `Ok` of the same polynomial.

The positions the code treats as received are those not marked as erased (`gaoReceived`).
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

/-- The positions that `gao_rs_decode` treats as received: those not marked as erased. -/
def gaoReceived (erased : Slice Bool) (n : ℕ) : Finset ℕ :=
  (Finset.range n).filter fun i => erased.val[i]! = false

/-! ## Helper facts -/

/-- `nodal` of a list, as a product over the indices of the list. -/
theorem gao_complete_nodal_eq_prod (l : List F) :
    nodal l = ∏ j ∈ Finset.range l.length, (X - C (l[j]!)) := by
  induction l with
  | nil => simp [nodal]
  | cons a l ih =>
    rw [List.length_cons, Finset.prod_range_succ']
    simp only [List.getElem!_cons_succ, List.getElem!_cons_zero]
    rw [← ih, nodal, nodal, List.map_cons, List.prod_cons, mul_comm]

/-- The number of indices below `n` that satisfy `p`, counted with a `Finset` or a `List`. -/
theorem gao_complete_card_filter (n : ℕ) (p : ℕ → Prop) [DecidablePred p] :
    ((Finset.range n).filter p).card =
      ((List.range n).filter (fun i => decide (p i))).length := by
  rw [Finset.card_def, Finset.filter_val, Finset.range_val, ← Multiset.coe_range,
    Multiset.filter_coe, Multiset.coe_card]

/-- Distinct points: equal entries of a list with no duplicates have equal indices. -/
theorem gao_complete_inj {l : List F} (hl : l.Nodup) {i j : ℕ} (hi : i < l.length)
    (hj : j < l.length) (h : l[i]! = l[j]!) : i = j := by
  rw [getElem!_pos l i hi, getElem!_pos l j hj] at h
  exact hl.getElem_inj_iff.mp h

/-- The product of `X - pts[j]` over all `j` splits into the erased and the received
positions. -/
theorem gao_complete_nodal_split (pts : List F) (erased : Slice Bool) :
    nodal pts =
      Lagrange.nodal ((Finset.range pts.length).filter fun j => erased.val[j]! = true)
          (fun j => pts[j]!) *
        Lagrange.nodal (gaoReceived erased pts.length) (fun j => pts[j]!) := by
  rw [gao_complete_nodal_eq_prod, Lagrange.nodal, Lagrange.nodal, gaoReceived,
    ← Finset.prod_filter_mul_prod_filter_not (Finset.range pts.length)
      (fun j => erased.val[j]! = true)]
  congr 1

/-! ## The received positions as a list -/

/-- The received positions below `i`, in increasing order. -/
def gao_complete_klist (erased : Slice Bool) (i : ℕ) : List ℕ :=
  (List.range i).filter fun j => erased.val[j]! = false

theorem gao_complete_mem_klist (erased : Slice Bool) (n j : ℕ) :
    j ∈ gao_complete_klist erased n ↔ j ∈ gaoReceived erased n := by
  simp only [gao_complete_klist, gaoReceived, Finset.mem_filter, Finset.mem_range,
    List.mem_filter, List.mem_range, decide_eq_true_eq]

theorem gao_complete_lt_of_mem_klist {erased : Slice Bool} {n j : ℕ}
    (h : j ∈ gao_complete_klist erased n) : j < n := by
  rw [gao_complete_klist, List.mem_filter, List.mem_range] at h
  exact h.1

theorem gao_complete_klist_nodup (erased : Slice Bool) (n : ℕ) :
    (gao_complete_klist erased n).Nodup :=
  List.Nodup.filter _ List.nodup_range

theorem gao_complete_card_received (erased : Slice Bool) (n : ℕ) :
    (gaoReceived erased n).card = (gao_complete_klist erased n).length :=
  gao_complete_card_filter _ _

/-- The received points, listed by the code, are distinct. -/
theorem gao_complete_xs_nodup (pts : List F) (hpts : pts.Nodup) (erased : Slice Bool) :
    ((gao_complete_klist erased pts.length).map fun j => pts[j]!).Nodup := by
  apply List.Nodup.map_on _ (gao_complete_klist_nodup erased pts.length)
  intro a ha b hb hab
  exact gao_complete_inj hpts (gao_complete_lt_of_mem_klist ha)
    (gao_complete_lt_of_mem_klist hb) hab

theorem gao_complete_injOn (pts : List F) (hpts : pts.Nodup) (erased : Slice Bool) :
    Set.InjOn (fun j => pts[j]!) (gaoReceived erased pts.length : Set ℕ) := by
  intro i hi j hj hij
  have hi' := (gao_complete_mem_klist erased pts.length i).mpr hi
  have hj' := (gao_complete_mem_klist erased pts.length j).mpr hj
  exact gao_complete_inj hpts (gao_complete_lt_of_mem_klist hi')
    (gao_complete_lt_of_mem_klist hj') hij

/-- Interpolating the received points as the code lists them (in increasing order of
position) gives the interpolant over the received positions. -/
theorem gao_complete_interpolate (pts received : List F) (hpts : pts.Nodup)
    (erased : Slice Bool) :
    Lagrange.interpolate
        (Finset.range ((gao_complete_klist erased pts.length).map fun j => pts[j]!).length)
        (fun j => ((gao_complete_klist erased pts.length).map fun j => pts[j]!)[j]!)
        (fun j => ((gao_complete_klist erased pts.length).map fun j => received[j]!)[j]!) =
      Lagrange.interpolate (gaoReceived erased pts.length) (fun j => pts[j]!)
        (fun j => received[j]!) := by
  set Kl := gao_complete_klist erased pts.length with hKl
  have hnd : Kl.Nodup := gao_complete_klist_nodup erased pts.length
  have hinj : Set.InjOn (fun j => (Kl.map fun j => pts[j]!)[j]!)
      (Finset.range (Kl.map fun j => pts[j]!).length : Set ℕ) := by
    intro a ha b hb hab
    simp only [Finset.coe_range, Set.mem_Iio, List.length_map] at ha hb
    simp only at hab
    rw [List.getElem!_map_eq _ _ _ ha, List.getElem!_map_eq _ _ _ hb] at hab
    have hka : Kl[a]! ∈ Kl := by rw [getElem!_pos Kl a ha]; exact List.getElem_mem ha
    have hkb : Kl[b]! ∈ Kl := by rw [getElem!_pos Kl b hb]; exact List.getElem_mem hb
    have heq := gao_complete_inj hpts (gao_complete_lt_of_mem_klist hka)
      (gao_complete_lt_of_mem_klist hkb) hab
    rw [getElem!_pos Kl a ha, getElem!_pos Kl b hb] at heq
    exact hnd.getElem_inj_iff.mp heq
  apply Lagrange.eq_interpolate_of_eval_eq _ (gao_complete_injOn pts hpts erased)
  · rw [gao_complete_card_received, ← hKl]
    have h := Lagrange.degree_interpolate_lt (fun j => (Kl.map fun j => received[j]!)[j]!) hinj
    have hc : (Finset.range (Kl.map fun j => pts[j]!).length).card = Kl.length := by simp
    rw [hc] at h
    exact h
  · intro i hi
    have hiK : i ∈ Kl := (gao_complete_mem_klist erased pts.length i).mpr hi
    obtain ⟨a, ha, hai⟩ := List.getElem_of_mem hiK
    have ha' : a ∈ Finset.range (Kl.map fun j => pts[j]!).length := by
      simp [ha]
    have h := Lagrange.eval_interpolate_at_node
      (fun j => (Kl.map fun j => received[j]!)[j]!) hinj ha'
    rw [List.getElem!_map_eq _ _ _ ha, List.getElem!_map_eq _ _ _ ha, getElem!_pos Kl a ha,
      hai] at h
    exact h

/-! ## The first loop -/

theorem gao_complete_klist_succ_true (erased : Slice Bool) (i : ℕ)
    (h : erased.val[i]! = true) :
    gao_complete_klist erased (i + 1) = gao_complete_klist erased i := by
  simp only [gao_complete_klist, List.range_succ, List.filter_append, List.filter_cons,
    List.filter_nil, h]
  simp

theorem gao_complete_klist_succ_false (erased : Slice Bool) (i : ℕ)
    (h : erased.val[i]! = false) :
    gao_complete_klist erased (i + 1) = gao_complete_klist erased i ++ [i] := by
  simp only [gao_complete_klist, List.range_succ, List.filter_append, List.filter_cons,
    List.filter_nil, h]
  simp

theorem gao_complete_efilter_succ_true (erased : Slice Bool) (i : ℕ)
    (h : erased.val[i]! = true) :
    (Finset.range (i + 1)).filter (fun j => erased.val[j]! = true) =
      insert i ((Finset.range i).filter fun j => erased.val[j]! = true) := by
  rw [Finset.range_add_one, Finset.filter_insert]
  simp only [h, ↓reduceIte]

theorem gao_complete_efilter_succ_false (erased : Slice Bool) (i : ℕ)
    (h : erased.val[i]! = false) :
    (Finset.range (i + 1)).filter (fun j => erased.val[j]! = true) =
      (Finset.range i).filter fun j => erased.val[j]! = true := by
  rw [Finset.range_add_one, Finset.filter_insert]
  simp only [h, Bool.false_eq_true, ↓reduceIte]

/-- The first loop of `gao_rs_decode`, exactly: past position `i`, `erased_count` counts the
erased positions, the locator is the product of `X - pts[j]` over them, and `xs`, `ys` list
the points and values of the received positions in increasing order. -/
theorem gao_complete_loop0 (pts received : Slice F) (erased : Slice Bool) (n : Std.Usize)
    (erased_count : Std.Usize) (locator : P) (xs ys : alloc.vec.Vec F) (i : Std.Usize)
    (hpts : pts.length = n.val) (hreceived : received.length = n.val)
    (herased : erased.length = n.val) (hi : i.val ≤ n.val)
    (hcount : erased_count.val + xs.val.length = i.val)
    (hloc : L.toPoly locator = Lagrange.nodal
      ((Finset.range i.val).filter fun j => erased.val[j]! = true) (fun j => pts.val[j]!))
    (hxs : xs.val = (gao_complete_klist erased i.val).map fun j => pts.val[j]!)
    (hys : ys.val = (gao_complete_klist erased i.val).map fun j => received.val[j]!) :
    kernel.gao_rs_decode_loop0 fi pi pts received erased n erased_count locator xs ys i ⦃ r =>
      r.1.val + r.2.2.1.val.length = n.val ∧
      L.toPoly r.2.1 = Lagrange.nodal
        ((Finset.range n.val).filter fun j => erased.val[j]! = true) (fun j => pts.val[j]!) ∧
      r.2.2.1.val = (gao_complete_klist erased n.val).map (fun j => pts.val[j]!) ∧
      r.2.2.2.val = (gao_complete_klist erased n.val).map (fun j => received.val[j]!) ⦄ := by
  unfold kernel.gao_rs_decode_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, _, _, _, i) :
      Std.Usize × P × alloc.vec.Vec F × alloc.vec.Vec F × Std.Usize) => n.val - i.val)
    (inv := fun (erased_count, locator, xs, ys, i) =>
      i.val ≤ n.val ∧ erased_count.val + xs.val.length = i.val ∧
      L.toPoly locator = Lagrange.nodal
        ((Finset.range i.val).filter fun j => erased.val[j]! = true) (fun j => pts.val[j]!) ∧
      xs.val = (gao_complete_klist erased i.val).map (fun j => pts.val[j]!) ∧
      ys.val = (gao_complete_klist erased i.val).map (fun j => received.val[j]!))
  · rintro ⟨erased_count, locator, xs, ys, i⟩ ⟨hi, hcount, hloc, hxs, hys⟩
    simp only at hi hcount hloc hxs hys ⊢
    unfold kernel.gao_rs_decode_loop0.body
    spec_split
    · -- `i < n`
      step as ⟨b, hb⟩
      have hib : erased.val[i.val]! = b := by
        rw [hb, List.Inhabited_getElem_eq_getElem! _ _ (by scalar_tac)]
      split
      next hbt =>
        -- erased position
        have hit : erased.val[i.val]! = true := by rw [hib]; exact hbt
        step as ⟨c1, hc1⟩
        step as ⟨t, ht⟩
        step as ⟨t1, ht1⟩
        step as ⟨loc2, hloc2⟩
        step as ⟨i1, hi1⟩
        have ht' : t = pts.val[i.val]! := by
          rw [ht, List.Inhabited_getElem_eq_getElem! _ _ (by scalar_tac)]
        refine ⟨by scalar_tac, by scalar_tac, ?_, ?_, ?_, by scalar_tac⟩
        · rw [hi1, gao_complete_efilter_succ_true _ _ hit,
            Lagrange.nodal_insert_eq_nodal (by simp), hloc2, hloc, ht1, ht', mul_comm]
        · rw [hi1, gao_complete_klist_succ_true _ _ hit]; exact hxs
        · rw [hi1, gao_complete_klist_succ_true _ _ hit]; exact hys
      next hbt =>
        -- received position
        have hif : erased.val[i.val]! = false := by rw [hib]; simpa using hbt
        have hyslen : ys.val.length = xs.val.length := by
          rw [hxs, hys, List.length_map, List.length_map]
        have hxslt : xs.val.length < Std.Usize.max := by scalar_tac
        have hyslt : ys.val.length < Std.Usize.max := by scalar_tac
        step as ⟨t, ht⟩
        step as ⟨xs1, hxs1⟩
        step as ⟨t1, ht1⟩
        step as ⟨ys1, hys1⟩
        step as ⟨i1, hi1⟩
        have ht' : t = pts.val[i.val]! := by
          rw [ht, List.Inhabited_getElem_eq_getElem! _ _ (by scalar_tac)]
        have ht1' : t1 = received.val[i.val]! := by
          rw [ht1, List.Inhabited_getElem_eq_getElem! _ _ (by scalar_tac)]
        refine ⟨by scalar_tac, ?_, ?_, ?_, ?_, by scalar_tac⟩
        · rw [hi1, hxs1, List.length_append, List.length_singleton]; scalar_tac
        · rw [hi1, gao_complete_efilter_succ_false _ _ hif]; exact hloc
        · rw [hi1, gao_complete_klist_succ_false _ _ hif, hxs1, hxs, List.map_append,
            List.map_singleton, ht']
        · rw [hi1, gao_complete_klist_succ_false _ _ hif, hys1, hys, List.map_append,
            List.map_singleton, ht1']
    · -- `i = n`: the loop returns
      have hin : i.val = n.val := by scalar_tac
      simp only [step_simps]
      rw [hin] at hcount hloc hxs hys
      exact ⟨hcount, hloc, hxs, hys⟩
  · exact ⟨hi, hcount, hloc, hxs, hys⟩

/-! ## The extended Euclid loop -/

/-- The Euclid loop of `gao_rs_decode`, started with `failed` unset, computes `gaoLoop`: it never
sets `failed`, and it returns the pair `gaoLoop` returns. `B` bounds the degree of `r1`, so
that `r1.degree()` fits in a `usize`. -/
theorem gao_complete_loop1 (threshold : Std.Usize) (r0 r1 t0 t1 : P) (B : ℕ)
    (hB : B < Std.Usize.max) (h1 : (L.toPoly r1).natDegree ≤ B) :
    kernel.gao_rs_decode_loop1 pi threshold r0 r1 t0 t1 false ⦃ r =>
      r.2.2 = false ∧
      (L.toPoly r.1, L.toPoly r.2.1) = Hbmpc.ReedSolomon.gaoLoop threshold.val (L.toPoly r0)
        (L.toPoly r1) (L.toPoly t0) (L.toPoly t1) ⦄ := by
  unfold kernel.gao_rs_decode_loop1
  generalize htarget : Hbmpc.ReedSolomon.gaoLoop threshold.val (L.toPoly r0) (L.toPoly r1)
    (L.toPoly t0) (L.toPoly t1) = target
  apply loop.spec_decr_nat
    (measure := fun ((_, r1, _, _, _) : P × P × P × P × Bool) =>
      if L.toPoly r1 = 0 then 0 else (L.toPoly r1).natDegree + 1)
    (inv := fun ((r0, r1, t0, t1, failed) : P × P × P × P × Bool) =>
      failed = false ∧ (L.toPoly r1).natDegree ≤ B ∧
      Hbmpc.ReedSolomon.gaoLoop threshold.val (L.toPoly r0) (L.toPoly r1) (L.toPoly t0)
        (L.toPoly t1) = target)
  · rintro ⟨r0, r1, t0, t1, failed⟩ ⟨hf, h1, hg⟩
    simp only at hf h1 hg ⊢
    subst hf
    unfold kernel.gao_rs_decode_loop1.body
    simp only [Bool.false_eq_true, ↓reduceIte]
    step as ⟨b, hb⟩
    by_cases hbt : b = true
    · -- `r1 = 0`: the loop returns
      have hr1 : L.toPoly r1 = 0 := by simpa [hbt] using hb.symm
      simp only [hbt, ↓reduceIte, WP.spec_ok]
      refine ⟨trivial, ?_⟩
      rw [← hg, Hbmpc.ReedSolomon.gaoLoop_of_not_cond (fun h => h.1 hr1)]
    · have hbf : b = false := by simpa using hbt
      have hr1 : L.toPoly r1 ≠ 0 := by rw [hbf] at hb; simpa using hb.symm
      simp only [hbf, Bool.false_eq_true, ↓reduceIte]
      have hr1fit : (L.toPoly r1).natDegree < Std.Usize.max := lt_of_le_of_lt h1 hB
      step as ⟨d, hd⟩
      by_cases hdt : d ≥ threshold
      · -- one more division
        have hD : threshold.val ≤ (L.toPoly r1).natDegree := by rw [← hd]; scalar_tac
        simp only [hdt, ↓reduceIte]
        step as ⟨o, ho⟩
        rcases o with _ | ⟨quotient, remainder⟩
        · -- `None` is impossible: `r1 ≠ 0`
          exact absurd ho hr1
        · obtain ⟨-, hquot, hrem⟩ := ho
          step as ⟨t, ht⟩
          step as ⟨t2, ht2⟩
          have hmod : L.toPoly remainder =
              L.toPoly r0 - L.toPoly r0 / L.toPoly r1 * L.toPoly r1 := by
            rw [hrem, EuclideanDomain.mod_eq_sub_mul_div, mul_comm]
          have hdeg : L.toPoly remainder = 0 ∨
              (L.toPoly remainder).natDegree < (L.toPoly r1).natDegree := by
            by_cases h0 : L.toPoly remainder = 0
            · exact Or.inl h0
            · exact Or.inr (natDegree_lt_natDegree h0 (by rw [hrem]; exact degree_mod_lt _ hr1))
          refine ⟨?_, ?_, ?_⟩
          · rcases hdeg with h0 | h0
            · rw [h0, natDegree_zero]; exact Nat.zero_le _
            · omega
          · rw [← hg, Hbmpc.ReedSolomon.gaoLoop_of_cond ⟨hr1, hD⟩, hmod, ht2, ht, hquot]
          · simp only [hr1, ↓reduceIte]
            rcases hdeg with h0 | h0
            · simp [h0]
            · split_ifs <;> omega
      · -- `r1.degree() < threshold`: the loop returns
        have hlt : (L.toPoly r1).natDegree < threshold.val := by rw [← hd]; scalar_tac
        simp only [hdt, ↓reduceIte, WP.spec_ok]
        refine ⟨trivial, ?_⟩
        rw [← hg, Hbmpc.ReedSolomon.gaoLoop_of_not_cond (fun h => (Nat.not_le.mpr hlt) h.2)]
  · exact ⟨rfl, h1, htarget⟩

/-! ## What the model's answer tells about its loop -/

/-- When the model returns `q`, its loop returned `(r, v)` with `v ≠ 0` (from the loop
invariant, built as in `gaoDecode_eq_some`), `v` dividing `r`, and `q = r / v` of degree
below `k`. -/
theorem gao_complete_model {pts : ℕ → F} {K : Finset ℕ} {y : ℕ → F} {k : ℕ} {q : F[X]}
    (hinj : Set.InjOn pts K) (hk : 0 < k) (hkK : k ≤ K.card) (out : F[X] × F[X])
    (hout : Hbmpc.ReedSolomon.gaoLoop ((K.card + k) / 2) (Lagrange.nodal K pts)
      (Lagrange.interpolate K pts y) 0 1 = out)
    (hq : Hbmpc.ReedSolomon.gaoDecode pts K y k = some q) :
    out.2 ≠ 0 ∧ out.1 % out.2 = 0 ∧ (out.1 / out.2).natDegree < k ∧ out.1 / out.2 = q := by
  have hg0ne : Lagrange.nodal K pts ≠ 0 := Lagrange.nodal_ne_zero
  have hg0deg : (Lagrange.nodal K pts).natDegree = K.card := Lagrange.natDegree_nodal
  have hDpos : 0 < (K.card + k) / 2 := by omega
  have hDN : (K.card + k) / 2 ≤ K.card := by omega
  have hinit : Hbmpc.ReedSolomon.LoopInv (Lagrange.nodal K pts) (Lagrange.interpolate K pts y)
      K.card ((K.card + k) / 2) (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) 1 0 0 1 :=
    { eq0 := by ring
      eq1 := by ring
      r0_ne := hg0ne
      degr := by
        rw [Lagrange.degree_nodal]
        exact Lagrange.degree_interpolate_lt y hinj
      degt := by rw [degree_zero, degree_one]; exact WithBot.bot_lt_coe 0
      sum := by rw [natDegree_one, hg0deg, zero_add]
      ge := by rw [hg0deg]; exact hDN }
  obtain ⟨s, -, hv, -, -⟩ :=
    Hbmpc.ReedSolomon.gaoLoop_spec hDpos (Lagrange.nodal K pts) (Lagrange.interpolate K pts y)
      0 1 ⟨1, 0, hinit⟩
  rw [hout] at hv
  unfold Hbmpc.ReedSolomon.gaoDecode at hq
  simp only [hout] at hq
  split_ifs at hq with hc
  exact ⟨hv, hc.1, hc.2, Option.some.inj hq⟩

/-- **`gao_rs_decode` computes the step 5 decoder.** Given the right `g0_all`, whenever
`Hbmpc.ReedSolomon.gaoDecode` returns a polynomial, `gao_rs_decode` returns `Ok` of it. -/
theorem gao_rs_decode_refines (pts received : Slice F) (erased : Slice Bool) (k : Std.Usize)
    (g0_all : P) (hsize : 2 * pts.length ≤ Std.Usize.max)
    (hpts : pts.val.Nodup)
    (hreceived : received.length = pts.length) (herased : erased.length = pts.length)
    (hk : 0 < k.val) (hkK : k.val ≤ (gaoReceived erased pts.length).card)
    (hg0 : L.toPoly g0_all = nodal pts.val)
    (q : F[X])
    (hq : Hbmpc.ReedSolomon.gaoDecode (fun i => pts.val[i]!) (gaoReceived erased pts.length)
      (fun i => received.val[i]!) k.val = some q) :
    kernel.gao_rs_decode fi pi pts received erased k g0_all ⦃ r =>
      ∃ Q, r = core.result.Result.Ok Q ∧ L.toPoly Q = q ⦄ := by
  have hKle : (gaoReceived erased pts.length).card ≤ pts.length := by
    unfold gaoReceived
    exact (Finset.card_filter_le _ _).trans (by simp)
  have hkn : k.val ≤ pts.length := le_trans hkK hKle
  have hptsfit : pts.length < Std.Usize.max := by scalar_tac
  have hKinj := gao_complete_injOn pts.val hpts erased
  obtain ⟨out, hout⟩ : ∃ out, Hbmpc.ReedSolomon.gaoLoop
      (((gaoReceived erased pts.length).card + k.val) / 2)
      (Lagrange.nodal (gaoReceived erased pts.length) fun i => pts.val[i]!)
      (Lagrange.interpolate (gaoReceived erased pts.length) (fun i => pts.val[i]!)
        (fun i => received.val[i]!)) 0 1 = out := ⟨_, rfl⟩
  obtain ⟨hv, hmod0, hdegq, hqeq⟩ := gao_complete_model hKinj hk hkK out hout hq
  have hlen : (Slice.len pts).val = pts.length := Slice.len_val pts
  unfold kernel.gao_rs_decode
  -- The entry checks pass (`k ≤ n`, the lengths agree), and the locator starts at `1`.
  step*
  -- The first loop.
  have hl1 : pts.length = (Slice.len pts).val := hlen.symm
  have hl2 : received.length = (Slice.len pts).val := by rw [hlen]; exact hreceived
  have hl3 : erased.length = (Slice.len pts).val := by rw [hlen]; exact herased
  have hl4 : (0#usize).val ≤ (Slice.len pts).val := by simp
  have hl5 : (0#usize).val + (alloc.vec.Vec.new F).val.length = (0#usize).val := by simp
  have hl6 : L.toPoly s_poly = Lagrange.nodal
      ((Finset.range (0#usize).val).filter fun j => erased.val[j]! = true)
      (fun j => pts.val[j]!) := by
    rw [s_poly_post, y_post, t_post]
    simp [alloc.slice.Slice.into_vec, Array.to_slice, Array.make, alloc.vec.Vec.val,
      Slice.from_val]
  have hl7 : (alloc.vec.Vec.new F).val =
      (gao_complete_klist erased (0#usize).val).map fun j => pts.val[j]! := by
    simp [gao_complete_klist]
  have hl8 : (alloc.vec.Vec.new F).val =
      (gao_complete_klist erased (0#usize).val).map fun j => received.val[j]! := by
    simp [gao_complete_klist]
  step with gao_complete_loop0 (fi := fi) (pi := pi) pts received erased (Slice.len pts) 0#usize
    s_poly (alloc.vec.Vec.new F) (alloc.vec.Vec.new F) 0#usize hl1 hl2 hl3 hl4 hl5 hl6 hl7 hl8
    as ⟨ec, loc1, xs, ys, hec, hloc1, hxs1, hys1⟩
  rw [hlen] at hec hloc1 hxs1 hys1
  -- Step 1: `g1` interpolates the received points.
  have hxslen : xs.val.length = (gaoReceived erased pts.length).card := by
    rw [hxs1, List.length_map, gao_complete_card_received]
  have hdx : (alloc.vec.Vec.deref xs).val =
      (gao_complete_klist erased pts.length).map fun j => pts.val[j]! := by
    rw [← hxs1]; simp [alloc.vec.Vec.deref]
  have hdy : (alloc.vec.Vec.deref ys).val =
      (gao_complete_klist erased pts.length).map fun j => received.val[j]! := by
    rw [← hys1]; simp [alloc.vec.Vec.deref]
  have hdlen : (alloc.vec.Vec.deref xs).length = (alloc.vec.Vec.deref ys).length := by
    simp only [Slice.length, hdx, hdy, List.length_map]
  have hdnd : (alloc.vec.Vec.deref xs).val.Nodup := by
    rw [hdx]; exact gao_complete_xs_nodup pts.val hpts erased
  step with lagrange_interpolate_spec as ⟨r, hok, hex⟩
  obtain ⟨g1, rfl⟩ := hex hdlen hdnd
  obtain ⟨-, -, hg1⟩ := hok g1 rfl
  simp only [Slice.length, hdx, hdy] at hg1
  rw [gao_complete_interpolate pts.val received.val hpts erased] at hg1
  simp only
  -- Step 2: `g0` is the product of `X - pts[i]` over the received positions.
  step as ⟨o, ho⟩
  rcases o with _ | ⟨g0, rem0⟩
  · exfalso; rw [hloc1] at ho; exact Lagrange.nodal_ne_zero ho
  obtain ⟨-, hg0d, -⟩ := ho
  have hg0' : L.toPoly g0 =
      Lagrange.nodal (gaoReceived erased pts.length) (fun i => pts.val[i]!) := by
    rw [hg0d, hg0, hloc1, gao_complete_nodal_split pts.val erased]
    exact mul_div_cancel_left₀ _ Lagrange.nodal_ne_zero
  simp only
  step*
  -- Step 3: the Euclid loop computes the model's loop, on the same inputs.
  have hthr : threshold.val = ((gaoReceived erased pts.length).card + k.val) / 2 := by
    rw [threshold_post, i3_post, i2_post, hlen]; omega
  have ht0 : L.toPoly t0 = 0 := by rw [t0_post]; simp
  have ht1 : L.toPoly t1 = 1 := by
    rw [t1_post, y1_post, t_post]
    simp [alloc.slice.Slice.into_vec, Array.to_slice, Array.make, alloc.vec.Vec.val,
      Slice.from_val]
  have hg1deg : (L.toPoly g1).natDegree ≤ pts.length := by
    rw [hg1]
    apply natDegree_le_iff_degree_le.mpr
    have h := Lagrange.degree_interpolate_lt (fun i => received.val[i]!) hKinj
    exact le_trans (le_of_lt h) (by exact_mod_cast hKle)
  step with gao_complete_loop1 (pi := pi) threshold g0 g1 t0 t1 pts.length hptsfit hg1deg
    as ⟨r1, t11, failed, hfailed, hpair⟩
  rw [hthr, hg0', hg1, ht0, ht1] at hpair
  have hpair' : (L.toPoly r1, L.toPoly t11) = out := hpair.trans hout
  have hr1 : L.toPoly r1 = out.1 := by rw [← hpair']
  have ht11 : L.toPoly t11 = out.2 := by rw [← hpair']
  subst hfailed
  simp only [Bool.false_eq_true, ↓reduceIte]
  -- The final division `r1 / t1` is exact, and the quotient is `q`.
  step as ⟨o1, ho1⟩
  rcases o1 with _ | ⟨quot, rem⟩
  · exfalso; rw [ht11] at ho1; exact hv ho1
  obtain ⟨-, hquot, hrem⟩ := ho1
  simp only
  step as ⟨b, hb⟩
  have hbt : b = true := by rw [hb, hrem, hr1, ht11, hmod0]; simp
  have hquot' : L.toPoly quot = q := by rw [hquot, hr1, ht11, hqeq]
  have hqfit : (L.toPoly quot).natDegree < Std.Usize.max := by rw [hquot', ← hqeq]; omega
  simp only [hbt, ↓reduceIte]
  step as ⟨i4, hi4⟩
  have hi4k : i4 < k := by
    have : i4.val < k.val := by rw [hi4, hquot', ← hqeq]; exact hdegq
    scalar_tac
  simp only [hi4k, ↓reduceIte, WP.spec_ok]
  exact ⟨quot, rfl, hquot'⟩

end Hbmpc.Code
