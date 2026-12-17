module
public import Hbmpc.Code.Spec.BatchHelpers
public import Hbmpc.Code.Spec.Nodal
public import Hbmpc.Code.Spec.RecoverSecret
public import Hbmpc.Math.ReedSolomon
@[expose] public section

/-!
# `batch_recover_secret` is sound

This is the connection theorem for `kernel::batch_recover_secret`, the function behind
`batch_recover_secret` in `robust_interpolate.rs` and the decoder of batch reconstruction.

Setting: the evaluation points are distinct; `ps c` is the polynomial that was shared for
chunk `c`, of degree at most `degree`; and the senders at the positions outside `B` sent
correct values for every chunk, where `B` has at most `t` elements. Nothing is assumed about
the senders in `B`, about `order`, or about the value of `g0`: only that fetching it returns
(`hvan`).

Claim: the function always returns, and if it returns `Ok results` then there is one result
per chunk, each with exactly `degree + 1` coefficients, and the coefficients of chunk `c` are
those of `ps c`.

Source of the claim: the Perfect-Open Lemma (section 4, note) and the Tier-1 bridge (item 1):
every acceptance path requires at least `degree + t + 1` consistent shares. The mathematical
core is `Hbmpc.ReedSolomon.accept_sound`.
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

/-! ## The mathematics

Everything in this section is about polynomials and finite sets; no generated code appears.
Positions are positions in the sorted order: position `s` is the sender with the `s`-th lowest
id. -/

section math
omit [DecidableEq F]

/-- The product of `X - x` over a list has degree at most the length of the list. -/
theorem batch_recover_secret_natDegree_nodal_le (xs : List F) :
    (nodal xs).natDegree ≤ xs.length := by
  induction xs with
  | nil => simp [nodal]
  | cons a l ih =>
    have hmul : (nodal (a :: l)).natDegree ≤ (X - C a).natDegree + (nodal l).natDegree := by
      simp only [nodal, List.map_cons, List.prod_cons]
      exact natDegree_mul_le
    rw [natDegree_X_sub_C] at hmul
    simp only [List.length_cons]
    omega

/-- Dividing the product of `X - x` over a list by one linear factor leaves a polynomial of
degree below the length of the list. -/
theorem batch_recover_secret_natDegree_quotient_le (xs : List F) (x : F) :
    (nodal xs / (X - C x)).natDegree ≤ xs.length - 1 := by
  rw [← divByMonic_eq_div _ (monic_X_sub_C x), natDegree_divByMonic _ (monic_X_sub_C x),
    natDegree_X_sub_C]
  have h := batch_recover_secret_natDegree_nodal_le xs
  omega

omit [Field F] in
/-- A strictly increasing sequence of `len` numbers below `n` has `len ≤ n`: there are at most
as many senders as parties. -/
theorem batch_recover_secret_len_le (f : ℕ → ℕ) (len n : ℕ)
    (hmono : ∀ i j, i < j → j < len → f i < f j) (hlt : ∀ j < len, f j < n) : len ≤ n := by
  have hge : ∀ j, j < len → j ≤ f j := by
    intro j
    induction j with
    | zero => intro _; exact Nat.zero_le _
    | succ j ih =>
      intro hj
      have h1 := ih (by omega)
      have h2 := hmono j (j + 1) (by omega) hj
      omega
  rcases Nat.eq_zero_or_pos len with h0 | hpos
  · omega
  · have h1 := hge (len - 1) (by omega)
    have h2 := hlt (len - 1) (by omega)
    omega

/-- Distinct evaluation points, read at strictly increasing ids, are distinct. -/
theorem batch_recover_secret_points_injOn (pts : List F) (f : ℕ → ℕ) (len : ℕ)
    (hpts : pts.Nodup) (hmono : ∀ i j, i < j → j < len → f i < f j)
    (hlt : ∀ j < len, f j < pts.length) :
    Set.InjOn (fun s => pts[f s]!) (Finset.range len : Set ℕ) := by
  intro i hi j hj heq
  simp only [Finset.coe_range, Set.mem_Iio] at hi hj
  change pts[f i]! = pts[f j]! at heq
  rw [getElem!_pos pts (f i) (hlt i hi), getElem!_pos pts (f j) (hlt j hj)] at heq
  have hf : f i = f j := (hpts.getElem_inj_iff).mp heq
  rcases Nat.lt_trichotomy i j with h | h | h
  · have := hmono i j h hj
    omega
  · exact h
  · have := hmono j i h hi
    omega

omit [Field F] in
/-- At most `|B|` sorted positions hold a sender of `B`, because the sorted order lists each
sender once. -/
theorem batch_recover_secret_bad_card (g : ℕ → ℕ) (len : ℕ) (B : Finset ℕ)
    (hinj : ∀ i < len, ∀ j < len, g i = g j → i = j) :
    ((Finset.range len).filter fun s => g s ∈ B).card ≤ B.card := by
  apply Finset.card_le_card_of_injOn g
  · intro s hs
    have hs' := Finset.mem_filter.mp (Finset.mem_coe.mp hs)
    exact Finset.mem_coe.mpr hs'.2
  · intro i hi j hj h
    have hi' := Finset.mem_filter.mp (Finset.mem_coe.mp hi)
    have hj' := Finset.mem_filter.mp (Finset.mem_coe.mp hj)
    exact hinj i (Finset.mem_range.mp hi'.1) j (Finset.mem_range.mp hj'.1) h

/-- **Acceptance in sorted order.** `idf s` is the id and `posf s` the position in the input of
the sender at sorted position `s`, and `y s` is the value it sent. If the senders outside `B`
sent values of `p`, then a polynomial `Q` of degree at most `d` that matches the values at
`d + t + 1` sorted positions is `p`. This is `accept_sound` with the sorted positions as index
set. -/
theorem batch_recover_secret_accept (pts : List F) (idf posf : ℕ → ℕ) (len d t : ℕ)
    (hpts : pts.Nodup)
    (hmono : ∀ i j, i < j → j < len → idf i < idf j)
    (hlt : ∀ j < len, idf j < pts.length)
    (hposinj : ∀ i < len, ∀ j < len, posf i = posf j → i = j)
    (y : ℕ → F) (p Q : F[X]) (hp : p.natDegree ≤ d) (hQ : Q.natDegree ≤ d)
    (B : Finset ℕ) (hB : B.card ≤ t)
    (hhonest : ∀ s < len, posf s ∉ B → y s = p.eval (pts[idf s]!))
    (G : Finset ℕ) (hG : G ⊆ Finset.range len) (hGcard : d + t + 1 ≤ G.card)
    (hmatch : ∀ s ∈ G, Q.eval (pts[idf s]!) = y s) :
    Q = p := by
  have hbad := (batch_recover_secret_bad_card posf len B hposinj).trans hB
  refine Hbmpc.ReedSolomon.accept_sound (pts := fun s => pts[idf s]!) (A := Finset.range len)
    (batch_recover_secret_points_injOn pts idf len hpts hmono hlt) hp hQ hbad ?_ hG hGcard hmatch
  intro s hs hsB
  rw [Finset.mem_range] at hs
  apply hhonest s hs
  intro h
  exact hsB (Finset.mem_filter.mpr ⟨Finset.mem_range.mpr hs, h⟩)

/-- The candidate of the optimistic branch as a polynomial. `bl` are the basis polynomials,
each of degree below `m`; `bm` is the coefficient matrix (`bm[k * m + i]` is the coefficient of
`X ^ k` in `bl[i]`); and `coeffs[k]` is the dot product of row `k` with the values `y`. Then
`coeffs` are the coefficients of the sum of `y i * bl[i]`. -/
theorem batch_recover_secret_optimistic_eq (bl : List F[X]) (m : ℕ) (coeffs bm : List F)
    (y : ℕ → F)
    (hbdeg : ∀ i < m, (bl[i]!).natDegree < m)
    (hlen : coeffs.length = m)
    (hbm : ∀ k < m, ∀ i < m, bm[k * m + i]! = (bl[i]!).coeff k)
    (hcoeffs : ∀ k < m, coeffs[k]! = ∑ i ∈ Finset.range m, bm[k * m + i]! * y i) :
    ofCoeffs coeffs = ∑ i ∈ Finset.range m, C (y i) * bl[i]! := by
  ext k
  rw [coeff_ofCoeffs, finsetSum_coeff]
  by_cases hk : k < m
  · -- a coefficient that was computed
    rw [List.getD_eq_getElem _ _ (by rw [hlen]; exact hk),
      ← getElem!_pos coeffs k (by rw [hlen]; exact hk), hcoeffs k hk]
    apply Finset.sum_congr rfl
    intro i hi
    rw [hbm k hk i (Finset.mem_range.mp hi), coeff_C_mul, mul_comm]
  · -- past the end: zero on both sides, because the basis polynomials have degree below `m`
    rw [List.getD_eq_default _ _ (by rw [hlen]; omega)]
    symm
    apply Finset.sum_eq_zero
    intro i hi
    have h := hbdeg i (Finset.mem_range.mp hi)
    rw [coeff_C_mul, coeff_eq_zero_of_natDegree_lt (by omega), mul_zero]

/-- The candidate of the optimistic branch matches every value it was verified against. `vm`
is the verification matrix (`vm[s * m + i]` is the value of `bl[i]` at the point `x s`), and
`hok` is what the verification loop checked. -/
theorem batch_recover_secret_optimistic_match (bl : List F[X]) (m needed : ℕ)
    (coeffs bm vm : List F) (x y : ℕ → F)
    (hbdeg : ∀ i < m, (bl[i]!).natDegree < m)
    (hlen : coeffs.length = m)
    (hbm : ∀ k < m, ∀ i < m, bm[k * m + i]! = (bl[i]!).coeff k)
    (hcoeffs : ∀ k < m, coeffs[k]! = ∑ i ∈ Finset.range m, bm[k * m + i]! * y i)
    (hvm : ∀ s < needed, ∀ i < m, vm[s * m + i]! = (bl[i]!).eval (x s))
    (hok : ∀ s < needed, ∑ i ∈ Finset.range m, vm[s * m + i]! * y i = y s) :
    ∀ s < needed, (ofCoeffs coeffs).eval (x s) = y s := by
  intro s hs
  rw [batch_recover_secret_optimistic_eq bl m coeffs bm y hbdeg hlen hbm hcoeffs,
    eval_finsetSum, ← hok s hs]
  apply Finset.sum_congr rfl
  intro i hi
  rw [eval_mul, eval_C, hvm s hs i (Finset.mem_range.mp hi), mul_comm]

end math

/-! ## Loop 0: the sender ids in sorted order -/

/-- Loop 0 of `batch_recover_secret` collects the sender ids in the order given by `order`. -/
theorem batch_recover_secret_loop0_spec (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (len : Std.Usize) (sorted_ids : alloc.vec.Vec Std.Usize)
    (j : Std.Usize)
    (hlen : len.val = evals.length) (horder : order.length = evals.length)
    (hrange : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hj : j.val ≤ len.val)
    (hids : sorted_ids.val =
      (List.range j.val).map fun s => (evals.val[(order.val[s]!).val]!).1) :
    kernel.batch_recover_secret_loop0 evals order len sorted_ids j ⦃ r =>
      r.val = (List.range len.val).map fun s => (evals.val[(order.val[s]!).val]!).1 ⦄ := by
  unfold kernel.batch_recover_secret_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec Std.Usize × Std.Usize) => len.val - p.2.val)
    (inv := fun p => p.2.val ≤ len.val ∧
      p.1.val = (List.range p.2.val).map fun s => (evals.val[(order.val[s]!).val]!).1)
  · rintro ⟨sorted_ids, j⟩ ⟨hj, hids⟩
    simp only at hj hids ⊢
    unfold kernel.batch_recover_secret_loop0.body
    simp only [step_simps]
    spec_split
    · -- `j < len`: the id of the sender at position `order[j]` is appended
      have hjlt : j.val < order.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
      have hi : i.val < evals.val.length := by
        have h := hrange j.val (by scalar_tac)
        rw [getElem!_pos order.val j.val hjlt, ← i_post] at h
        exact h
      let* ⟨ i1, v, i1_post ⟩ ← Slice.index_usize_spec
      have hlen_ids : sorted_ids.val.length = j.val := by rw [hids]; simp
      let* ⟨ sorted_ids1, sorted_ids1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
      have hi1 : (evals.val[(order.val[j.val]!).val]!).1 = i1 := by
        rw [getElem!_pos order.val j.val hjlt, ← i_post, getElem!_pos evals.val i.val hi,
          ← i1_post]
      split_conjs
      · scalar_tac
      · rw [sorted_ids1_post, j1_post, List.range_succ, List.map_append, hids]
        simp only [List.map_cons, List.map_nil, hi1]
      · scalar_tac
    · -- `j = len`: every position has been read
      simp only [step_simps]
      have hjn : j.val = len.val := by scalar_tac
      rw [hids, hjn]
  · exact ⟨hj, hids⟩

/-! ## Loop 1: the evaluation points of the lowest `degree + 1` senders -/

/-- Loop 1 of `batch_recover_secret` collects the evaluation points of the first `m` senders in
sorted order. -/
theorem batch_recover_secret_loop1_spec (pts : Slice F) (sorted_ids : alloc.vec.Vec Std.Usize)
    (m : Std.Usize) (subset_xs : alloc.vec.Vec F) (i : Std.Usize)
    (hm : m.val ≤ sorted_ids.length)
    (hrange : ∀ j < sorted_ids.length, (sorted_ids.val[j]!).val < pts.length)
    (hi : i.val ≤ m.val)
    (hxs : subset_xs.val =
      (List.range i.val).map fun s => pts.val[(sorted_ids.val[s]!).val]!) :
    kernel.batch_recover_secret_loop1 pts sorted_ids m subset_xs i ⦃ r =>
      r.val = (List.range m.val).map fun s => pts.val[(sorted_ids.val[s]!).val]! ⦄ := by
  unfold kernel.batch_recover_secret_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧
      p.1.val = (List.range p.2.val).map fun s => pts.val[(sorted_ids.val[s]!).val]!)
  · rintro ⟨subset_xs, i⟩ ⟨hi, hxs⟩
    simp only at hi hxs ⊢
    unfold kernel.batch_recover_secret_loop1.body
    simp only [step_simps]
    spec_split
    · -- `i < m`: the point of the sender at sorted position `i` is appended
      have hilt : i.val < sorted_ids.val.length := by scalar_tac
      let* ⟨ i1, i1_post ⟩ ← alloc.vec.Vec.index_usize_spec
      have hi1 : i1.val < pts.val.length := by
        have h := hrange i.val hilt
        rw [getElem!_pos sorted_ids.val i.val hilt, ← i1_post] at h
        exact h
      let* ⟨ t, t_post ⟩ ← Slice.index_usize_spec
      have hlen_xs : subset_xs.val.length = i.val := by rw [hxs]; simp
      let* ⟨ subset_xs1, subset_xs1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
      have ht : pts.val[(sorted_ids.val[i.val]!).val]! = t := by
        rw [getElem!_pos sorted_ids.val i.val hilt, ← i1_post, getElem!_pos pts.val i1.val hi1,
          ← t_post]
      split_conjs
      · scalar_tac
      · rw [subset_xs1_post, i2_post, List.range_succ, List.map_append, hxs]
        simp only [List.map_cons, List.map_nil, ht]
      · scalar_tac
    · -- `i = m`: all the points have been collected
      simp only [step_simps]
      have him : i.val = m.val := by scalar_tac
      rw [hxs, him]
  · exact ⟨hi, hxs⟩

/-! ## Loops 2 and 3: the product and the basis polynomials -/

/-- Loop 2 of `batch_recover_secret`: once `a` is the product over the first `i` points, the
loop returns the product over all `m` of them. -/
theorem batch_recover_secret_loop2_spec (m : Std.Usize) (xs : alloc.vec.Vec F) (a : P)
    (i : Std.Usize) (hm : xs.length = m.val)
    (hi : i.val ≤ m.val) (ha : L.toPoly a = nodal (xs.val.take i.val)) :
    kernel.batch_recover_secret_loop2 fi pi m xs a i ⦃ r => L.toPoly r = nodal xs.val ⦄ := by
  unfold kernel.batch_recover_secret_loop2
  apply loop.spec_decr_nat
    (measure := fun (p : P × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧ L.toPoly p.1 = nodal (xs.val.take p.2.val))
  · rintro ⟨a, i⟩ ⟨hi, ha⟩
    simp only at hi ha ⊢
    unfold kernel.batch_recover_secret_loop2.body
    have hm' : xs.val.length = m.val := hm
    step*
    · -- one more factor
      have hlt : i.val < xs.val.length := by scalar_tac
      split_conjs
      · scalar_tac
      · rw [a_poly1_post, ha, t1_post, t_post, i1_post, nodal_take_succ _ _ hlt]
      · scalar_tac
    · -- all the points have been used
      have hlen : i.val = xs.val.length := by scalar_tac
      rw [ha, hlen, List.take_length]
  · exact ⟨hi, ha⟩

/-- The basis polynomial of the point `x` among `xs`: `A / ((X - x) · A'(x))`. -/
noncomputable def batchBasis (xs : List F) (x : F) : F[X] :=
  C ((derivative (nodal xs)).eval x)⁻¹ * (nodal xs / (X - C x))

/-- What loop 3 has established after `i` points: if the `failed` flag is set, it has met a
zero of `A'`; otherwise it holds the basis polynomials of the first `i` points. -/
def batchBasisInvariant (xs : List F) (basis : List F[X]) (failed : Bool) (i : ℕ) : Prop :=
  (failed = true → ∃ x ∈ xs, (derivative (nodal xs)).eval x = 0) ∧
  (failed = false → basis = (xs.take i).map (batchBasis xs))

omit [DecidableEq F] in
/-- Every basis polynomial has degree below the number of points. -/
theorem batchBasis_natDegree_le (xs : List F) (x : F) :
    (batchBasis xs x).natDegree ≤ xs.length - 1 :=
  (natDegree_C_mul_le _ _).trans (natDegree_nodal_div_le _ _)

/-- Loop 3 keeps `batchBasisInvariant`: it ends either with the flag set at a zero of `A'`, or
with all `m` basis polynomials. The division by `X - x` never fails and never leaves a
remainder. -/
theorem batch_recover_secret_loop3_spec (m : Std.Usize) (xs : alloc.vec.Vec F)
    (a a_derivative : P) (basis : alloc.vec.Vec P) (failed : Bool) (error : kernel.KernelError)
    (i : Std.Usize) (hm : xs.length = m.val)
    (ha : L.toPoly a = nodal xs.val)
    (had : L.toPoly a_derivative = derivative (nodal xs.val))
    (hi : i.val ≤ m.val)
    (hinv : batchBasisInvariant xs.val (basis.val.map L.toPoly) failed i.val)
    (hlen : failed = false → basis.length = i.val) :
    kernel.batch_recover_secret_loop3 fi pi m xs a a_derivative basis failed error i ⦃ r =>
      batchBasisInvariant xs.val (r.1.val.map L.toPoly) r.2.1 m.val ⦄ := by
  unfold kernel.batch_recover_secret_loop3
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec P × Bool × kernel.KernelError × Std.Usize) =>
      m.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ m.val ∧
      batchBasisInvariant xs.val (p.1.val.map L.toPoly) p.2.1 p.2.2.2.val ∧
      (p.2.1 = false → p.1.length = p.2.2.2.val))
  · rintro ⟨basis, failed, error, i⟩ ⟨hi, hinv, hlen⟩
    simp only at hi hinv hlen ⊢
    unfold kernel.batch_recover_secret_loop3.body
    have hm' : xs.val.length = m.val := hm
    step*
    · -- the flag is already set: the loop stops
      have hfailed : failed = true := by assumption
      subst hfailed
      have hi' : i.val = m.val ∨ i.val < m.val := by omega
      exact ⟨fun _ => hinv.1 rfl, fun h => Bool.noConfusion h⟩
    · have hfailed : failed = false := by simpa using ‹¬failed = true›
      subst hfailed
      have hlt : i.val < xs.val.length := by scalar_tac
      have hmem : t ∈ xs.val := by
        rw [t_post]
        exact List.getElem_mem _
      rw [had] at t1_post
      rcases o with _ | inverse
      · -- `A'(xs[i]) = 0`: the flag is set
        simp only
        have h0 : t1 = 0 := by
          by_contra hne
          simp [hne] at o_post
        step as ⟨i2, i2_post⟩
        refine ⟨by scalar_tac, ⟨fun _ => ⟨t, hmem, by rw [← t1_post, h0]⟩,
          fun h => Bool.noConfusion h⟩, fun h => Bool.noConfusion h, by scalar_tac⟩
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
        · simp only at o1_post
          rw [t2_post] at o1_post
          exact absurd o1_post (X_sub_C_ne_zero t)
        · simp only at o1_post ⊢
          obtain ⟨-, hquot, hrem⟩ := o1_post
          rw [ha, t2_post] at hquot hrem
          step as ⟨b, b_post⟩
          have hrem0 : L.toPoly remainder = 0 := by
            rw [hrem, EuclideanDomain.mod_eq_zero]
            exact dvd_nodal _ _ hmem
          have hb : b = true := by simp [b_post, hrem0]
          simp only [hb, ite_true]
          have hbl := hlen rfl
          step as ⟨t3, t3_post⟩
          step as ⟨basis2, basis2_post⟩
          step as ⟨i2, i2_post⟩
          refine ⟨by scalar_tac, ⟨fun h => Bool.noConfusion h, fun _ => ?_⟩, fun _ => ?_,
            by scalar_tac⟩
          · rw [basis2_post, i2_post, List.map_append, hinv.2 rfl,
              List.take_succ_eq_append_getElem hlt, List.map_append]
            simp only [List.map_cons, List.map_nil, batchBasis]
            rw [t3_post, hquot, hinverse, t1_post, t_post]
          · simp only [alloc.vec.Vec.length, basis2_post, List.length_append,
              List.length_singleton] at hbl ⊢
            scalar_tac
  · exact ⟨hi, hinv, hlen⟩

/-! ## Matrices stored row by row -/

section matrix
omit [DecidableEq F]

/-- Appending row `s` to a row-major matrix with `s` rows of width `m`: the matrix has one more
row, and all its entries are as described by `g`. -/
theorem batch_recover_secret_matrix_append (M row : List F) (s m : ℕ) (g : ℕ → ℕ → F)
    (hM : M.length = s * m) (hrow : row.length = m)
    (hMg : ∀ s' < s, ∀ i < m, M[s' * m + i]! = g s' i)
    (hrowg : ∀ i < m, row[i]! = g s i) :
    (M ++ row).length = (s + 1) * m ∧
      ∀ s' < s + 1, ∀ i < m, (M ++ row)[s' * m + i]! = g s' i := by
  refine ⟨by rw [List.length_append, hM, hrow, Nat.add_mul, Nat.one_mul], ?_⟩
  intro s' hs' i hi
  rcases Nat.lt_succ_iff_lt_or_eq.mp hs' with h | h
  · -- an earlier row: the entry was already there
    have h1 : s' * m + i < M.length := by
      have h2 := Nat.mul_le_mul_right m (show s' + 1 ≤ s from h)
      rw [Nat.add_mul, Nat.one_mul] at h2
      omega
    rw [List.getElem!_append_left M row _ h1]
    exact hMg s' h i hi
  · -- the new row
    subst h
    rw [List.getElem!_append_right M row _ (by omega), hM, Nat.add_sub_cancel_left]
    exact hrowg i hi

/-- Row `s` of a row-major matrix of width `m` ends within the matrix. -/
theorem batch_recover_secret_row_le {s rows : ℕ} (m : ℕ) (hs : s < rows) :
    s * m + m ≤ rows * m := by
  have h := Nat.mul_le_mul_right m (show s + 1 ≤ rows from hs)
  rw [Nat.add_mul, Nat.one_mul] at h
  exact h

end matrix

/-! ## Loop 4: the verification matrix -/

/-- The inner loop of loop 3 appends one row: the values of the basis polynomials at `x`. -/
theorem batch_recover_secret_loop4_loop0_spec (m : Std.Usize) (basis : alloc.vec.Vec P)
    (verify_matrix : alloc.vec.Vec F) (x : F) (i : Std.Usize) (pre : List F)
    (hbasis : basis.length = m.val) (hi : i.val ≤ m.val)
    (hsize : pre.length + m.val ≤ Std.Usize.max)
    (hvm : verify_matrix.val =
      pre ++ ((basis.val.map L.toPoly).take i.val).map fun b => b.eval x) :
    kernel.batch_recover_secret_loop4_loop0 pi m basis verify_matrix x i ⦃ r =>
      r.val = pre ++ (basis.val.map L.toPoly).map fun b => b.eval x ⦄ := by
  unfold kernel.batch_recover_secret_loop4_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧
      p.1.val = pre ++ ((basis.val.map L.toPoly).take p.2.val).map fun b => b.eval x)
  · rintro ⟨verify_matrix, i⟩ ⟨hi, hvm⟩
    simp only at hi hvm ⊢
    unfold kernel.batch_recover_secret_loop4_loop0.body
    simp only [step_simps]
    spec_split
    · -- `i < m`: the value of basis polynomial `i` at `x` is appended
      have hilt : i.val < basis.val.length := by scalar_tac
      have hilt' : i.val < (basis.val.map L.toPoly).length := by
        rw [List.length_map]; exact hilt
      let* ⟨ t, t_post ⟩ ← alloc.vec.Vec.index_usize_spec
      let* ⟨ t1, t1_post ⟩ ← VPoly.eval_spec
      have hlen_vm : verify_matrix.val.length = pre.length + i.val := by
        rw [hvm, List.length_append, List.length_map, List.length_take, List.length_map,
          Nat.min_eq_left (by scalar_tac)]
      let* ⟨ verify_matrix1, verify_matrix1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ i1, i1_post ⟩ ← Usize.add_spec
      split_conjs
      · scalar_tac
      · rw [verify_matrix1_post, hvm, i1_post, List.take_succ_eq_append_getElem hilt',
          List.map_append, List.append_assoc]
        simp only [List.map_cons, List.map_nil, List.getElem_map, t1_post, t_post]
      · scalar_tac
    · -- `i = m`: the row is complete
      simp only [step_simps]
      have him : i.val = m.val := by scalar_tac
      rw [hvm, him, List.take_of_length_le (by rw [List.length_map]; scalar_tac)]
  · exact ⟨hi, hvm⟩

/-- Loop 4 of `batch_recover_secret` builds the verification matrix row by row: entry
`s * m + i` is the value of basis polynomial `i` at the point of the sender at sorted
position `s`. -/
theorem batch_recover_secret_loop4_spec (pts : Slice F) (sorted_ids : alloc.vec.Vec Std.Usize)
    (needed m : Std.Usize) (basis : alloc.vec.Vec P) (verify_matrix : alloc.vec.Vec F)
    (s : Std.Usize)
    (hbasis : basis.length = m.val)
    (hneeded : needed.val ≤ sorted_ids.length)
    (hrange : ∀ j < sorted_ids.length, (sorted_ids.val[j]!).val < pts.length)
    (hsize : needed.val * m.val ≤ Std.Usize.max)
    (hs : s.val ≤ needed.val)
    (hlen : verify_matrix.length = s.val * m.val)
    (hvm : ∀ s' < s.val, ∀ i < m.val, verify_matrix.val[s' * m.val + i]! =
      ((basis.val.map L.toPoly)[i]!).eval (pts.val[(sorted_ids.val[s']!).val]!)) :
    kernel.batch_recover_secret_loop4 pi pts sorted_ids needed m basis verify_matrix s ⦃ r =>
      r.length = needed.val * m.val ∧
      ∀ s' < needed.val, ∀ i < m.val, r.val[s' * m.val + i]! =
        ((basis.val.map L.toPoly)[i]!).eval (pts.val[(sorted_ids.val[s']!).val]!) ⦄ := by
  unfold kernel.batch_recover_secret_loop4
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => needed.val - p.2.val)
    (inv := fun p => p.2.val ≤ needed.val ∧ p.1.length = p.2.val * m.val ∧
      ∀ s' < p.2.val, ∀ i < m.val, p.1.val[s' * m.val + i]! =
        ((basis.val.map L.toPoly)[i]!).eval (pts.val[(sorted_ids.val[s']!).val]!))
  · rintro ⟨verify_matrix, s⟩ ⟨hs, hlen, hvm⟩
    simp only at hs hlen hvm ⊢
    unfold kernel.batch_recover_secret_loop4.body
    simp only [step_simps]
    spec_split
    · -- `s < needed`: the row of the sender at sorted position `s` is appended
      have hslt : s.val < sorted_ids.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← alloc.vec.Vec.index_usize_spec
      have hi : i.val < pts.val.length := by
        have h := hrange s.val hslt
        rw [getElem!_pos sorted_ids.val s.val hslt, ← i_post] at h
        exact h
      let* ⟨ x, x_post ⟩ ← Slice.index_usize_spec
      have hx : pts.val[(sorted_ids.val[s.val]!).val]! = x := by
        rw [getElem!_pos sorted_ids.val s.val hslt, ← i_post, getElem!_pos pts.val i.val hi,
          ← x_post]
      have hrow := batch_recover_secret_row_le m.val (show s.val < needed.val by scalar_tac)
      step with batch_recover_secret_loop4_loop0_spec (pi := pi) m basis verify_matrix x 0#usize
        verify_matrix.val as ⟨ vm1, vm1_post ⟩
      · simp
      let* ⟨ s1, s1_post ⟩ ← Usize.add_spec
      have hbl : (basis.val.map L.toPoly).length = m.val := by rw [List.length_map]; exact hbasis
      obtain ⟨hlen1, hvm1⟩ := batch_recover_secret_matrix_append verify_matrix.val
        ((basis.val.map L.toPoly).map fun b => b.eval x) s.val m.val
        (fun s' i => ((basis.val.map L.toPoly)[i]!).eval (pts.val[(sorted_ids.val[s']!).val]!))
        hlen (by rw [List.length_map]; exact hbl) hvm
        (by
          intro i hi
          rw [List.getElem!_map_eq _ _ _ (by rw [hbl]; exact hi)]
          simp only [hx])
      split_conjs
      · scalar_tac
      · rw [s1_post]
        simp only [alloc.vec.Vec.length, vm1_post]
        exact hlen1
      · rw [s1_post, vm1_post]
        exact hvm1
      · scalar_tac
    · -- `s = needed`: the matrix is complete
      simp only [step_simps]
      have hsn : s.val = needed.val := by scalar_tac
      rw [hsn] at hlen hvm
      exact ⟨hlen, hvm⟩
  · exact ⟨hs, hlen, hvm⟩

/-! ## Loop 5: the coefficient matrix -/

/-- The inner loop of loop 4 appends one row: the coefficients of `X ^ k` in the basis
polynomials. -/
theorem batch_recover_secret_loop5_loop0_spec (m : Std.Usize) (basis : alloc.vec.Vec P)
    (basis_matrix : alloc.vec.Vec F) (k i : Std.Usize) (pre : List F)
    (hbasis : basis.length = m.val) (hi : i.val ≤ m.val)
    (hsize : pre.length + m.val ≤ Std.Usize.max)
    (hbm : basis_matrix.val =
      pre ++ ((basis.val.map L.toPoly).take i.val).map fun b => b.coeff k.val)
    (hfit : ∀ i < m.val, ((basis.val.map L.toPoly)[i]!).natDegree < Std.Usize.max) :
    kernel.batch_recover_secret_loop5_loop0 fi pi m basis basis_matrix k i ⦃ r =>
      r.val = pre ++ (basis.val.map L.toPoly).map fun b => b.coeff k.val ⦄ := by
  unfold kernel.batch_recover_secret_loop5_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧
      p.1.val = pre ++ ((basis.val.map L.toPoly).take p.2.val).map fun b => b.coeff k.val)
  · rintro ⟨basis_matrix, i⟩ ⟨hi, hbm⟩
    simp only at hi hbm ⊢
    unfold kernel.batch_recover_secret_loop5_loop0.body
    simp only [step_simps]
    spec_split
    · -- `i < m`: the coefficient of `X ^ k` in basis polynomial `i` is appended
      have hilt : i.val < basis.val.length := by scalar_tac
      have hilt' : i.val < (basis.val.map L.toPoly).length := by
        rw [List.length_map]; exact hilt
      let* ⟨ t, t_post ⟩ ← alloc.vec.Vec.index_usize_spec
      -- basis polynomial `i` is small enough for its coefficients to be listed
      have htfit : (L.toPoly t).natDegree < Std.Usize.max := by
        have h := hfit i.val (by scalar_tac)
        rw [getElem!_pos (basis.val.map L.toPoly) i.val hilt', List.getElem_map] at h
        rw [t_post]
        exact h
      let* ⟨ basis_coeffs, basis_coeffs_post ⟩ ← VPoly.coeffs_spec
      have hlen_bm : basis_matrix.val.length = pre.length + i.val := by
        rw [hbm, List.length_append, List.length_map, List.length_take, List.length_map,
          Nat.min_eq_left (by scalar_tac)]
      -- whichever branch computes the coefficient, appending it extends the row
      have hstep : ∀ a : F, a = (L.toPoly t).coeff k.val →
          basis_matrix.val ++ [a] =
            pre ++ ((basis.val.map L.toPoly).take (i.val + 1)).map fun b => b.coeff k.val := by
        intro a ha
        rw [hbm, List.take_succ_eq_append_getElem hilt', List.map_append, List.append_assoc]
        simp only [List.map_cons, List.map_nil, List.getElem_map, ha, t_post]
      split
      · -- `k` is within the coefficients returned for basis polynomial `i`
        rename_i hk
        have hklt : k.val < basis_coeffs.val.length := by scalar_tac
        let* ⟨ t1, t1_post ⟩ ← Slice.index_usize_spec
        let* ⟨ basis_matrix1, basis_matrix1_post ⟩ ← alloc.vec.Vec.push_spec
        let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
        split_conjs
        · scalar_tac
        · rw [basis_matrix1_post, i2_post]
          apply hstep
          rw [← basis_coeffs_post, coeff_ofCoeffs, t1_post, List.getD_eq_getElem _ _ hklt]
        · scalar_tac
      · -- `k` is past the coefficients returned: the coefficient is zero
        rename_i hk
        have hkge : basis_coeffs.val.length ≤ k.val := by scalar_tac
        let* ⟨ t1, t1_post ⟩ ← VField.zero_spec
        let* ⟨ basis_matrix1, basis_matrix1_post ⟩ ← alloc.vec.Vec.push_spec
        let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
        split_conjs
        · scalar_tac
        · rw [basis_matrix1_post, i2_post]
          apply hstep
          rw [← basis_coeffs_post, coeff_ofCoeffs, t1_post, List.getD_eq_default _ _ hkge]
        · scalar_tac
    · -- `i = m`: the row is complete
      simp only [step_simps]
      have him : i.val = m.val := by scalar_tac
      rw [hbm, him, List.take_of_length_le (by rw [List.length_map]; scalar_tac)]
  · exact ⟨hi, hbm⟩

/-- Loop 5 of `batch_recover_secret` builds the coefficient matrix row by row: entry
`k * m + i` is the coefficient of `X ^ k` in basis polynomial `i`. -/
theorem batch_recover_secret_loop5_spec (m : Std.Usize) (basis : alloc.vec.Vec P)
    (basis_matrix : alloc.vec.Vec F) (k : Std.Usize)
    (hbasis : basis.length = m.val)
    (hsize : m.val * m.val ≤ Std.Usize.max)
    (hk : k.val ≤ m.val)
    (hlen : basis_matrix.length = k.val * m.val)
    (hbm : ∀ k' < k.val, ∀ i < m.val, basis_matrix.val[k' * m.val + i]! =
      ((basis.val.map L.toPoly)[i]!).coeff k')
    (hfit : ∀ i < m.val, ((basis.val.map L.toPoly)[i]!).natDegree < Std.Usize.max) :
    kernel.batch_recover_secret_loop5 fi pi m basis basis_matrix k ⦃ r =>
      r.length = m.val * m.val ∧
      ∀ k' < m.val, ∀ i < m.val, r.val[k' * m.val + i]! =
        ((basis.val.map L.toPoly)[i]!).coeff k' ⦄ := by
  unfold kernel.batch_recover_secret_loop5
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧ p.1.length = p.2.val * m.val ∧
      ∀ k' < p.2.val, ∀ i < m.val, p.1.val[k' * m.val + i]! =
        ((basis.val.map L.toPoly)[i]!).coeff k')
  · rintro ⟨basis_matrix, k⟩ ⟨hk, hlen, hbm⟩
    simp only at hk hlen hbm ⊢
    unfold kernel.batch_recover_secret_loop5.body
    simp only [step_simps]
    spec_split
    · -- `k < m`: the row of the coefficients of `X ^ k` is appended
      have hrow := batch_recover_secret_row_le m.val (show k.val < m.val by scalar_tac)
      step with batch_recover_secret_loop5_loop0_spec (fi := fi) (pi := pi) (hfit := hfit) m
        basis basis_matrix k 0#usize basis_matrix.val as ⟨ bm1, bm1_post ⟩
      · simp
      let* ⟨ k1, k1_post ⟩ ← Usize.add_spec
      have hbl : (basis.val.map L.toPoly).length = m.val := by rw [List.length_map]; exact hbasis
      obtain ⟨hlen1, hbm1⟩ := batch_recover_secret_matrix_append basis_matrix.val
        ((basis.val.map L.toPoly).map fun b => b.coeff k.val) k.val m.val
        (fun k' i => ((basis.val.map L.toPoly)[i]!).coeff k')
        hlen (by rw [List.length_map]; exact hbl) hbm
        (by
          intro i hi
          rw [List.getElem!_map_eq _ _ _ (by rw [hbl]; exact hi)])
      split_conjs
      · scalar_tac
      · rw [k1_post]
        simp only [alloc.vec.Vec.length, bm1_post]
        exact hlen1
      · rw [k1_post, bm1_post]
        exact hbm1
      · scalar_tac
    · -- `k = m`: the matrix is complete
      simp only [step_simps]
      have hkm : k.val = m.val := by scalar_tac
      rw [hkm] at hlen hbm
      exact ⟨hlen, hbm⟩
  · exact ⟨hk, hlen, hbm⟩

/-! ## Loop 6: one chunk at a time -/

/-- The value for chunk `c` sent by the sender at position `s` of the sorted order. -/
def batch_recover_secret_value (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (c s : ℕ) : F :=
  (evals.val[(order.val[s]!).val]!).2.val[c]!

/-- The innermost loop of the verification: the dot product of a row of the verification
matrix with the values of the lowest `m` senders. -/
theorem batch_recover_secret_loop6_loop0_loop0_spec
    (evals : Slice (Std.Usize × alloc.vec.Vec F)) (order : Slice Std.Usize) (m c : Std.Usize)
    (row : Slice F) (acc : F) (i : Std.Usize)
    (hrow : m.val ≤ row.length) (horder : m.val ≤ order.length)
    (hrange : ∀ j < m.val, (order.val[j]!).val < evals.length)
    (hwidth : ∀ j < evals.length, c.val < (evals.val[j]!).2.length)
    (hi : i.val ≤ m.val)
    (hacc : acc = ∑ j ∈ Finset.range i.val,
      row.val[j]! * batch_recover_secret_value evals order c.val j) :
    kernel.batch_recover_secret_loop6_loop0_loop0 fi evals order m c row acc i ⦃ r =>
      r = ∑ j ∈ Finset.range m.val,
        row.val[j]! * batch_recover_secret_value evals order c.val j ⦄ := by
  unfold kernel.batch_recover_secret_loop6_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧ p.1 = ∑ j ∈ Finset.range p.2.val,
      row.val[j]! * batch_recover_secret_value evals order c.val j)
  · rintro ⟨acc, i⟩ ⟨hi, hacc⟩
    simp only at hi hacc ⊢
    unfold kernel.batch_recover_secret_loop6_loop0_loop0.body
    simp only [step_simps]
    spec_split
    · -- `i < m`: one more term
      have hilt_row : i.val < row.val.length := by scalar_tac
      have hilt : i.val < order.val.length := by scalar_tac
      let* ⟨ t, t_post ⟩ ← Slice.index_usize_spec
      let* ⟨ i1, i1_post ⟩ ← Slice.index_usize_spec
      have hi1 : i1.val < evals.val.length := by
        have h := hrange i.val (by scalar_tac)
        rw [getElem!_pos order.val i.val hilt, ← i1_post] at h
        exact h
      have hc1 : c.val < (evals.val[i1.val]!).2.length := hwidth i1.val hi1
      let* ⟨ t1, t1_post ⟩ ← value_at_spec
      let* ⟨ t2, t2_post ⟩ ← VField.mul_spec
      let* ⟨ acc1, acc1_post ⟩ ← VField.add_spec
      let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
      split_conjs
      · scalar_tac
      · rw [i2_post, Finset.sum_range_succ, ← hacc, acc1_post, t2_post, t1_post, t_post, i1_post]
        unfold batch_recover_secret_value
        rw [getElem!_pos row.val i.val hilt_row, getElem!_pos order.val i.val hilt]
      · scalar_tac
    · -- `i = m`: the sum is complete
      simp only [step_simps]
      have him : i.val = m.val := by scalar_tac
      rw [hacc, him]
  · exact ⟨hi, hacc⟩

/-- The verification loop: the flag is still set at the end only if the candidate matches the
value of each of the `needed` lowest senders. -/
theorem batch_recover_secret_loop6_loop0_spec (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (needed m : Std.Usize) (verify_matrix : alloc.vec.Vec F)
    (c : Std.Usize) (ok1 : Bool) (s : Std.Usize)
    (hvm : verify_matrix.length = needed.val * m.val)
    (hm : m.val ≤ needed.val)
    (horder : needed.val ≤ order.length)
    (hrange : ∀ j < needed.val, (order.val[j]!).val < evals.length)
    (hwidth : ∀ j < evals.length, c.val < (evals.val[j]!).2.length)
    (hs : s.val ≤ needed.val)
    (hok : ok1 = true → ∀ s' < s.val,
      ∑ j ∈ Finset.range m.val, verify_matrix.val[s' * m.val + j]! *
        batch_recover_secret_value evals order c.val j =
      batch_recover_secret_value evals order c.val s') :
    kernel.batch_recover_secret_loop6_loop0 fi pi evals order needed m verify_matrix c ok1 s
      ⦃ r => r = true → ∀ s' < needed.val,
        ∑ j ∈ Finset.range m.val, verify_matrix.val[s' * m.val + j]! *
          batch_recover_secret_value evals order c.val j =
        batch_recover_secret_value evals order c.val s' ⦄ := by
  unfold kernel.batch_recover_secret_loop6_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : Bool × Std.Usize) => needed.val - p.2.val)
    (inv := fun p => p.2.val ≤ needed.val ∧ (p.1 = true → ∀ s' < p.2.val,
      ∑ j ∈ Finset.range m.val, verify_matrix.val[s' * m.val + j]! *
        batch_recover_secret_value evals order c.val j =
      batch_recover_secret_value evals order c.val s'))
  · rintro ⟨ok1, s⟩ ⟨hs, hok⟩
    simp only at hs hok ⊢
    unfold kernel.batch_recover_secret_loop6_loop0.body
    simp only [step_simps]
    spec_split
    · -- `s < needed`
      spec_split as hok1
      · -- the flag is still set: check the sender at sorted position `s`
        have hslt : s.val < needed.val := by scalar_tac
        have hslt_ord : s.val < order.val.length := by scalar_tac
        have hrow := batch_recover_secret_row_le m.val hslt
        have hmax : needed.val * m.val ≤ Std.Usize.max := by
          rw [← hvm]; exact verify_matrix.property
        let* ⟨ i, i_post ⟩ ← Usize.mul_spec
        let* ⟨ i1, i1_post ⟩ ← Usize.add_spec
        have hi1m : i1.val * m.val = s.val * m.val + m.val := by
          rw [i1_post, Nat.add_mul, Nat.one_mul]
        let* ⟨ i2, i2_post ⟩ ← Usize.mul_spec
        let* ⟨ row, row_post, row_post1 ⟩ ← alloc.vec.Vec.index_Range_spec
        let* ⟨ acc, acc_post ⟩ ← VField.zero_spec
        step with batch_recover_secret_loop6_loop0_loop0_spec as ⟨ acc1, acc1_post ⟩
        case hrow => scalar_tac
        case hacc => simp [acc_post]
        let* ⟨ i3, i3_post ⟩ ← Slice.index_usize_spec
        have hi3 : i3.val < evals.val.length := by
          have h := hrange s.val hslt
          rw [getElem!_pos order.val s.val hslt_ord, ← i3_post] at h
          exact h
        have hc3 : c.val < (evals.val[i3.val]!).2.length := hwidth i3.val hi3
        let* ⟨ t, t_post ⟩ ← value_at_spec
        let* ⟨ b, b_post ⟩ ← VField.ne_spec
        have ht : t = batch_recover_secret_value evals order c.val s.val := by
          rw [t_post, i3_post]
          unfold batch_recover_secret_value
          rw [getElem!_pos order.val s.val hslt_ord]
        have hacc1 : acc1 = ∑ j ∈ Finset.range m.val, verify_matrix.val[s.val * m.val + j]! *
            batch_recover_secret_value evals order c.val j := by
          rw [acc1_post]
          apply Finset.sum_congr rfl
          intro j hj
          rw [Finset.mem_range] at hj
          rw [row_post, List.getElem!_slice i.val i2.val j verify_matrix.val
            ⟨by scalar_tac, by scalar_tac⟩, i_post]
        split
        · -- the candidate does not match this sender: the flag is cleared
          simp only [step_simps]
          let* ⟨ s1, s1_post ⟩ ← Usize.add_spec
          exact ⟨by scalar_tac, fun h => absurd h Bool.false_ne_true, by scalar_tac⟩
        · -- the candidate matches this sender
          rename_i hb
          simp only [step_simps]
          let* ⟨ s1, s1_post ⟩ ← Usize.add_spec
          have heq : acc1 = t := by simpa [b_post] using hb
          refine ⟨by scalar_tac, fun _ s' hs' => ?_, by scalar_tac⟩
          rcases Nat.lt_succ_iff_lt_or_eq.mp (show s' < s.val + 1 by scalar_tac) with h | h
          · exact hok hok1 s' h
          · rw [h, ← hacc1, heq, ht]
      · -- the flag was cleared: the loop stops
        simp only [step_simps]
        intro h
        exact absurd h Bool.false_ne_true
    · -- `s = needed`: every sender has been checked
      simp only [step_simps]
      intro h s' hs'
      exact hok h s' (by scalar_tac)
  · exact ⟨hs, hok⟩

/-- The innermost loop of the coefficient recovery: the dot product of a row of the coefficient
matrix with the values of the lowest `m` senders. -/
theorem batch_recover_secret_loop6_loop1_loop0_spec
    (evals : Slice (Std.Usize × alloc.vec.Vec F)) (order : Slice Std.Usize) (m c : Std.Usize)
    (row : Slice F) (acc : F) (i : Std.Usize)
    (hrow : m.val ≤ row.length) (horder : m.val ≤ order.length)
    (hrange : ∀ j < m.val, (order.val[j]!).val < evals.length)
    (hwidth : ∀ j < evals.length, c.val < (evals.val[j]!).2.length)
    (hi : i.val ≤ m.val)
    (hacc : acc = ∑ j ∈ Finset.range i.val,
      row.val[j]! * batch_recover_secret_value evals order c.val j) :
    kernel.batch_recover_secret_loop6_loop1_loop0 fi evals order m c row acc i ⦃ r =>
      r = ∑ j ∈ Finset.range m.val,
        row.val[j]! * batch_recover_secret_value evals order c.val j ⦄ := by
  unfold kernel.batch_recover_secret_loop6_loop1_loop0
  apply loop.spec_decr_nat
    (measure := fun (p : F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧ p.1 = ∑ j ∈ Finset.range p.2.val,
      row.val[j]! * batch_recover_secret_value evals order c.val j)
  · rintro ⟨acc, i⟩ ⟨hi, hacc⟩
    simp only at hi hacc ⊢
    unfold kernel.batch_recover_secret_loop6_loop1_loop0.body
    simp only [step_simps]
    spec_split
    · -- `i < m`: one more term
      have hilt_row : i.val < row.val.length := by scalar_tac
      have hilt : i.val < order.val.length := by scalar_tac
      let* ⟨ t, t_post ⟩ ← Slice.index_usize_spec
      let* ⟨ i1, i1_post ⟩ ← Slice.index_usize_spec
      have hi1 : i1.val < evals.val.length := by
        have h := hrange i.val (by scalar_tac)
        rw [getElem!_pos order.val i.val hilt, ← i1_post] at h
        exact h
      have hc1 : c.val < (evals.val[i1.val]!).2.length := hwidth i1.val hi1
      let* ⟨ t1, t1_post ⟩ ← value_at_spec
      let* ⟨ t2, t2_post ⟩ ← VField.mul_spec
      let* ⟨ acc1, acc1_post ⟩ ← VField.add_spec
      let* ⟨ i2, i2_post ⟩ ← Usize.add_spec
      split_conjs
      · scalar_tac
      · rw [i2_post, Finset.sum_range_succ, ← hacc, acc1_post, t2_post, t1_post, t_post, i1_post]
        unfold batch_recover_secret_value
        rw [getElem!_pos row.val i.val hilt_row, getElem!_pos order.val i.val hilt]
      · scalar_tac
    · -- `i = m`: the sum is complete
      simp only [step_simps]
      have him : i.val = m.val := by scalar_tac
      rw [hacc, him]
  · exact ⟨hi, hacc⟩

section lists
omit [Field F] [DecidableEq F]

/-- Reading back the entry that was just written. -/
theorem batch_recover_secret_getElem!_set_self {α : Type} [Inhabited α] (l : List α) (k : ℕ)
    (a : α) (hk : k < l.length) : (l.set k a)[k]! = a := by
  rw [getElem!_pos (l.set k a) k (by rw [List.length_set]; exact hk), List.getElem_set_self]

/-- Writing an entry does not change the others. -/
theorem batch_recover_secret_getElem!_set_ne {α : Type} [Inhabited α] (l : List α) (k k' : ℕ)
    (a : α) (hne : k ≠ k') : (l.set k a)[k']! = l[k']! := by
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne]

end lists

/-- The coefficient recovery loop: coefficient `k` of the candidate is the dot product of row
`k` of the coefficient matrix with the values of the lowest `m` senders. -/
theorem batch_recover_secret_loop6_loop1_spec (t : F)
    (evals : Slice (Std.Usize × alloc.vec.Vec F)) (order : Slice Std.Usize) (m : Std.Usize)
    (basis_matrix : alloc.vec.Vec F) (c : Std.Usize) (coeffs : alloc.vec.Vec F) (k : Std.Usize)
    (ht : t = 0)
    (hbm : basis_matrix.length = m.val * m.val)
    (horder : m.val ≤ order.length)
    (hrange : ∀ j < m.val, (order.val[j]!).val < evals.length)
    (hwidth : ∀ j < evals.length, c.val < (evals.val[j]!).2.length)
    (hk : k.val ≤ m.val)
    (hlen : coeffs.length = m.val)
    (hcoeffs : ∀ k' < k.val, coeffs.val[k']! = ∑ j ∈ Finset.range m.val,
      basis_matrix.val[k' * m.val + j]! * batch_recover_secret_value evals order c.val j) :
    kernel.batch_recover_secret_loop6_loop1 fi t evals order m basis_matrix c coeffs k ⦃ r =>
      r.length = m.val ∧ ∀ k' < m.val, r.val[k']! = ∑ j ∈ Finset.range m.val,
        basis_matrix.val[k' * m.val + j]! * batch_recover_secret_value evals order c.val j ⦄ := by
  unfold kernel.batch_recover_secret_loop6_loop1
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧ p.1.length = m.val ∧
      ∀ k' < p.2.val, p.1.val[k']! = ∑ j ∈ Finset.range m.val,
        basis_matrix.val[k' * m.val + j]! * batch_recover_secret_value evals order c.val j)
  · rintro ⟨coeffs, k⟩ ⟨hk, hlen, hcoeffs⟩
    simp only at hk hlen hcoeffs ⊢
    unfold kernel.batch_recover_secret_loop6_loop1.body
    simp only [step_simps]
    spec_split
    · -- `k < m`: coefficient `k` is computed and written
      have hklt : k.val < m.val := by scalar_tac
      have hrow := batch_recover_secret_row_le m.val hklt
      have hmax : m.val * m.val ≤ Std.Usize.max := by
        rw [← hbm]; exact basis_matrix.property
      let* ⟨ i, i_post ⟩ ← Usize.mul_spec
      let* ⟨ i1, i1_post ⟩ ← Usize.add_spec
      have hi1m : i1.val * m.val = k.val * m.val + m.val := by
        rw [i1_post, Nat.add_mul, Nat.one_mul]
      let* ⟨ i2, i2_post ⟩ ← Usize.mul_spec
      let* ⟨ row, row_post, row_post1 ⟩ ← alloc.vec.Vec.index_Range_spec
      step with batch_recover_secret_loop6_loop1_loop0_spec as ⟨ acc, acc_post ⟩
      case hrow => scalar_tac
      case hacc => simp [ht]
      let* ⟨ x, index_mut_back, x_post, index_mut_back_post ⟩ ←
        alloc.vec.Vec.index_mut_usize_spec
      let* ⟨ k1, k1_post ⟩ ← Usize.add_spec
      have hacc : acc = ∑ j ∈ Finset.range m.val, basis_matrix.val[k.val * m.val + j]! *
          batch_recover_secret_value evals order c.val j := by
        rw [acc_post]
        apply Finset.sum_congr rfl
        intro j hj
        rw [Finset.mem_range] at hj
        rw [row_post, List.getElem!_slice i.val i2.val j basis_matrix.val
          ⟨by scalar_tac, by scalar_tac⟩, i_post]
      split_conjs
      · scalar_tac
      · rw [index_mut_back_post]
        scalar_tac
      · intro k' hk'
        rw [index_mut_back_post, alloc.vec.Vec.set_val_eq]
        rcases Nat.lt_succ_iff_lt_or_eq.mp (show k' < k.val + 1 by scalar_tac) with h | h
        · rw [batch_recover_secret_getElem!_set_ne _ _ _ _ (by omega)]
          exact hcoeffs k' h
        · rw [h, batch_recover_secret_getElem!_set_self _ _ _ (by scalar_tac)]
          exact hacc
      · scalar_tac
    · -- `k = m`: all the coefficients have been written
      simp only [step_simps]
      have hkm : k.val = m.val := by scalar_tac
      rw [hkm] at hcoeffs
      exact ⟨hlen, hcoeffs⟩
  · exact ⟨hk, hlen, hcoeffs⟩

/-- The loop that prepares the fallback for one chunk: the values of the chunk in sorted
order, the common degree for every share, and the identity order. -/
theorem batch_recover_secret_loop6_loop2_spec (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (degree len c : Std.Usize) (chunk_vals : alloc.vec.Vec F)
    (degrees identity : alloc.vec.Vec Std.Usize) (j : Std.Usize)
    (hlen : len.val = evals.length) (horder : order.length = evals.length)
    (hrange : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hwidth : ∀ j < evals.length, c.val < (evals.val[j]!).2.length)
    (hj : j.val ≤ len.val)
    (hvals : chunk_vals.val =
      (List.range j.val).map fun s => batch_recover_secret_value evals order c.val s)
    (hdl : degrees.length = j.val) (hdd : ∀ d ∈ degrees.val, d = degree)
    (hil : identity.length = j.val) (hik : ∀ k < j.val, (identity.val[k]!).val = k) :
    kernel.batch_recover_secret_loop6_loop2 fi evals order degree len c chunk_vals degrees
      identity j ⦃ r =>
      r.1.val = (List.range len.val).map (fun s => batch_recover_secret_value evals order c.val s) ∧
      r.2.1.length = len.val ∧ (∀ d ∈ r.2.1.val, d = degree) ∧
      r.2.2.length = len.val ∧ ∀ k < len.val, (r.2.2.val[k]!).val = k ⦄ := by
  unfold kernel.batch_recover_secret_loop6_loop2
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × alloc.vec.Vec Std.Usize × alloc.vec.Vec Std.Usize ×
      Std.Usize) => len.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ len.val ∧ p.1.val =
      (List.range p.2.2.2.val).map (fun s => batch_recover_secret_value evals order c.val s) ∧
      p.2.1.length = p.2.2.2.val ∧ (∀ d ∈ p.2.1.val, d = degree) ∧
      p.2.2.1.length = p.2.2.2.val ∧ ∀ k < p.2.2.2.val, (p.2.2.1.val[k]!).val = k)
  · rintro ⟨chunk_vals, degrees, identity, j⟩ ⟨hj, hvals, hdl, hdd, hil, hik⟩
    simp only at hj hvals hdl hdd hil hik ⊢
    unfold kernel.batch_recover_secret_loop6_loop2.body
    simp only [step_simps]
    spec_split
    · -- `j < len`: the value of the sender at sorted position `j` is appended
      have hjlt : j.val < order.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
      have hi : i.val < evals.val.length := by
        have h := hrange j.val (by scalar_tac)
        rw [getElem!_pos order.val j.val hjlt, ← i_post] at h
        exact h
      have hc1 : c.val < (evals.val[i.val]!).2.length := hwidth i.val hi
      let* ⟨ t, t_post ⟩ ← value_at_spec
      have hlen_vals : chunk_vals.val.length = j.val := by rw [hvals]; simp
      have hdl' : degrees.val.length = j.val := hdl
      have hil' : identity.val.length = j.val := hil
      let* ⟨ chunk_vals1, chunk_vals1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ degrees1, degrees1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ identity1, identity1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
      have ht : batch_recover_secret_value evals order c.val j.val = t := by
        rw [t_post, i_post]
        unfold batch_recover_secret_value
        rw [getElem!_pos order.val j.val hjlt]
      refine ⟨by scalar_tac, ?_, ?_, ?_, ?_, ?_, by scalar_tac⟩
      · rw [chunk_vals1_post, j1_post, List.range_succ, List.map_append, hvals]
        simp only [List.map_cons, List.map_nil, ht]
      · show degrees1.val.length = j1.val
        rw [degrees1_post, j1_post]; simp [hdl']
      · intro d hd
        rw [degrees1_post, List.mem_append, List.mem_singleton] at hd
        rcases hd with hd | hd
        · exact hdd d hd
        · exact hd
      · show identity1.val.length = j1.val
        rw [identity1_post, j1_post]; simp [hil']
      · intro k hk
        rw [j1_post] at hk
        rw [identity1_post]
        rcases Nat.lt_or_ge k j.val with hkj | hkj
        · rw [getElem!_pos _ k (by simp; omega), List.getElem_append_left (by omega),
            ← getElem!_pos identity.val k (by omega)]
          exact hik k hkj
        · have hkj' : k = j.val := by omega
          subst hkj'
          rw [getElem!_pos _ j.val (by simp; omega), List.getElem_append_right (by omega)]
          simp [hil']
    · -- `j = len`: every sender has been read
      simp only [step_simps]
      have hjn : j.val = len.val := by scalar_tac
      rw [← hjn]
      exact ⟨hvals, hdl, hdd, hil, hik⟩
  · exact ⟨hj, hvals, hdl, hdd, hil, hik⟩

/-- The padding loop of the fallback: the decoded coefficients followed by zeros, `m` in all.
Trailing zeros do not change the polynomial. -/
theorem batch_recover_secret_loop6_loop3_spec (m : Std.Usize) (decoded coeffs : alloc.vec.Vec F)
    (k : Std.Usize)
    (hk : k.val ≤ m.val) (hlen : coeffs.length = k.val)
    (hcoeffs : ofCoeffs coeffs.val = ofCoeffs (decoded.val.take k.val)) :
    kernel.batch_recover_secret_loop6_loop3 fi m decoded coeffs k ⦃ r =>
      r.length = m.val ∧
      (decoded.length ≤ m.val → ofCoeffs r.val = ofCoeffs decoded.val) ⦄ := by
  unfold kernel.batch_recover_secret_loop6_loop3
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec F × Std.Usize) => m.val - p.2.val)
    (inv := fun p => p.2.val ≤ m.val ∧ p.1.length = p.2.val ∧
      ofCoeffs p.1.val = ofCoeffs (decoded.val.take p.2.val))
  · rintro ⟨coeffs, k⟩ ⟨hk, hlen, hcoeffs⟩
    simp only at hk hlen hcoeffs ⊢
    unfold kernel.batch_recover_secret_loop6_loop3.body
    simp only [step_simps]
    have hlen' : coeffs.val.length = k.val := hlen
    spec_split
    · -- `k < m`
      split
      · -- a decoded coefficient is copied
        rename_i hkd
        have hklt : k.val < decoded.val.length := by scalar_tac
        let* ⟨ t, t_post ⟩ ← alloc.vec.Vec.index_usize_spec
        let* ⟨ coeffs1, coeffs1_post ⟩ ← alloc.vec.Vec.push_spec
        let* ⟨ k1, k1_post ⟩ ← Usize.add_spec
        have hlen1 : coeffs1.val.length = coeffs.val.length + 1 := by rw [coeffs1_post]; simp
        split_conjs
        · scalar_tac
        · scalar_tac
        · rw [coeffs1_post, k1_post, List.take_succ_eq_append_getElem hklt, ofCoeffs_concat,
            ofCoeffs_concat, hcoeffs, t_post, hlen', List.length_take,
            Nat.min_eq_left (by omega)]
        · scalar_tac
      · -- past the decoded coefficients: a zero is appended
        rename_i hkd
        have hkge : decoded.val.length ≤ k.val := by scalar_tac
        let* ⟨ t, t_post ⟩ ← VField.zero_spec
        let* ⟨ coeffs1, coeffs1_post ⟩ ← alloc.vec.Vec.push_spec
        let* ⟨ k1, k1_post ⟩ ← Usize.add_spec
        have hlen1 : coeffs1.val.length = coeffs.val.length + 1 := by rw [coeffs1_post]; simp
        split_conjs
        · scalar_tac
        · scalar_tac
        · rw [coeffs1_post, k1_post, ofCoeffs_concat, hcoeffs, t_post,
            List.take_of_length_le hkge, List.take_of_length_le (by omega)]
          simp
        · scalar_tac
    · -- `k = m`: the vector has `m` entries
      simp only [step_simps]
      have hkm : k.val = m.val := by scalar_tac
      refine ⟨by scalar_tac, fun hd => ?_⟩
      rw [hcoeffs, hkm, List.take_of_length_le hd]
  · exact ⟨hk, hlen, hcoeffs⟩

section results
omit [DecidableEq F]

omit [Field F] in
/-- Viewing a vector as a slice does not change its contents. -/
theorem batch_recover_secret_deref_val {α : Type} (v : alloc.vec.Vec α) :
    (alloc.vec.Vec.deref v).val = v.val := by
  simp [alloc.vec.Vec.deref]

/-- Appending the coefficients of chunk `c` to the results of the first `c` chunks. -/
theorem batch_recover_secret_results_push (results : List (alloc.vec.Vec F))
    (coeffs : alloc.vec.Vec F) (c m : ℕ) (ps : ℕ → F[X])
    (hlen : results.length = c)
    (hres : ∀ c' < c, (results[c']!).length = m ∧ ofCoeffs (results[c']!).val = ps c')
    (hcoeffs : coeffs.length = m ∧ ofCoeffs coeffs.val = ps c) :
    (results ++ [coeffs]).length = c + 1 ∧
      ∀ c' < c + 1, ((results ++ [coeffs])[c']!).length = m ∧
        ofCoeffs ((results ++ [coeffs])[c']!).val = ps c' := by
  refine ⟨by rw [List.length_append, hlen, List.length_singleton], ?_⟩
  intro c' hc'
  rcases Nat.lt_succ_iff_lt_or_eq.mp hc' with h | h
  · rw [List.getElem!_append_left results [coeffs] c' (by omega)]
    exact hres c' h
  · subst h
    rw [List.getElem!_append_right results [coeffs] c' (by omega), hlen, Nat.sub_self,
      getElem!_pos [coeffs] 0 (by simp), List.getElem_cons_zero]
    exact hcoeffs

end results

/-- Loop 6 of `batch_recover_secret`, one chunk per round. While `failed` is unset, `results`
holds the coefficients of the polynomials of the chunks seen so far.

The two mathematical facts the loop relies on are hypotheses here: `hopt` says that a candidate
that passed the verification is the shared polynomial, and `hfall` says the same of a polynomial
accepted by the fallback `recover_secret`. -/
theorem batch_recover_secret_loop6_spec (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (pts : Slice F) (degree t : Std.Usize)
    (batch_len len : Std.Usize) (sorted_ids : alloc.vec.Vec Std.Usize) (needed m : Std.Usize)
    (verify_matrix basis_matrix : alloc.vec.Vec F) (results : alloc.vec.Vec (alloc.vec.Vec F))
    (failed : Bool) (error : kernel.KernelError) (c : Std.Usize) (ps : ℕ → F[X])
    (hlen : len.val = evals.length) (horder : order.length = evals.length)
    (hrange : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hwidth : ∀ j < evals.length, (evals.val[j]!).2.length = batch_len.val)
    (hneeded : needed.val = degree.val + t.val + 1) (hm : m.val = degree.val + 1)
    (henough : needed.val ≤ evals.length)
    (hids_len : sorted_ids.length = len.val)
    (hids_range : ∀ j < sorted_ids.length, (sorted_ids.val[j]!).val < pts.length)
    (hsize : 2 * pts.length ≤ Std.Usize.max)
    (hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max)
    (hfitd : degree.val + 1 < Std.Usize.max)
    (hvm : verify_matrix.length = needed.val * m.val)
    (hbm : basis_matrix.length = m.val * m.val)
    (hopt : ∀ coeffs : List F, coeffs.length = m.val → ∀ c < batch_len.val,
      (∀ s < needed.val, ∑ j ∈ Finset.range m.val, verify_matrix.val[s * m.val + j]! *
          batch_recover_secret_value evals order c j =
        batch_recover_secret_value evals order c s) →
      (∀ k < m.val, coeffs[k]! = ∑ j ∈ Finset.range m.val,
        basis_matrix.val[k * m.val + j]! * batch_recover_secret_value evals order c j) →
      ofCoeffs coeffs = ps c)
    (hfall : ∀ c < batch_len.val, ∀ (degs : Slice Std.Usize) (chunk : Slice F)
      (ident : Slice Std.Usize),
      chunk.val = (List.range len.val).map (fun s => batch_recover_secret_value evals order c s) →
      degs.length = len.val → (∀ d ∈ degs.val, d = degree) →
      ident.length = len.val → (∀ k < len.val, (ident.val[k]!).val = k) →
      kernel.recover_secret fi pi (alloc.vec.Vec.deref sorted_ids) degs chunk ident pts t
        ⦃ r => ∀ coeffs secret, r = core.result.Result.Ok (coeffs, secret) →
          ofCoeffs coeffs.val = ps c ⦄)
    (hc : c.val ≤ batch_len.val)
    (hinv : failed = false → results.length = c.val ∧
      ∀ c' < c.val, (results.val[c']!).length = m.val ∧
        ofCoeffs (results.val[c']!).val = ps c') :
    kernel.batch_recover_secret_loop6 fi pi evals order pts degree t batch_len len
      sorted_ids needed m verify_matrix basis_matrix results failed error c ⦃ r =>
      r.2.1 = false → r.1.length = batch_len.val ∧
        ∀ c' < batch_len.val, (r.1.val[c']!).length = m.val ∧
          ofCoeffs (r.1.val[c']!).val = ps c' ⦄ := by
  unfold kernel.batch_recover_secret_loop6
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec (alloc.vec.Vec F) × Bool × kernel.KernelError ×
      Std.Usize) => batch_len.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ batch_len.val ∧ (p.2.1 = false →
      p.1.length = p.2.2.2.val ∧
      ∀ c' < p.2.2.2.val, (p.1.val[c']!).length = m.val ∧
        ofCoeffs (p.1.val[c']!).val = ps c'))
  · rintro ⟨results, failed, error, c⟩ ⟨hc, hinv⟩
    simp only at hc hinv ⊢
    unfold kernel.batch_recover_secret_loop6.body
    simp only [step_simps]
    spec_split
    · -- `c < batch_len`
      spec_split as hfailed
      · -- `failed` is set: the loop stops
        simp only [step_simps]
        agrind
      · -- chunk `c`
        have hf : failed = false := by simpa using hfailed
        obtain ⟨hres_len, hres⟩ := hinv hf
        have hclt : c.val < batch_len.val := by scalar_tac
        have hwidth_c : ∀ j < evals.length, c.val < (evals.val[j]!).2.length := by
          intro j hj
          rw [hwidth j hj]
          exact hclt
        have hok0 : true = true → ∀ s' < (0#usize).val,
            ∑ j ∈ Finset.range m.val, verify_matrix.val[s' * m.val + j]! *
              batch_recover_secret_value evals order c.val j =
            batch_recover_secret_value evals order c.val s' := by
          intro _ s' hs'
          simp at hs'
        step with batch_recover_secret_loop6_loop0_spec (fi := fi) (pi := pi) evals order needed
          m verify_matrix c true 0#usize hvm (by scalar_tac) (by scalar_tac)
          (fun j hj => hrange j (by scalar_tac)) hwidth_c (by scalar_tac) hok0
          as ⟨ ok1, ok1_post ⟩
        split
        · -- the candidate passed the verification: recover its coefficients
          rename_i hok1
          let* ⟨ t1, t1_post ⟩ ← VField.zero_spec
          let* ⟨ coeffs, coeffs_post, coeffs_post1 ⟩ ← alloc.vec.from_elem_global_spec
          · exact VField.clone_eq t1
          have hcoeffs0 : ∀ k' < (0#usize).val, coeffs.val[k']! =
              ∑ j ∈ Finset.range m.val, basis_matrix.val[k' * m.val + j]! *
                batch_recover_secret_value evals order c.val j := by
            intro k' hk'
            simp at hk'
          step with batch_recover_secret_loop6_loop1_spec (fi := fi) t1 evals order m
            basis_matrix c coeffs 0#usize t1_post hbm (by scalar_tac)
            (fun j hj => hrange j (by scalar_tac)) hwidth_c (by scalar_tac) coeffs_post1 hcoeffs0
            as ⟨ coeffs1, coeffs1_len, coeffs1_post ⟩
          let* ⟨ results1, results1_post ⟩ ← alloc.vec.Vec.push_spec
          let* ⟨ c1, c1_post ⟩ ← Usize.add_spec
          have hQ : ofCoeffs coeffs1.val = ps c.val :=
            hopt coeffs1.val coeffs1_len c.val hclt (ok1_post hok1) coeffs1_post
          obtain ⟨h1, h2⟩ := batch_recover_secret_results_push results.val coeffs1 c.val m.val ps
            hres_len hres ⟨coeffs1_len, hQ⟩
          rw [← results1_post, ← c1_post] at h1 h2
          exact ⟨by scalar_tac, fun _ => ⟨h1, h2⟩, by scalar_tac⟩
        · -- the candidate failed the verification: decode this chunk on its own
          rename_i hok1
          step with batch_recover_secret_loop6_loop2_spec (fi := fi) evals order degree len c
            (alloc.vec.Vec.new F) (alloc.vec.Vec.new Std.Usize) (alloc.vec.Vec.new Std.Usize)
            0#usize hlen horder hrange hwidth_c (by scalar_tac) (by simp) (by simp) (by simp)
            (by simp) (by simp)
            as ⟨ chunk_vals, degrees, identity, hcv, hdl, hdd, hil, hik ⟩
          have hd_cv : (alloc.vec.Vec.deref chunk_vals).val = (List.range len.val).map
              (fun s => batch_recover_secret_value evals order c.val s) := by
            rw [batch_recover_secret_deref_val]; exact hcv
          have hd_dl : (alloc.vec.Vec.deref degrees).length = len.val := by
            simp only [Slice.length, batch_recover_secret_deref_val]; exact hdl
          have hd_dd : ∀ d ∈ (alloc.vec.Vec.deref degrees).val, d = degree := by
            rw [batch_recover_secret_deref_val]; exact hdd
          have hd_il : (alloc.vec.Vec.deref identity).length = len.val := by
            simp only [Slice.length, batch_recover_secret_deref_val]; exact hil
          have hd_ik : ∀ k < len.val, ((alloc.vec.Vec.deref identity).val[k]!).val = k := by
            rw [batch_recover_secret_deref_val]; exact hik
          step with hfall c.val hclt _ _ _ hd_cv hd_dl hd_dd hd_il hd_ik as ⟨ r, r_post ⟩
          have hc1 : c.val + (1#usize).val ≤ Std.Usize.max := by scalar_tac
          rcases r with ⟨decoded, secret⟩ | e
          · -- `recover_secret` accepted a polynomial: it is the shared one
            have hQ0 := r_post decoded secret rfl
            simp only [step_simps]
            split
            · -- more than `m` coefficients: `failed` is set
              let* ⟨ c1, c1_post ⟩ ← Usize.add_spec
              exact ⟨by scalar_tac, fun h => Bool.noConfusion h, by scalar_tac⟩
            · -- at most `m` coefficients: pad with zeros
              rename_i hwide
              have hdl : decoded.length ≤ m.val := by scalar_tac
              step with batch_recover_secret_loop6_loop3_spec (fi := fi) m decoded
                (alloc.vec.Vec.new F) 0#usize (by scalar_tac) (by simp) (by simp)
                as ⟨ coeffs1, coeffs1_len, coeffs1_post ⟩
              let* ⟨ results1, results1_post ⟩ ← alloc.vec.Vec.push_spec
              let* ⟨ c1, c1_post ⟩ ← Usize.add_spec
              have hQ : ofCoeffs coeffs1.val = ps c.val := by
                rw [coeffs1_post hdl]
                exact hQ0
              obtain ⟨h1, h2⟩ := batch_recover_secret_results_push results.val coeffs1 c.val
                m.val ps hres_len hres ⟨coeffs1_len, hQ⟩
              rw [← results1_post, ← c1_post] at h1 h2
              exact ⟨by scalar_tac, fun _ => ⟨h1, h2⟩, by scalar_tac⟩
          · -- `recover_secret` failed: `failed` is set
            simp only
            let* ⟨ c1, c1_post ⟩ ← Usize.add_spec
            exact ⟨by scalar_tac, fun h => Bool.noConfusion h, by scalar_tac⟩
    · -- `c = batch_len`: the loop stops
      simp only [step_simps]
      intro hf
      have hcb : c.val = batch_len.val := by scalar_tac
      rw [← hcb]
      exact hinv hf
  · exact ⟨hc, hinv⟩

/-! ## Soundness of one chunk -/

omit [DecidableEq F] in
/-- **Accepting a chunk is sound.** After `check_batch`, if a polynomial `Q` of degree at most
`d` matches the values of chunk `c` at `d + t + 1` positions of the sorted order, then `Q` is
the polynomial that was shared for chunk `c`. Both acceptance paths of the chunk loop end
here. -/
theorem batch_recover_secret_chunk_sound (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (pts : Slice F) (sorted_ids : List Std.Usize) (d t batch_len : ℕ)
    (hpts : pts.val.Nodup)
    (hrange : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hsorted : ∀ i j, i < j → j < evals.length →
      ((evals.val[(order.val[i]!).val]!).1).val < ((evals.val[(order.val[j]!).val]!).1).val)
    (hidlt : ∀ j < evals.length, ((evals.val[j]!).1).val < pts.length)
    (hwidth : ∀ j < evals.length, (evals.val[j]!).2.length = batch_len)
    (hids : ∀ j < evals.length, sorted_ids[j]! = (evals.val[(order.val[j]!).val]!).1)
    (ps : ℕ → F[X]) (hp : ∀ c, (ps c).natDegree ≤ d)
    (B : Finset ℕ) (hB : B.card ≤ t)
    (hhonest : ∀ j < evals.length, j ∉ B → ∀ c < (evals.val[j]!).2.length,
      (evals.val[j]!).2.val[c]! = (ps c).eval (pts.val[((evals.val[j]!).1).val]!))
    (c : ℕ) (hc : c < batch_len) (Q : F[X]) (hQ : Q.natDegree ≤ d)
    (G : Finset ℕ) (hG : G ⊆ Finset.range evals.length) (hGcard : d + t + 1 ≤ G.card)
    (hmatch : ∀ s ∈ G, Q.eval (pts.val[(sorted_ids[s]!).val]!) =
      batch_recover_secret_value evals order c s) :
    Q = ps c := by
  refine batch_recover_secret_accept pts.val
    (fun s => ((evals.val[(order.val[s]!).val]!).1).val) (fun s => (order.val[s]!).val)
    evals.length d t hpts hsorted (fun j hj => hidlt _ (hrange j hj)) ?_
    (batch_recover_secret_value evals order c) (ps c) Q (hp c) hQ B hB ?_ G hG hGcard ?_
  · -- the sorted order lists every position at most once
    intro i hi j hj hij
    change (order.val[i]!).val = (order.val[j]!).val at hij
    rcases Nat.lt_trichotomy i j with h | h | h
    · have := hsorted i j h hj
      rw [hij] at this
      exact absurd this (lt_irrefl _)
    · exact h
    · have := hsorted j i h hi
      rw [hij] at this
      exact absurd this (lt_irrefl _)
  · -- the senders outside `B` sent values of `ps c`
    intro s hs hsB
    exact hhonest _ (hrange s hs) hsB c (by rw [hwidth _ (hrange s hs)]; exact hc)
  · -- the matches, with the ids read from `sorted_ids`
    intro s hs
    have h := hmatch s hs
    rw [hids s (Finset.mem_range.mp (hG hs))] at h
    exact h

/-! ## The function -/

/-- **`batch_recover_secret` is sound.** With at most `t` wrong senders, whatever
`batch_recover_secret` accepts is, chunk by chunk, the polynomial that was shared. -/
theorem batch_recover_secret_sound (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (pts : Slice F) (degree t : Std.Usize)
    (hpts : pts.val.Nodup) (hsize : SizeOk pts.length)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max)
    (hdeg : degree.val + t.val + 1 ≤ Std.Usize.max)
    (hvan : pi.domain_vanishing (Slice.len pts) ⦃ _ => True ⦄)
    (ps : ℕ → F[X]) (hp : ∀ c, (ps c).natDegree ≤ degree.val)
    (B : Finset ℕ) (hB : B.card ≤ t.val)
    (hhonest : ∀ j < evals.length, j ∉ B → ∀ c < (evals.val[j]!).2.length,
      (evals.val[j]!).2.val[c]! = (ps c).eval (pts.val[((evals.val[j]!).1).val]!)) :
    kernel.batch_recover_secret fi pi evals order pts degree t ⦃ r =>
      ∀ results, r = core.result.Result.Ok results →
        results.length = (evals.val[0]!).2.length ∧
        ∀ c < results.length,
          (results.val[c]!).length = degree.val + 1 ∧
          ofCoeffs (results.val[c]!).val = ps c ⦄ := by
  unfold kernel.batch_recover_secret
  let* ⟨ r, hr ⟩ ← check_batch_spec
  let* ⟨ cf, hcf ⟩ ← core.result.Result.Insts.CoreOpsTry.branch.step_spec
  rcases r with batch_len | e
  · -- the input checks passed
    simp only at hcf
    subst hcf
    simp only
    obtain ⟨hordlen, hn, hne, -, hwidth, hordrange, hsorted, hidrange, henough⟩ :=
      hr batch_len rfl
    -- what `check_batch` established, position by position
    have hpos : 0 < evals.val.length := List.length_pos_iff.mpr hne
    have hwidth' : ∀ j < evals.length, (evals.val[j]!).2.length = batch_len.val := by
      intro j hj
      exact hwidth _ (by rw [getElem!_pos evals.val j hj]; exact List.getElem_mem hj)
    have hidlt : ∀ j < evals.length, ((evals.val[j]!).1).val < pts.length := by
      intro j hj
      have h := hidrange (evals.val[j]!)
        (by rw [getElem!_pos evals.val j hj]; exact List.getElem_mem hj)
      exact lt_of_lt_of_eq h (Slice.len_val pts)
    -- sizes: there are at most as many senders as parties, so nothing overflows
    have hn' : 3 * t.val + 1 ≤ pts.length := le_of_le_of_eq hn (Slice.len_val pts)
    have hlen_le : evals.length ≤ pts.length :=
      batch_recover_secret_len_le (fun s => ((evals.val[(order.val[s]!).val]!).1).val)
        evals.length pts.length hsorted (fun j hj => hidlt _ (hordrange j hj))
    unfold SizeOk at hsize
    have hsize2 : 2 * pts.length ≤ Std.Usize.max := by omega
    have hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max := by omega
    -- there is at least one party, so `n < 2n ≤ usize::MAX`
    have hptsfit : pts.length < Std.Usize.max := by omega
    -- the sender ids in sorted order
    step with batch_recover_secret_loop0_spec evals order (Slice.len evals)
      (alloc.vec.Vec.new Std.Usize) 0#usize (Slice.len_val evals) hordlen hordrange
      (by scalar_tac) (by simp) as ⟨ sorted_ids, hids ⟩
    rw [Slice.len_val] at hids
    have hids_len : sorted_ids.val.length = evals.val.length := by rw [hids]; simp
    have hids_get : ∀ j < evals.length,
        sorted_ids.val[j]! = (evals.val[(order.val[j]!).val]!).1 := by
      intro j hj
      rw [hids, List.getElem!_map_eq _ _ _ (by rw [List.length_range]; exact hj),
        List.getElem!_range_of_lt _ _ hj]
    have hsid_range : ∀ j < sorted_ids.length, (sorted_ids.val[j]!).val < pts.length := by
      intro j hj
      have hj' : j < evals.length := lt_of_lt_of_eq hj hids_len
      rw [hids_get j hj']
      exact hidlt _ (hordrange j hj')
    let* ⟨ i1, i1_post ⟩ ← Usize.add_spec
    let* ⟨ needed, needed_post ⟩ ← Usize.add_spec
    let* ⟨ m, m_post ⟩ ← Usize.add_spec
    have hneeded_val : needed.val = degree.val + t.val + 1 := by scalar_tac
    have hneeded_le : needed.val ≤ evals.length := by scalar_tac
    -- `m = degree + 1 ≤ needed ≤ senders ≤ n < usize::MAX`
    have hdegfit : degree.val + 1 < Std.Usize.max := by omega
    have hmfit : m.val < Std.Usize.max := by scalar_tac
    have hsize_nm : needed.val * m.val ≤ Std.Usize.max := by
      have h1 : needed.val * m.val ≤ pts.length * pts.length :=
        Nat.mul_le_mul (by scalar_tac) (by scalar_tac)
      omega
    have hsize_mm : m.val * m.val ≤ Std.Usize.max := by
      have h1 : m.val * m.val ≤ pts.length * pts.length :=
        Nat.mul_le_mul (by scalar_tac) (by scalar_tac)
      omega
    -- the evaluation points of the lowest `m` senders
    step with batch_recover_secret_loop1_spec pts sorted_ids m (alloc.vec.Vec.new F) 0#usize
      (by scalar_tac) hsid_range (by scalar_tac) (by simp) as ⟨ subset_xs, hxs ⟩
    have hxs_len : subset_xs.val.length = m.val := by rw [hxs]; simp
    -- `A = ∏ (X - x)` over the points of the lowest `m` senders, and its derivative
    have hxs_len' : subset_xs.length = m.val := hxs_len
    step as ⟨ t1, t1_post ⟩
    step as ⟨ y, y_post ⟩
    step as ⟨ a_poly, a_poly_post ⟩
    step with batch_recover_secret_loop2_spec (fi := fi) (pi := pi) m subset_xs a_poly 0#usize
      hxs_len' (by simp) (by
        simp [a_poly_post, y_post, t1_post, alloc.slice.Slice.into_vec, Array.to_slice,
          Array.make, alloc.vec.Vec.val, Slice.from_val, nodal]) as ⟨ a_poly1, a_poly1_post ⟩
    have hafit : (L.toPoly a_poly1).natDegree < Std.Usize.max := by
      rw [a_poly1_post]
      exact lt_of_le_of_lt (natDegree_nodal_le _) (by rw [hxs_len]; exact hmfit)
    step as ⟨ a_derivative, a_derivative_post ⟩
    rw [a_poly1_post] at a_derivative_post
    -- the basis polynomials
    step with batch_recover_secret_loop3_spec (fi := fi) (pi := pi) m subset_xs a_poly1
      a_derivative (alloc.vec.Vec.new P) false kernel.KernelError.ZeroDenominator 0#usize
      hxs_len' a_poly1_post a_derivative_post (by simp) (by simp [batchBasisInvariant])
      (by simp) as ⟨ basis, failed0, error0, hbinv ⟩
    cases failed0
    · -- the basis was built
      have hbmap : basis.val.map L.toPoly = subset_xs.val.map (batchBasis subset_xs.val) := by
        have h := hbinv.2 rfl
        rwa [← hxs_len, List.take_length] at h
      have hbasis_len : basis.length = m.val := by
        have h := congrArg List.length hbmap
        rw [List.length_map, List.length_map, hxs_len] at h
        exact h
      have hbdeg : ∀ b ∈ basis.val, (L.toPoly b).natDegree ≤ degree.val := by
        intro b hb
        have hmem : L.toPoly b ∈ basis.val.map L.toPoly := List.mem_map_of_mem hb
        rw [hbmap] at hmem
        obtain ⟨x, -, hx⟩ := List.mem_map.mp hmem
        rw [← hx]
        have h := batchBasis_natDegree_le subset_xs.val x
        omega
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hbdeg' : ∀ i < m.val, ((basis.val.map L.toPoly)[i]!).natDegree < m.val := by
        intro i hi
        have hib : i < basis.val.length := lt_of_lt_of_eq hi hbasis_len.symm
        rw [getElem!_pos (basis.val.map L.toPoly) i (by rw [List.length_map]; exact hib),
          List.getElem_map]
        have h := hbdeg _ (List.getElem_mem hib)
        omega
      have hbasisfit : ∀ i < m.val, ((basis.val.map L.toPoly)[i]!).natDegree < Std.Usize.max :=
        fun i hi => lt_trans (hbdeg' i hi) hmfit
      -- the two matrices
      have hvm0 : ∀ s' < (0#usize).val, ∀ i < m.val,
          (alloc.vec.Vec.new F).val[s' * m.val + i]! =
            ((basis.val.map L.toPoly)[i]!).eval (pts.val[(sorted_ids.val[s']!).val]!) := by
        intro s' hs'
        simp at hs'
      step with batch_recover_secret_loop4_spec (pi := pi) pts sorted_ids needed m basis
        (alloc.vec.Vec.new F) 0#usize hbasis_len (by scalar_tac) hsid_range hsize_nm
        (by scalar_tac) (by simp) hvm0 as ⟨ verify_matrix, hvm_len, hvm ⟩
      have hbm0 : ∀ k' < (0#usize).val, ∀ i < m.val,
          (alloc.vec.Vec.new F).val[k' * m.val + i]! =
            ((basis.val.map L.toPoly)[i]!).coeff k' := by
        intro k' hk'
        simp at hk'
      step with batch_recover_secret_loop5_spec (fi := fi) (pi := pi) m basis
        (alloc.vec.Vec.new F) 0#usize hbasis_len hsize_mm (by scalar_tac) (by simp) hbm0
        hbasisfit as ⟨ basis_matrix, hbm_len, hbm ⟩
      -- the optimistic branch is sound: the candidate matches `needed` values
      have hopt : ∀ coeffs : List F, coeffs.length = m.val → ∀ c < batch_len.val,
          (∀ s < needed.val, ∑ j ∈ Finset.range m.val, verify_matrix.val[s * m.val + j]! *
              batch_recover_secret_value evals order c j =
            batch_recover_secret_value evals order c s) →
          (∀ k < m.val, coeffs[k]! = ∑ j ∈ Finset.range m.val,
            basis_matrix.val[k * m.val + j]! * batch_recover_secret_value evals order c j) →
          ofCoeffs coeffs = ps c := by
        intro coeffs hclen c hc hok hcoeffs
        have hmatch := batch_recover_secret_optimistic_match (basis.val.map L.toPoly) m.val
          needed.val coeffs basis_matrix.val verify_matrix.val
          (fun s => pts.val[(sorted_ids.val[s]!).val]!) (batch_recover_secret_value evals order c)
          hbdeg' hclen hbm hcoeffs hvm hok
        have hQdeg : (ofCoeffs coeffs).natDegree ≤ degree.val := by
          have h := natDegree_ofCoeffs_le coeffs
          omega
        refine batch_recover_secret_chunk_sound evals order pts sorted_ids.val degree.val t.val
          batch_len.val hpts hordrange hsorted hidlt hwidth' hids_get ps hp B hB hhonest c hc
          (ofCoeffs coeffs) hQdeg (Finset.range needed.val) ?_ ?_ ?_
        · intro s hs
          rw [Finset.mem_range] at hs ⊢
          exact lt_of_lt_of_le hs hneeded_le
        · rw [Finset.card_range]
          omega
        · intro s hs
          exact hmatch s (Finset.mem_range.mp hs)
      -- the fallback is sound: it is `recover_secret` on the sorted shares of one chunk
      have hinjord : ∀ i < evals.length, ∀ j < evals.length,
          (order.val[i]!).val = (order.val[j]!).val → i = j := by
        intro i hi j hj hij
        rcases Nat.lt_trichotomy i j with h | h | h
        · have := hsorted i j h hj
          rw [hij] at this
          exact absurd this (lt_irrefl _)
        · exact h
        · have := hsorted j i h hi
          rw [hij] at this
          exact absurd this (lt_irrefl _)
      have hBs : ((Finset.range evals.length).filter fun s => (order.val[s]!).val ∈ B).card ≤
          t.val :=
        (batch_recover_secret_bad_card (fun s => (order.val[s]!).val) evals.length B
          hinjord).trans hB
      have hdlen : (alloc.vec.Vec.deref sorted_ids).length = evals.length := by
        simp only [Slice.length, batch_recover_secret_deref_val, hids_len]
      have hfall : ∀ c < batch_len.val, ∀ (degs : Slice Std.Usize) (chunk : Slice F)
          (ident : Slice Std.Usize),
          chunk.val = (List.range (Slice.len evals).val).map
            (fun s => batch_recover_secret_value evals order c s) →
          degs.length = (Slice.len evals).val → (∀ d ∈ degs.val, d = degree) →
          ident.length = (Slice.len evals).val →
          (∀ k < (Slice.len evals).val, (ident.val[k]!).val = k) →
          kernel.recover_secret fi pi (alloc.vec.Vec.deref sorted_ids) degs chunk ident pts t
            ⦃ r => ∀ coeffs secret, r = core.result.Result.Ok (coeffs, secret) →
              ofCoeffs coeffs.val = ps c ⦄ := by
        intro c hc degs chunk ident hchunk hdl hdd _ _
        rw [Slice.len_val] at hchunk hdl
        have hp' : ∀ j < (alloc.vec.Vec.deref sorted_ids).length,
            j ∉ (Finset.range evals.length).filter (fun s => (order.val[s]!).val ∈ B) →
            (ps c).natDegree ≤ (degs.val[j]!).val := by
          intro j hj _
          rw [hdlen] at hj
          have hj' : j < degs.val.length := by
            have : degs.val.length = evals.length := hdl
            omega
          have hmem : degs.val[j]! ∈ degs.val := by
            rw [getElem!_pos degs.val j hj']
            exact List.getElem_mem hj'
          rw [hdd _ hmem]
          exact hp c
        have hhonest' : ∀ j < (alloc.vec.Vec.deref sorted_ids).length,
            j ∉ (Finset.range evals.length).filter (fun s => (order.val[s]!).val ∈ B) →
            chunk.val[j]! =
              (ps c).eval (pts.val[((alloc.vec.Vec.deref sorted_ids).val[j]!).val]!) := by
          intro j hj hjB
          rw [hdlen] at hj
          have hnB : (order.val[j]!).val ∉ B := fun h =>
            hjB (Finset.mem_filter.mpr ⟨Finset.mem_range.mpr hj, h⟩)
          rw [hchunk, List.getElem!_map_eq _ _ _ (by rw [List.length_range]; exact hj),
            List.getElem!_range_of_lt _ _ hj, batch_recover_secret_deref_val, hids_get j hj]
          unfold batch_recover_secret_value
          exact hhonest _ (hordrange j hj) hnB c (by rw [hwidth' _ (hordrange j hj)]; exact hc)
        apply WP.spec_mono (recover_secret_sound (fi := fi) (pi := pi)
          (alloc.vec.Vec.deref sorted_ids) degs chunk ident pts t hpts hsize ht
          (fun d hd => by rw [hdd d hd]; exact hdeg) hvan (ps c) _ hBs hp' hhonest')
        intro r hr coeffs secret h
        exact (hr coeffs secret h).1
      -- the chunks
      have hinv0 : false = false →
          (alloc.vec.Vec.new (alloc.vec.Vec F)).length = (0#usize).val ∧
          ∀ c' < (0#usize).val,
            ((alloc.vec.Vec.new (alloc.vec.Vec F)).val[c']!).length = m.val ∧
            ofCoeffs ((alloc.vec.Vec.new (alloc.vec.Vec F)).val[c']!).val = ps c' := by
        intro _
        refine ⟨by simp, ?_⟩
        intro c' hc'
        simp at hc'
      step with batch_recover_secret_loop6_spec (fi := fi) (pi := pi) evals order pts degree t
        batch_len (Slice.len evals) sorted_ids needed m verify_matrix basis_matrix
        (alloc.vec.Vec.new (alloc.vec.Vec F)) false kernel.KernelError.DecodingFailed 0#usize ps
        (Slice.len_val evals) hordlen hordrange hwidth' hneeded_val m_post hneeded_le
        (hids_len.trans (Slice.len_val evals).symm) hsid_range hsize2 hsum hdegfit hvm_len hbm_len hopt
        hfall (by scalar_tac) hinv0 as ⟨ results, failed, error, hres ⟩
      cases failed
      · -- no chunk failed: `results` is returned
        simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
        intro results' heq
        cases heq
        obtain ⟨hrl, hrc⟩ := hres rfl
        refine ⟨hrl.trans (hwidth' 0 hpos).symm, ?_⟩
        intro c hc
        obtain ⟨h1, h2⟩ := hrc c (lt_of_lt_of_eq hc hrl)
        exact ⟨h1.trans m_post, h2⟩
      · -- some chunk failed: an error is returned
        simp only [↓reduceIte, WP.spec_ok]
        intro results' heq
        cases heq
    · -- the basis could not be built: the error is passed on
      simp only [↓reduceIte, WP.spec_ok]
      intro results' heq
      cases heq
  · -- the input checks failed: the error is passed on
    simp only at hcf
    subst hcf
    simp only
    apply WP.spec_mono
      (core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual_Err.spec
        (alloc.vec.Vec (alloc.vec.Vec F)) (core.convert.FromSame kernel.KernelError) e e rfl)
    intro r hr' results heq
    rw [hr'] at heq
    cases heq

end Hbmpc.Code
