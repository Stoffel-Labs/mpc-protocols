module
public import Mathlib.LinearAlgebra.Lagrange
public import Mathlib.Algebra.Polynomial.FieldDivision
public import Mathlib.Tactic.LinearCombination
public import Mathlib.Tactic.Cases
@[expose] public section

/-!
# Reed–Solomon decoding and robust interpolation

The facts behind robust reconstruction (`recover_secret`, `robust_interpolate_fnt`,
`gao_rs_decode` and `oec_decode` in
`mpc/src/honeybadger/robust_interpolate/robust_interpolate.rs`).

Throughout, `pts i` is the evaluation point of party `i` and `y i` is the value received
from party `i`. A value is *correct* when it equals the true polynomial at that point.
-/

namespace Hbmpc.ReedSolomon

open Polynomial

variable {F : Type*} [Field F] {ι : Type*} [DecidableEq ι]

/-! ## Unique decoding -/

/-- **Unique decoding.** Two polynomials of degree at most `d` are given. Each agrees with
the received values on `A`, except possibly on its own exception set (`Ep` for `p`, `Eq`
for `q`). If `A` has more than `d + |Ep| + |Eq|` points, the two polynomials are equal. -/
theorem unique_decoding {pts : ι → F} {A : Finset ι} (hinj : Set.InjOn pts A) {d : ℕ}
    {y : ι → F} {p q : F[X]} (hp : p.natDegree ≤ d) (hq : q.natDegree ≤ d) {Ep Eq : Finset ι}
    (hpy : ∀ i ∈ A, i ∉ Ep → p.eval (pts i) = y i)
    (hqy : ∀ i ∈ A, i ∉ Eq → q.eval (pts i) = y i)
    (hcard : d + Ep.card + Eq.card + 1 ≤ A.card) : p = q := by
  classical
  -- On the points outside both exception sets, `p` and `q` agree; there are more than `d`.
  have hSA : A \ (Ep ∪ Eq) ⊆ A := Finset.sdiff_subset
  have hcardS : d + 1 ≤ (A \ (Ep ∪ Eq)).card := by
    have h1 : A.card - (Ep ∪ Eq).card ≤ (A \ (Ep ∪ Eq)).card := Finset.le_card_sdiff _ _
    have h2 : (Ep ∪ Eq).card ≤ Ep.card + Eq.card := Finset.card_union_le _ _
    omega
  have hlt : ∀ f : F[X], f.natDegree ≤ d → f.degree < (A \ (Ep ∪ Eq)).card := fun f hf =>
    lt_of_le_of_lt (degree_le_of_natDegree_le hf) (by exact_mod_cast hcardS)
  refine eq_of_degrees_lt_of_eval_index_eq _ (hinj.mono (Finset.coe_subset.mpr hSA))
    (hlt p hp) (hlt q hq) fun i hi => ?_
  have hni : i ∉ Ep ∪ Eq := (Finset.mem_sdiff.mp hi).2
  rw [Finset.mem_union, not_or] at hni
  rw [hpy i (hSA hi) hni.1, hqy i (hSA hi) hni.2]

/-- **The acceptance rule is sound.** The values of the parties outside `B` are correct
values of `p`, and `B` (the corrupt parties) has at most `t` members. If a polynomial `P` of
degree at most `d` matches at least `d + t + 1` of the received values, then `P` is `p`.

This is the test every path applies before returning a polynomial: the optimistic attempt
(`robust_interpolate_fnt`), the batch check in `batch_recover_secret`, and each round of
`oec_decode`. -/
theorem accept_sound {pts : ι → F} {A : Finset ι} (hinj : Set.InjOn pts A) {d t : ℕ}
    {y : ι → F} {p P : F[X]} (hp : p.natDegree ≤ d) (hP : P.natDegree ≤ d) {B : Finset ι}
    (hB : B.card ≤ t) (hhonest : ∀ i ∈ A, i ∉ B → y i = p.eval (pts i)) {G : Finset ι}
    (hGA : G ⊆ A) (hG : d + t + 1 ≤ G.card) (hmatch : ∀ i ∈ G, P.eval (pts i) = y i) :
    P = p := by
  -- Unique decoding on `G`: `p` is right outside `B`, and `P` is right everywhere on `G`.
  refine (unique_decoding (A := G) (y := y) (Ep := B) (Eq := ∅)
    (hinj.mono (Finset.coe_subset.mpr hGA)) hp hP
    (fun i hi hiB => (hhonest i (hGA hi) hiB).symm) (fun i hi _ => hmatch i hi) ?_).symm
  rw [Finset.card_empty]
  omega

/-- **The optimistic attempt succeeds when nothing is wrong.** If every received value is
correct, interpolating any `d + 1` or more of them gives `p`. -/
theorem optimistic_complete {pts : ι → F} {A : Finset ι} (hinj : Set.InjOn pts A) {d : ℕ}
    {y : ι → F} {p : F[X]} (hp : p.natDegree ≤ d) (hall : ∀ i ∈ A, y i = p.eval (pts i))
    {S : Finset ι} (hSA : S ⊆ A) (hS : d + 1 ≤ S.card) :
    Lagrange.interpolate S pts y = p := by
  have hlt : p.degree < S.card :=
    lt_of_le_of_lt (degree_le_of_natDegree_le hp) (by exact_mod_cast hS)
  exact (Lagrange.eq_interpolate_of_eval_eq y (hinj.mono (Finset.coe_subset.mpr hSA)) hlt
    fun i hi => (hall i (hSA hi)).symm).symm

/-! ## Gao's decoder -/

open Classical in
/-- The extended-Euclid loop of `gao_rs_decode`. It carries two remainders `r0`, `r1` and
their cofactors `t0`, `t1`. While the degree of `r1` is at least `threshold`, it divides
`r0` by `r1` and shifts. It returns the last remainder and its cofactor.

The Rust loop tests only the degree. The extra test `r1 ≠ 0` changes nothing when
`threshold ≥ 1`, which holds for every call the protocol makes. -/
noncomputable def gaoLoop (threshold : ℕ) (r0 r1 t0 t1 : F[X]) : F[X] × F[X] :=
  if _h : r1 ≠ 0 ∧ threshold ≤ r1.natDegree then
    gaoLoop threshold r1 (r0 - r0 / r1 * r1) t1 (t0 - r0 / r1 * t1)
  else (r1, t1)
termination_by r1.degree
decreasing_by
  have hmod : r0 - r0 / r1 * r1 = r0 % r1 := by
    rw [EuclideanDomain.mod_eq_sub_mul_div, mul_comm]
  rw [hmod]
  exact degree_mod_lt r0 _h.1

open Classical in
/-- Gao's decoder as `gao_rs_decode` computes it. `K` is the set of positions that were
received (not erased) and `k` is the number of coefficients expected.

* `g0` is the product of `(X - pts i)` over `K`, and `g1` interpolates the received values.
* The loop runs on `(g0, g1)` with threshold `(|K| + k) / 2` and returns `(g, v)`.
* The answer is `g / v`, provided the division is exact and the result has fewer than `k`
  coefficients. Otherwise decoding fails. -/
noncomputable def gaoDecode (pts : ι → F) (K : Finset ι) (y : ι → F) (k : ℕ) : Option F[X] :=
  let out := gaoLoop ((K.card + k) / 2) (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) 0 1
  if out.1 % out.2 = 0 ∧ (out.1 / out.2).natDegree < k then some (out.1 / out.2) else none

/-! ### Auxiliary lemmas about the loop

These are internals of the proof of `gaoDecode_eq_some` below. -/

/-- Auxiliary: one unfolding of the loop when it continues. -/
theorem gaoLoop_of_cond {D : ℕ} {r0 r1 t0 t1 : F[X]} (hc : r1 ≠ 0 ∧ D ≤ r1.natDegree) :
    gaoLoop D r0 r1 t0 t1 = gaoLoop D r1 (r0 - r0 / r1 * r1) t1 (t0 - r0 / r1 * t1) := by
  rw [gaoLoop, dite_eq_left hc]

/-- Auxiliary: one unfolding of the loop when it stops. -/
theorem gaoLoop_of_not_cond {D : ℕ} {r0 r1 t0 t1 : F[X]}
    (hc : ¬(r1 ≠ 0 ∧ D ≤ r1.natDegree)) : gaoLoop D r0 r1 t0 t1 = (r1, t1) := by
  rw [gaoLoop, dite_eq_right hc]

/-- Auxiliary: what stays true of the loop state when the loop is started on `(a, b)`.
`s0`, `s1` are the cofactors of `a`, which the code does not need to compute. `N` is the
degree of `a` and `D` is the threshold. -/
structure LoopInv (a b : F[X]) (N D : ℕ) (r0 r1 s0 s1 t0 t1 : F[X]) : Prop where
  eq0 : r0 = s0 * a + t0 * b
  eq1 : r1 = s1 * a + t1 * b
  r0_ne : r0 ≠ 0
  degr : r1.degree < r0.degree
  degt : t0.degree < t1.degree
  sum : t1.natDegree + r0.natDegree = N
  ge : D ≤ r0.natDegree

/-- Auxiliary: one pass of the loop keeps the invariant. -/
theorem LoopInv.step {a b : F[X]} {N D : ℕ} {r0 r1 s0 s1 t0 t1 : F[X]}
    (h : LoopInv a b N D r0 r1 s0 s1 t0 t1) (hr1 : r1 ≠ 0) (hD : D ≤ r1.natDegree) :
    LoopInv a b N D r1 (r0 - r0 / r1 * r1) s1 (s0 - r0 / r1 * s1) t1 (t0 - r0 / r1 * t1) := by
  have hmod : r0 - r0 / r1 * r1 = r0 % r1 := by
    rw [EuclideanDomain.mod_eq_sub_mul_div, mul_comm]
  have hle : r1.degree ≤ r0.degree := h.degr.le
  have hq : r0 / r1 ≠ 0 := by
    rw [Ne, Polynomial.div_eq_zero_iff hr1]
    exact not_lt.mpr hle
  have ht1 : t1 ≠ 0 := ne_zero_of_degree_gt h.degt
  -- degree of the quotient
  have hnatq : r1.natDegree + (r0 / r1).natDegree = r0.natDegree := by
    have hdeg := degree_add_div hr1 hle
    rw [degree_eq_natDegree hr1, degree_eq_natDegree hq, degree_eq_natDegree h.r0_ne] at hdeg
    exact_mod_cast hdeg
  have hrlt : r1.natDegree < r0.natDegree := natDegree_lt_natDegree hr1 h.degr
  have hmul : (r0 / r1 * t1).natDegree = (r0 / r1).natDegree + t1.natDegree :=
    natDegree_mul hq ht1
  have hlt : t1.degree < (r0 / r1 * t1).degree := degree_lt_degree (by omega)
  have hsub : (t0 - r0 / r1 * t1).degree = (r0 / r1 * t1).degree :=
    degree_sub_eq_right_of_degree_lt (h.degt.trans hlt)
  exact
    { eq0 := h.eq1
      eq1 := by linear_combination h.eq0 - (r0 / r1) * h.eq1
      r0_ne := hr1
      degr := by rw [hmod]; exact degree_mod_lt r0 hr1
      degt := by rw [hsub]; exact hlt
      sum := by
        rw [natDegree_eq_of_degree_eq hsub, hmul]
        have := h.sum
        omega
      ge := hD }

/-- Auxiliary: what the loop returns. If the invariant holds at the start, the returned
pair `(g, v)` satisfies `g = s * a + v * b` for some `s`, `v` is nonzero of degree at most
`N - D`, and `g` has degree below the threshold `D`. -/
theorem gaoLoop_spec {a b : F[X]} {N D : ℕ} (hD : 0 < D) (r0 r1 t0 t1 : F[X]) :
    (∃ s0 s1, LoopInv a b N D r0 r1 s0 s1 t0 t1) →
      ∃ s, (gaoLoop D r0 r1 t0 t1).1 = s * a + (gaoLoop D r0 r1 t0 t1).2 * b ∧
        (gaoLoop D r0 r1 t0 t1).2 ≠ 0 ∧
        (gaoLoop D r0 r1 t0 t1).2.natDegree ≤ N - D ∧
        (gaoLoop D r0 r1 t0 t1).1.natDegree < D := by
  induction' hn : r1.natDegree using Nat.strong_induction_on with n ih generalizing r0 r1 t0 t1
  rintro ⟨s0, s1, h⟩
  by_cases hc : r1 ≠ 0 ∧ D ≤ r1.natDegree
  · have hstep := h.step hc.1 hc.2
    rw [gaoLoop_of_cond hc]
    refine ih (r0 - r0 / r1 * r1).natDegree ?_ r1 (r0 - r0 / r1 * r1) t1 (t0 - r0 / r1 * t1) rfl
      ⟨s1, s0 - r0 / r1 * s1, hstep⟩
    -- the new remainder has smaller degree
    rw [← hn]
    by_cases hz : r0 - r0 / r1 * r1 = 0
    · rw [hz, natDegree_zero]
      omega
    · exact natDegree_lt_natDegree hz hstep.degr
  · rw [gaoLoop_of_not_cond hc]
    refine ⟨s1, h.eq1, ne_zero_of_degree_gt h.degt, ?_, ?_⟩
    · have h1 := h.sum
      have h2 := h.ge
      show t1.natDegree ≤ N - D
      omega
    · show r1.natDegree < D
      by_cases hr : r1 = 0
      · rw [hr, natDegree_zero]
        exact hD
      · exact lt_of_not_ge fun hge => hc ⟨hr, hge⟩

/-- **Gao's decoder finds the polynomial.** `p` has fewer than `k` coefficients, and the
received values on `K` are correct except possibly on `E`. If `k + 2 * |E| ≤ |K|`, the
decoder returns `p`. -/
theorem gaoDecode_eq_some {pts : ι → F} {K : Finset ι} (hinj : Set.InjOn pts K) {y : ι → F}
    {k : ℕ} (hk : 0 < k) {p : F[X]} (hp : p.degree < k) {E : Finset ι}
    (hE : ∀ i ∈ K, i ∉ E → y i = p.eval (pts i)) (hbound : k + 2 * E.card ≤ K.card) :
    gaoDecode pts K y k = some p := by
  classical
  have hg0ne : Lagrange.nodal K pts ≠ 0 := Lagrange.nodal_ne_zero
  have hg0deg : (Lagrange.nodal K pts).natDegree = K.card := Lagrange.natDegree_nodal
  have hDpos : 0 < (K.card + k) / 2 := by omega
  have hDN : (K.card + k) / 2 ≤ K.card := by omega
  -- The loop starts in a state that satisfies the invariant.
  have hinit : LoopInv (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) K.card
      ((K.card + k) / 2) (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) 1 0 0 1 :=
    { eq0 := by ring
      eq1 := by ring
      r0_ne := hg0ne
      degr := by
        rw [Lagrange.degree_nodal]
        exact Lagrange.degree_interpolate_lt y hinj
      degt := by rw [degree_zero, degree_one]; exact WithBot.bot_lt_coe 0
      sum := by rw [natDegree_one, hg0deg, zero_add]
      ge := by rw [hg0deg]; exact hDN }
  obtain ⟨s, hgs, hv, hvdeg, hgdeg⟩ :=
    gaoLoop_spec hDpos (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) 0 1
      ⟨1, 0, hinit⟩
  generalize gaoLoop_out : gaoLoop ((K.card + k) / 2) (Lagrange.nodal K pts)
    (Lagrange.interpolate K pts y) 0 1 = out at hgs hv hvdeg hgdeg
  -- The error locator: the product of `(X - pts i)` over the positions that are wrong.
  have hsub : (K.filter fun i => y i ≠ p.eval (pts i)) ⊆ E := by
    intro i hi
    rw [Finset.mem_filter] at hi
    by_contra hiE
    exact hi.2 (hE i hi.1 hiE)
  have he : (K.filter fun i => y i ≠ p.eval (pts i)).card ≤ E.card := Finset.card_le_card hsub
  have hΛne : Lagrange.nodal (K.filter fun i => y i ≠ p.eval (pts i)) pts ≠ 0 :=
    Lagrange.nodal_ne_zero
  have hΛdeg : (Lagrange.nodal (K.filter fun i => y i ≠ p.eval (pts i)) pts).natDegree
      = (K.filter fun i => y i ≠ p.eval (pts i)).card := Lagrange.natDegree_nodal
  generalize hΛ : Lagrange.nodal (K.filter fun i => y i ≠ p.eval (pts i)) pts = Λ
    at hΛne hΛdeg
  -- `Λ * (g1 - p)` vanishes at every received point, so `g0` divides it.
  have hdvd : Lagrange.nodal K pts ∣ Λ * (Lagrange.interpolate K pts y - p) := by
    rw [← EuclideanDomain.mod_eq_zero]
    refine eq_zero_of_degree_lt_of_eval_index_eq_zero K hinj ?_ fun i hi => ?_
    · have hlt := degree_mod_lt (Λ * (Lagrange.interpolate K pts y - p)) hg0ne
      rwa [Lagrange.degree_nodal] at hlt
    · rw [EuclideanDomain.mod_eq_sub_mul_div, eval_sub, eval_mul, eval_mul,
        Lagrange.eval_nodal_at_node hi, zero_mul, sub_zero, eval_sub,
        Lagrange.eval_interpolate_at_node y hinj hi]
      by_cases hyi : y i = p.eval (pts i)
      · rw [hyi, sub_self, mul_zero]
      · rw [← hΛ, Lagrange.eval_nodal_at_node (Finset.mem_filter.mpr ⟨hi, hyi⟩), zero_mul]
  obtain ⟨w, hw⟩ := hdvd
  -- Eliminating `g1` between the loop output and the error-locator relation.
  have hR : Λ * out.1 - out.2 * (Λ * p) = (Λ * s + out.2 * w) * Lagrange.nodal K pts := by
    rw [hgs]
    linear_combination out.2 * hw
  have hpdeg : p.natDegree < k := by
    rcases eq_or_ne p 0 with rfl | hp0
    · rw [natDegree_zero]; exact hk
    · exact (natDegree_lt_iff_degree_lt hp0).2 hp
  -- The left side has degree below `|K|`, so the multiplier of `g0` must be zero.
  have hRdeg : (Λ * out.1 - out.2 * (Λ * p)).natDegree < K.card := by
    refine lt_of_le_of_lt (natDegree_sub_le _ _) (max_lt ?_ ?_)
    · have h1 : (Λ * out.1).natDegree ≤ Λ.natDegree + out.1.natDegree := natDegree_mul_le
      omega
    · have h1 : (out.2 * (Λ * p)).natDegree ≤ out.2.natDegree + (Λ * p).natDegree :=
        natDegree_mul_le
      have h2 : (Λ * p).natDegree ≤ Λ.natDegree + p.natDegree := natDegree_mul_le
      omega
  have hzero : Λ * s + out.2 * w = 0 := by
    by_contra hne
    have hge : K.card ≤ ((Λ * s + out.2 * w) * Lagrange.nodal K pts).natDegree := by
      rw [natDegree_mul hne hg0ne, hg0deg]
      omega
    rw [← hR] at hge
    omega
  have hgv : out.1 = out.2 * p := by
    rw [hzero, zero_mul, sub_eq_zero] at hR
    have hmul : Λ * (out.1 - out.2 * p) = 0 := by linear_combination hR
    rcases mul_eq_zero.mp hmul with h | h
    · exact absurd h hΛne
    · exact sub_eq_zero.mp h
  -- So the final division is exact and gives `p`.
  have hdiv : out.1 / out.2 = p := by rw [hgv]; exact mul_div_cancel_left₀ p hv
  have hmodz : out.1 % out.2 = 0 := EuclideanDomain.mod_eq_zero.mpr ⟨p, hgv⟩
  show (if (gaoLoop ((K.card + k) / 2) (Lagrange.nodal K pts)
      (Lagrange.interpolate K pts y) 0 1).1 % (gaoLoop ((K.card + k) / 2)
      (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) 0 1).2 = 0 ∧
      ((gaoLoop ((K.card + k) / 2) (Lagrange.nodal K pts)
      (Lagrange.interpolate K pts y) 0 1).1 / (gaoLoop ((K.card + k) / 2)
      (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) 0 1).2).natDegree < k
    then some ((gaoLoop ((K.card + k) / 2) (Lagrange.nodal K pts)
      (Lagrange.interpolate K pts y) 0 1).1 / (gaoLoop ((K.card + k) / 2)
      (Lagrange.nodal K pts) (Lagrange.interpolate K pts y) 0 1).2) else none) = some p
  rw [gaoLoop_out, ite_eq_left ⟨hmodz, by rw [hdiv]; exact hpdeg⟩, hdiv]

/-! ## One round of online error correction -/

/-- **Round `r` of online error correction succeeds.** `d + t + 1 + r` values have been
received, with `r ≤ t`, and at most `r` of them are wrong. Then the decoder returns `p`,
and `p` matches at least `d + t + 1` of the received values, so the round accepts it. -/
theorem oec_round_complete {pts : ι → F} {A : Finset ι} (hinj : Set.InjOn pts A) {d t r : ℕ}
    {y : ι → F} {p : F[X]} (hp : p.natDegree ≤ d) (hr : r ≤ t) (hA : A.card = d + t + 1 + r)
    {E : Finset ι} (hE : E.card ≤ r) (hhonest : ∀ i ∈ A, i ∉ E → y i = p.eval (pts i)) :
    gaoDecode pts A y (d + 1) = some p ∧
      ∃ G ⊆ A, d + t + 1 ≤ G.card ∧ ∀ i ∈ G, p.eval (pts i) = y i := by
  classical
  refine ⟨gaoDecode_eq_some hinj (Nat.succ_pos d) ?_ hhonest ?_, A \ E, Finset.sdiff_subset,
    ?_, fun i hi => ?_⟩
  · exact lt_of_le_of_lt (degree_le_of_natDegree_le hp) (by exact_mod_cast Nat.lt_succ_self d)
  · omega
  · have h1 : A.card - E.card ≤ (A \ E).card := Finset.le_card_sdiff _ _
    omega
  · rw [Finset.mem_sdiff] at hi
    exact (hhonest i hi.1 hi.2).symm

end Hbmpc.ReedSolomon
