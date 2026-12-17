module
public import Hbmpc.Code.Spec.CheckShares
public import Hbmpc.Code.Spec.RobustInterpolateFnt
public import Hbmpc.Code.Spec.OecDecode
public import Hbmpc.Math.ReedSolomon
@[expose] public section

/-!
# `recover_secret` is sound

This is the connection theorem for `kernel::recover_secret`, the function behind
`RobustShare::recover_secret`.

Setting: the evaluation points are distinct; `p` is the polynomial that was shared; the shares
at the positions outside `B` are correct and carry a degree at least that of `p`; and `B` has
at most `t` elements. Nothing is assumed about the values of the shares in `B`, about `order`,
or about the value of `g0`: only that fetching it (`domain_vanishing`, from the cache) returns
(`hvan`).

One assumption does reach the shares in `B`: every share's degree field must be small enough
that `degree + t + 1` fits in a `usize` (`hdeg`). Without it the theorem is false: a single
share claiming degree `usize::MAX` makes `check_shares` overflow (a debug build panics; a
release build wraps and then reads past the end of `ids`). The callers inside the crate meet it
by construction, because they build the shares with the protocol degree or reject a share whose
degree is not the protocol degree. Only the C binding `robust_share_recover_secret` passes
degree fields, `n` and `t` chosen by its caller.

Claim: the function always returns, and if it returns `Ok (coeffs, secret)` then `coeffs` lists
the coefficients of `p` and `secret = p(0)`. The claim fixes the polynomial, not the length of
the vector: arkworks returns `natDegree p + 1` entries (none when `p = 0`), and a caller that
needs `degree + 1` entries pads with zeros.

The theorem is about the Lean model, in which an integer overflow is a failure. Under its
hypotheses no overflow happens, so it holds for debug and release builds alike.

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

/-! ## The mathematics -/

/-- A sequence of naturals that increases strictly over the positions below `len` takes
distinct values there. -/
theorem recover_secret_injOn (f : ℕ → ℕ) (len : ℕ)
    (hmono : ∀ i j, i < j → j < len → f i < f j) :
    Set.InjOn f (Finset.range len : Set ℕ) := by
  intro i hi j hj hij
  simp only [Finset.coe_range, Set.mem_Iio] at hi hj
  rcases Nat.lt_trichotomy i j with h | h | h
  · exact absurd hij (Nat.ne_of_lt (hmono i j h hj))
  · exact h
  · exact absurd hij.symm (Nat.ne_of_lt (hmono j i h hi))

/-- Pigeonhole: a strictly increasing sequence of `len` naturals below `n` has `len ≤ n`. -/
theorem recover_secret_len_le (f : ℕ → ℕ) (len n : ℕ)
    (hmono : ∀ i j, i < j → j < len → f i < f j) (hrange : ∀ j < len, f j < n) : len ≤ n := by
  have hmaps : Set.MapsTo f (Finset.range len : Set ℕ) (Finset.range n : Set ℕ) := by
    intro j hj
    simp only [Finset.coe_range, Set.mem_Iio] at hj ⊢
    exact hrange j hj
  have h := Finset.card_le_card_of_injOn f hmaps (recover_secret_injOn f len hmono)
  rwa [Finset.card_range, Finset.card_range] at h

/-- Entry `j` of a list built by mapping `g` over `0, 1, ..., n - 1` is `g j`. -/
theorem recover_secret_getElem!_map_range {α : Type} [Inhabited α] (g : ℕ → α) (n j : ℕ)
    (hj : j < n) : ((List.range n).map g)[j]! = g j := by
  have hlt : j < ((List.range n).map g).length := by
    rw [List.length_map, List.length_range]
    exact hj
  rw [getElem!_pos ((List.range n).map g) j hlt]
  simp only [List.getElem_map, List.getElem_range]

/-- The mathematics of `recover_secret`. The shares are read in the order given by `order`,
which lists positions by strictly increasing identifier: `sids` and `svals` are the identifiers
and the values in that order. A polynomial of degree at most `degree` on which at least
`degree + t + 1` of the reordered shares lie is the polynomial that was shared. -/
theorem recover_secret_math (pts : List F) (ids : List Std.Usize) (vals : List F)
    (order sids : List Std.Usize) (svals : List F) (len degree t : ℕ)
    (hpts : pts.Nodup)
    (hordrange : ∀ j < len, (order[j]!).val < len)
    (hmono : ∀ i j, i < j → j < len →
      (ids[(order[i]!).val]!).val < (ids[(order[j]!).val]!).val)
    (hidrange : ∀ j < len, (ids[j]!).val < pts.length)
    (hsids : ∀ j < len, sids[j]! = ids[(order[j]!).val]!)
    (hsvals : ∀ j < len, svals[j]! = vals[(order[j]!).val]!)
    (p : F[X]) (hp : p.natDegree ≤ degree)
    (B : Finset ℕ) (hB : B.card ≤ t)
    (hhonest : ∀ j < len, j ∉ B → vals[j]! = p.eval (pts[(ids[j]!).val]!))
    (Q : F[X]) (hQ : Q.natDegree ≤ degree)
    (hcount : degree + t + 1 ≤ matchCount Q pts sids svals len) :
    Q = p := by
  -- sorted position `j` holds the share of position `order[j]`; distinct sorted positions hold
  -- distinct identifiers
  have hinj := recover_secret_injOn (fun j => (ids[(order[j]!).val]!).val) len hmono
  refine Hbmpc.ReedSolomon.accept_sound
    (pts := fun j => pts[(sids[j]!).val]!) (A := Finset.range len)
    (y := fun j => svals[j]!) (d := degree) (t := t) (p := p) (P := Q)
    (B := (Finset.range len).filter fun j => (order[j]!).val ∈ B)
    (G := (Finset.range len).filter fun j => Q.eval (pts[(sids[j]!).val]!) = svals[j]!)
    ?_ hp hQ ?_ ?_ (Finset.filter_subset _ _) hcount ?_
  · -- the evaluation points of the sorted shares are distinct
    intro i hi j hj hij
    have hi' : i < len := Finset.mem_range.mp (Finset.mem_coe.mp hi)
    have hj' : j < len := Finset.mem_range.mp (Finset.mem_coe.mp hj)
    apply hinj hi hj
    have hri := hidrange _ (hordrange i hi')
    have hrj := hidrange _ (hordrange j hj')
    simp only [hsids i hi', hsids j hj'] at hij
    rw [getElem!_pos pts _ hri, getElem!_pos pts _ hrj] at hij
    exact hpts.eq_of_getElem_eq hri hrj hij
  · -- at most `t` of the sorted shares are wrong
    refine le_trans (Finset.card_le_card_of_injOn (fun j => (order[j]!).val) ?_ ?_) hB
    · intro j hj
      exact Finset.mem_coe.mpr (Finset.mem_filter.mp (Finset.mem_coe.mp hj)).2
    · intro i hi j hj hij
      have hi' := (Finset.mem_filter.mp (Finset.mem_coe.mp hi)).1
      have hj' := (Finset.mem_filter.mp (Finset.mem_coe.mp hj)).1
      exact hinj (Finset.mem_coe.mpr hi') (Finset.mem_coe.mpr hj')
        (congrArg (fun k => (ids[k]!).val) hij)
  · -- the other sorted shares are correct
    intro j hj hjB
    have hj' : j < len := Finset.mem_range.mp hj
    have hnB : (order[j]!).val ∉ B := fun h => hjB (Finset.mem_filter.mpr ⟨hj, h⟩)
    rw [hsvals j hj', hsids j hj']
    exact hhonest _ (hordrange j hj') hnB
  · -- the shares counted by `matchCount` lie on `Q`
    intro j hj
    exact (Finset.mem_filter.mp hj).2

/-! ## The loop -/

/-- The loop of `recover_secret` lists the identifiers and the values of the shares in the
order given by `order`. -/
theorem recover_secret_loop_spec (ids : Slice Std.Usize) (vals : Slice F)
    (order : Slice Std.Usize) (len : Std.Usize)
    (sorted_ids : alloc.vec.Vec Std.Usize) (sorted_vals : alloc.vec.Vec F) (j : Std.Usize)
    (hlen : len.val = ids.length) (hvals : vals.length = ids.length)
    (horder : order.length = ids.length)
    (hrange : ∀ j < ids.length, (order.val[j]!).val < ids.length)
    (hj : j.val ≤ len.val)
    (hsi : sorted_ids.val = (List.range j.val).map fun s => ids.val[(order.val[s]!).val]!)
    (hsv : sorted_vals.val = (List.range j.val).map fun s => vals.val[(order.val[s]!).val]!) :
    kernel.recover_secret_loop ids vals order len sorted_ids sorted_vals j ⦃ r =>
      r.1.val = (List.range len.val).map (fun s => ids.val[(order.val[s]!).val]!) ∧
      r.2.val = (List.range len.val).map (fun s => vals.val[(order.val[s]!).val]!) ⦄ := by
  unfold kernel.recover_secret_loop
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec Std.Usize × alloc.vec.Vec F × Std.Usize) =>
      len.val - p.2.2.val)
    (inv := fun p => p.2.2.val ≤ len.val ∧
      p.1.val = (List.range p.2.2.val).map (fun s => ids.val[(order.val[s]!).val]!) ∧
      p.2.1.val = (List.range p.2.2.val).map (fun s => vals.val[(order.val[s]!).val]!))
  · rintro ⟨sorted_ids, sorted_vals, j⟩ ⟨hj, hsi, hsv⟩
    simp only at hj hsi hsv ⊢
    unfold kernel.recover_secret_loop.body
    simp only [step_simps]
    spec_split
    · -- `j < len`: the share at position `order[j]` is appended
      have hjlt : j.val < order.val.length := by scalar_tac
      let* ⟨ i, i_post ⟩ ← Slice.index_usize_spec
      have hi : i.val < ids.val.length := by
        have h := hrange j.val (by scalar_tac)
        rw [getElem!_pos order.val j.val hjlt, ← i_post] at h
        exact h
      have hi' : i.val < vals.val.length := by scalar_tac
      let* ⟨ i1, i1_post ⟩ ← Slice.index_usize_spec
      have hlen_ids : sorted_ids.val.length = j.val := by
        rw [hsi, List.length_map, List.length_range]
      let* ⟨ sorted_ids1, sorted_ids1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ t, t_post ⟩ ← Slice.index_usize_spec
      have hlen_vals : sorted_vals.val.length = j.val := by
        rw [hsv, List.length_map, List.length_range]
      let* ⟨ sorted_vals1, sorted_vals1_post ⟩ ← alloc.vec.Vec.push_spec
      let* ⟨ j1, j1_post ⟩ ← Usize.add_spec
      have hi1 : ids.val[(order.val[j.val]!).val]! = i1 := by
        rw [getElem!_pos order.val j.val hjlt, ← i_post, getElem!_pos ids.val i.val hi,
          ← i1_post]
      have ht : vals.val[(order.val[j.val]!).val]! = t := by
        rw [getElem!_pos order.val j.val hjlt, ← i_post, getElem!_pos vals.val i.val hi',
          ← t_post]
      split_conjs
      · scalar_tac
      · rw [sorted_ids1_post, j1_post, List.range_succ, List.map_append, hsi]
        simp only [List.map_cons, List.map_nil, hi1]
      · rw [sorted_vals1_post, j1_post, List.range_succ, List.map_append, hsv]
        simp only [List.map_cons, List.map_nil, ht]
      · scalar_tac
    · -- `j = len`: every share has been read
      simp only [step_simps]
      have hjn : j.val = len.val := by scalar_tac
      rw [hsi, hsv, hjn]
      exact ⟨rfl, rfl⟩
  · exact ⟨hj, hsi, hsv⟩

/-! ## The connection theorem -/

/-- **`recover_secret` is sound.** With at most `t` wrong shares, whatever `recover_secret`
accepts is the polynomial that was shared. -/
theorem recover_secret_sound (ids degrees : Slice Std.Usize) (vals : Slice F)
    (order : Slice Std.Usize) (pts : Slice F) (t : Std.Usize)
    (hpts : pts.val.Nodup) (hsize : SizeOk pts.length)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max)
    (hdeg : ∀ d ∈ degrees.val, d.val + t.val + 1 ≤ Std.Usize.max)
    (hvan : pi.domain_vanishing (Slice.len pts) ⦃ _ => True ⦄)
    (p : F[X]) (B : Finset ℕ) (hB : B.card ≤ t.val)
    (hp : ∀ j < ids.length, j ∉ B → p.natDegree ≤ (degrees.val[j]!).val)
    (hhonest : ∀ j < ids.length, j ∉ B →
      vals.val[j]! = p.eval (pts.val[(ids.val[j]!).val]!)) :
    kernel.recover_secret fi pi ids degrees vals order pts t ⦃ r =>
      ∀ coeffs secret, r = core.result.Result.Ok (coeffs, secret) →
        ofCoeffs coeffs.val = p ∧ secret = p.eval 0 ⦄ := by
  unfold kernel.recover_secret
  simp only [step_simps]
  spec_split as hcond
  · -- `vals` and `ids` have different lengths: `Malformed` is returned
    simp
  · have hvl : vals.length = ids.length := by scalar_tac
    step with check_shares_spec as ⟨r, hr⟩
    rcases r with degree | e
    · -- the checks passed
      obtain ⟨hdl, hol, hn, hne, hall, hordrange, hmono, hidrange, henough⟩ := hr degree rfl
      simp only [Slice.len_val] at hn hidrange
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
          pts.length hmono (fun j hj => hidrange _ (hordrange j hj))
      -- no overflow: `degree + 2t + 1 ≤ 2n`
      have hsize2 : 2 * pts.length ≤ Std.Usize.max := Nat.le_trans (Nat.le_add_left _ _) hsize
      have hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max := by scalar_tac
      -- all the shares carry the degree `degree`, and more than `t ≥ |B|` shares were given,
      -- so some share outside `B` carries it too: `p` has degree at most `degree`
      have hpdeg : p.natDegree ≤ degree.val := by
        obtain ⟨j0, hj0, hj0B⟩ := Finset.exists_mem_notMem_of_card_lt_card
          (s := B) (t := Finset.range ids.length) (by rw [Finset.card_range]; omega)
        rw [Finset.mem_range] at hj0
        have h := hp j0 hj0 hj0B
        have hj0' : j0 < degrees.val.length := by scalar_tac
        have hmem : degrees.val[j0]! ∈ degrees.val := by
          rw [getElem!_pos degrees.val j0 hj0']; exact List.getElem_mem hj0'
        rw [hall (degrees.val[j0]!) hmem] at h
        exact h
      -- a polynomial accepted on the sorted shares is `p`
      have hfinish : ∀ Q : F[X], Q.natDegree ≤ degree.val →
          degree.val + t.val + 1 ≤ matchCount Q pts.val sorted_ids.val sorted_vals.val ids.length →
          Q = p := fun Q hQ hc =>
        recover_secret_math pts.val ids.val vals.val order.val sorted_ids.val sorted_vals.val
          ids.length degree.val t.val hpts hordrange hmono hidrange hsids hsvals p hpdeg B hB
          hhonest Q hQ hc
      have hrange_s : ∀ j < ids.length, (sorted_ids.val[j]!).val < pts.length := fun j hj => by
        rw [hsids j hj]; exact hidrange _ (hordrange j hj)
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
      have hdeg_s : degree.val < s.length := by omega
      have hvals_s : s.length ≤ s1.length := by omega
      have hrange_s' : ∀ j < s.length, (s.val[j]!).val < pts.length := by
        intro j hj
        rw [hs, getElem!_pos _ j (by simp; omega), List.getElem_take,
          ← getElem!_pos sorted_ids.val j (by omega)]
        exact hrange_s j (by omega)
      have hsum_s : degree.val + t.val + 1 ≤ Std.Usize.max := by omega
      have hfit_s : degree.val + 1 < Std.Usize.max := by omega
      -- a count over the first `needed` sorted shares bounds the count over all of them
      have hcount_s : ∀ Q : F[X], matchCount Q pts.val s.val s1.val s.length ≤
          matchCount Q pts.val sorted_ids.val sorted_vals.val ids.length := by
        intro Q
        rw [hs, hs1, hslen, matchCount_take _ _ _ _ _ (by omega) (by omega)]
        exact matchCount_mono _ _ _ _ (by omega)
      step with robust_interpolate_fnt_spec as ⟨r1, hr1⟩
      rcases r1 with poly | e
      · -- the optimistic attempt accepted `poly`
        obtain ⟨hdeg, hcount⟩ := hr1 poly rfl
        have hpolyfit : (L.toPoly poly).natDegree < Std.Usize.max := by omega
        have hQ := hfinish _ hdeg (hcount.trans (hcount_s _))
        simp only
        step as ⟨v, hv⟩
        step as ⟨t1, ht1⟩
        step as ⟨t2, ht2⟩
        intro coeffs secret h
        cases h
        exact ⟨by rw [hv, hQ], by rw [ht2, ht1, hQ]⟩
      · -- Step 2: online error correction on all the sorted shares
        have hderef_ids : (alloc.vec.Vec.deref sorted_ids).val = sorted_ids.val := by
          simp only [alloc.vec.Vec.deref, Slice.from_val]
        have hderef_vals : (alloc.vec.Vec.deref sorted_vals).val = sorted_vals.val := by
          simp only [alloc.vec.Vec.deref, Slice.from_val]
        have hlen_s : (alloc.vec.Vec.deref sorted_ids).length = ids.length := by
          simp only [Slice.length, hderef_ids, hlen_ids]
        have hdec := oec_decode_spec (fi := fi) (pi := pi) pts (alloc.vec.Vec.deref sorted_ids)
          (alloc.vec.Vec.deref sorted_vals) degree t
          (by simp only [Slice.length, hderef_ids, hderef_vals, hlen_ids, hlen_vals])
          (by
            intro j hj
            rw [hlen_s] at hj
            rw [hderef_ids]
            exact hrange_s j hj)
          hsize2 hsum hvan
        simp only
        step with hdec as ⟨r2, hr2⟩
        rcases r2 with poly | e1
        · obtain ⟨hdeg, hcount⟩ := hr2 poly rfl
          rw [hderef_ids, hderef_vals, hlen_s] at hcount
          have hpolyfit : (L.toPoly poly).natDegree < Std.Usize.max := by omega
          have hQ := hfinish _ hdeg hcount
          simp only
          step as ⟨v, hv⟩
          step as ⟨t1, ht1⟩
          step as ⟨t2, ht2⟩
          intro coeffs secret h
          cases h
          exact ⟨by rw [hv, hQ], by rw [ht2, ht1, hQ]⟩
        · simp
    · -- the checks failed: the error is passed on
      simp

end Hbmpc.Code
