module
public import Hbmpc.Code.Complete.CheckBatch
public import Hbmpc.Code.Complete.RecoverSecret
public import Hbmpc.Code.Spec.BatchRecover
@[expose] public section

/-!
# `batch_recover_secret` is complete

This is the completeness half of the connection theorem for `kernel::batch_recover_secret`, the
decoder of batch reconstruction. Together with `batch_recover_secret_sound` it says that the
decoder returns exactly the shared polynomials whenever there are enough senders.

Setting: `n = pts.len() ≥ 3t + 1` distinct evaluation points; well-formed input (every sender
sent the same positive number `batch_len` of values, sender ids below `n` that `order` lists in
strictly increasing order); `ps c` the polynomial shared for chunk `c`, of degree at most
`degree`; the senders outside `B` correct for every chunk, with `|B| ≤ t`; and at least
`degree + t + 1 + |B|` senders.

Claim: the function returns `Ok`, with one result per chunk, each the `degree + 1`
coefficients of `ps c`. Error correction fetches `g0` through `domain_vanishing`, which must
return the product of `X - x` over all `n` points (`hg0`).

Source of the claim: as for `recover_secret_complete`, the Perfect-Open Lemma (section 2,
degree-`t` robustness, AL17 Thm 5.1) and the step 5 theorems, applied chunk by chunk.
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

/-! ## Loop 6: one chunk at a time -/

/-- Loop 6 of `batch_recover_secret` on well-formed input. A chunk that fails the verification
goes to `recover_secret`, which returns at most `degree + 1` coefficients (no trailing zero, and
degree at most `degree`; hypothesis `hfall`), so the width error never happens and no chunk
fails: the loop goes through every chunk. Here `B` is a set of positions in the sorted order. -/
theorem batch_complete_loop6 (evals : Slice (Std.Usize × alloc.vec.Vec F))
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
    (hpts : pts.val.Nodup)
    (hdistinct : ∀ i < sorted_ids.length, ∀ j < sorted_ids.length, i ≠ j →
      (sorted_ids.val[i]!).val ≠ (sorted_ids.val[j]!).val)
    (hp : ∀ c, (ps c).natDegree ≤ degree.val)
    (B : Finset ℕ) (hBt : B.card ≤ t.val)
    (hBenough : degree.val + t.val + 1 + B.card ≤ len.val)
    (hhonest : ∀ c < batch_len.val, ∀ j < len.val, j ∉ B →
      batch_recover_secret_value evals order c j =
        (ps c).eval (pts.val[(sorted_ids.val[j]!).val]!))
    (hfall : ∀ c < batch_len.val, ∀ (degs : Slice Std.Usize) (chunk : Slice F)
      (ident : Slice Std.Usize),
      chunk.val = (List.range len.val).map (fun s => batch_recover_secret_value evals order c s) →
      degs.length = len.val → (∀ d ∈ degs.val, d = degree) →
      ident.length = len.val → (∀ k < len.val, (ident.val[k]!).val = k) →
      kernel.recover_secret fi pi (alloc.vec.Vec.deref sorted_ids) degs chunk ident pts t
        ⦃ r => ∃ coeffs secret, r = core.result.Result.Ok (coeffs, secret) ∧
            coeffs.val.getLast? ≠ some 0 ∧ (ofCoeffs coeffs.val).natDegree ≤ degree.val ⦄)
    (hc : c.val ≤ batch_len.val)
    (hff : failed = false) (hres : results.length = c.val) :
    kernel.batch_recover_secret_loop6 fi pi evals order pts degree t batch_len len
      sorted_ids needed m verify_matrix basis_matrix results failed error c ⦃ r =>
      r.2.1 = false ∧ r.1.length = batch_len.val ⦄ := by
  unfold kernel.batch_recover_secret_loop6
  apply loop.spec_decr_nat
    (measure := fun (p : alloc.vec.Vec (alloc.vec.Vec F) × Bool × kernel.KernelError ×
      Std.Usize) => batch_len.val - p.2.2.2.val)
    (inv := fun p => p.2.2.2.val ≤ batch_len.val ∧ p.2.1 = false ∧ p.1.length = p.2.2.2.val)
  · rintro ⟨results, failed, error, c⟩ ⟨hc, hff, hres⟩
    simp only at hc hff hres ⊢
    unfold kernel.batch_recover_secret_loop6.body
    simp only [step_simps]
    spec_split
    · -- `c < batch_len`
      spec_split as hfailed
      · -- `failed` is never set
        exfalso
        rw [hff] at hfailed
        exact Bool.noConfusion hfailed
      · -- chunk `c`
        subst hff
        have hres_len := hres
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
        · -- the candidate passed the verification: its coefficients are pushed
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
          have hlen1 : results1.length = c1.val := by
            simp only [alloc.vec.Vec.length, results1_post, List.length_append,
              List.length_singleton]
            scalar_tac
          split_conjs <;> first | rfl | exact hlen1 | scalar_tac
        · -- the candidate failed the verification: `recover_secret` on this chunk alone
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
          step with hfall c.val hclt _ _ _ hd_cv hd_dl hd_dd hd_il hd_ik
            as ⟨ r, decoded, secret, hr, hlast, hdeg ⟩
          have hc1 : c.val + (1#usize).val ≤ Std.Usize.max := by scalar_tac
          subst hr
          · -- `recover_secret` returned a polynomial of degree at most `degree`
            have hdl : decoded.val.length ≤ m.val := by
              have h := length_le_natDegree_ofCoeffs decoded.val hlast
              omega
            simp only [step_simps]
            split
            · -- more than `m` coefficients: impossible
              exfalso
              scalar_tac
            · -- at most `m` coefficients: they are padded with zeros and pushed
              step with batch_recover_secret_loop6_loop3_spec (fi := fi) m decoded
                (alloc.vec.Vec.new F) 0#usize (by scalar_tac) (by simp) (by simp)
                as ⟨ coeffs1, coeffs1_len, coeffs1_post ⟩
              have hpush : results.val.length < Std.Usize.max := by scalar_tac
              step with alloc.vec.Vec.push_spec results coeffs1 hpush
                as ⟨ results1, results1_post ⟩
              let* ⟨ c1, c1_post ⟩ ← Usize.add_spec
              have hlen1 : results1.length = c1.val := by
                simp only [alloc.vec.Vec.length, results1_post, List.length_append,
                  List.length_singleton]
                scalar_tac
              split_conjs <;> first | rfl | exact hlen1 | scalar_tac
    · -- `c = batch_len`: the loop stops
      simp only [step_simps]
      have hcb : c.val = batch_len.val := by scalar_tac
      exact ⟨hff, by rw [← hcb]; exact hres⟩
  · exact ⟨hc, hff, hres⟩

/-! ## The function returns `Ok` -/

/-- On well-formed input with enough senders, `batch_recover_secret` returns `Ok`. -/
theorem batch_complete_ok (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (pts : Slice F) (degree t : Std.Usize)
    (hpts : pts.val.Nodup) (hsize : SizeOk pts.length)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max) (hn : 3 * t.val + 1 ≤ pts.length)
    (hordlen : order.length = evals.length)
    (hord : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hsorted : ∀ i j, i < j → j < evals.length →
      ((evals.val[(order.val[i]!).val]!).1).val < ((evals.val[(order.val[j]!).val]!).1).val)
    (hrange : ∀ j < evals.length, ((evals.val[j]!).1).val < pts.length)
    (batch_len : ℕ) (hbl : 0 < batch_len)
    (hwidth : ∀ j < evals.length, (evals.val[j]!).2.length = batch_len)
    (hg0 : pi.domain_vanishing (Slice.len pts) ⦃ g0 => L.toPoly g0 = nodal pts.val ⦄)
    (ps : ℕ → F[X]) (hp : ∀ c, (ps c).natDegree ≤ degree.val)
    (B : Finset ℕ) (hBt : B.card ≤ t.val)
    (henough : degree.val + t.val + 1 + B.card ≤ evals.length)
    (hhonest : ∀ j < evals.length, j ∉ B → ∀ c < batch_len,
      (evals.val[j]!).2.val[c]! = (ps c).eval (pts.val[((evals.val[j]!).1).val]!)) :
    kernel.batch_recover_secret fi pi evals order pts degree t ⦃ r =>
      ∃ results, r = core.result.Result.Ok results ⦄ := by
  unfold kernel.batch_recover_secret
  -- the input checks pass
  have hn' : 3 * t.val + 1 ≤ (Slice.len pts).val := by rw [Slice.len_val]; exact hn
  have hrange' : ∀ j < evals.length, ((evals.val[j]!).1).val < (Slice.len pts).val := by
    rw [Slice.len_val]; exact hrange
  have henough' : degree.val + t.val + 1 ≤ evals.length := by omega
  step with check_batch_complete (fi := fi) evals order (Slice.len pts) degree t batch_len ht hn'
    hordlen hbl hwidth hord hsorted hrange' henough' as ⟨ r, bl, hr, hbl_val ⟩
  subst hr
  let* ⟨ cf, hcf ⟩ ← core.result.Result.Insts.CoreOpsTry.branch.step_spec
  subst hcf
  simp only
  -- sizes, as in the proof of soundness
  have hpos : 0 < evals.length := by omega
  have hwidth' : ∀ j < evals.length, (evals.val[j]!).2.length = bl.val := by
    intro j hj
    rw [hwidth j hj, hbl_val]
  have hlen_le : evals.length ≤ pts.length :=
    batch_recover_secret_len_le (fun s => ((evals.val[(order.val[s]!).val]!).1).val)
      evals.length pts.length hsorted (fun j hj => hrange _ (hord j hj))
  unfold SizeOk at hsize
  have hsize2 : 2 * pts.length ≤ Std.Usize.max := by omega
  have hsum : degree.val + 2 * t.val + 1 ≤ Std.Usize.max := by omega
  have hptsfit : pts.length < Std.Usize.max := by omega
  -- the sender ids in sorted order
  step with batch_recover_secret_loop0_spec evals order (Slice.len evals)
    (alloc.vec.Vec.new Std.Usize) 0#usize (Slice.len_val evals) hordlen hord
    (by scalar_tac) (by simp) as ⟨ sorted_ids, hids ⟩
  rw [Slice.len_val] at hids
  have hids_len : sorted_ids.val.length = evals.val.length := by rw [hids]; simp
  have hsid_len : sorted_ids.length = evals.length := hids_len
  have hids_get : ∀ j < evals.length,
      sorted_ids.val[j]! = (evals.val[(order.val[j]!).val]!).1 := by
    intro j hj
    rw [hids, List.getElem!_map_eq _ _ _ (by rw [List.length_range]; exact hj),
      List.getElem!_range_of_lt _ _ hj]
  have hsid_range : ∀ j < sorted_ids.length, (sorted_ids.val[j]!).val < pts.length := by
    intro j hj
    have hj' : j < evals.length := lt_of_lt_of_eq hj hids_len
    rw [hids_get j hj']
    exact hrange _ (hord j hj')
  have hsid_mono : ∀ i j, i < j → j < evals.length →
      (sorted_ids.val[i]!).val < (sorted_ids.val[j]!).val := by
    intro i j hij hj
    rw [hids_get i (by omega), hids_get j hj]
    exact hsorted i j hij hj
  have hsid_distinct : ∀ i < sorted_ids.length, ∀ j < sorted_ids.length, i ≠ j →
      (sorted_ids.val[i]!).val ≠ (sorted_ids.val[j]!).val := by
    intro i hi j hj hij
    have hi' : i < evals.length := lt_of_lt_of_eq hi hids_len
    have hj' : j < evals.length := lt_of_lt_of_eq hj hids_len
    rcases Nat.lt_or_gt_of_ne hij with h | h
    · exact Nat.ne_of_lt (hsid_mono i j h hj')
    · exact Nat.ne_of_gt (hsid_mono j i h hi')
  let* ⟨ i1, i1_post ⟩ ← Usize.add_spec
  let* ⟨ needed, needed_post ⟩ ← Usize.add_spec
  let* ⟨ m, m_post ⟩ ← Usize.add_spec
  have hneeded_val : needed.val = degree.val + t.val + 1 := by scalar_tac
  have hneeded_le : needed.val ≤ evals.length := by scalar_tac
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
  -- the evaluation points of the lowest `m` senders, which are distinct
  step with batch_recover_secret_loop1_spec pts sorted_ids m (alloc.vec.Vec.new F) 0#usize
    (by scalar_tac) hsid_range (by scalar_tac) (by simp) as ⟨ subset_xs, hxs ⟩
  have hxs_len : subset_xs.val.length = m.val := by rw [hxs]; simp
  have hxsfit : (alloc.vec.Vec.deref subset_xs).length < Std.Usize.max := by
    simp only [Slice.length, batch_recover_secret_deref_val, hxs_len]
    exact hmfit
  have hxs_nodup : (alloc.vec.Vec.deref subset_xs).val.Nodup := by
    rw [batch_recover_secret_deref_val, hxs]
    have hinj := batch_recover_secret_points_injOn pts.val
      (fun s => (sorted_ids.val[s]!).val) m.val hpts
      (fun i j hij hj => hsid_mono i j hij (by omega))
      (fun j hj => hsid_range j (by omega))
    refine List.Nodup.map_on ?_ List.nodup_range
    intro x hx y hy hxy
    exact hinj (by simpa using hx) (by simpa using hy) hxy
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
  -- the basis polynomials: the points are distinct, so the loop does not stop early
  step with batch_recover_secret_loop3_spec (fi := fi) (pi := pi) m subset_xs a_poly1
    a_derivative (alloc.vec.Vec.new P) false kernel.KernelError.ZeroDenominator 0#usize
    hxs_len' a_poly1_post a_derivative_post (by simp) (by simp [batchBasisInvariant])
    (by simp) as ⟨ basis, failed0, error0, hbinv ⟩
  have hnd : subset_xs.val.Nodup := by
    rw [batch_recover_secret_deref_val] at hxs_nodup; exact hxs_nodup
  cases failed0
  swap
  · obtain ⟨x, hx, h0⟩ := hbinv.1 rfl
    exact absurd h0 (derivative_nodal_ne_zero _ hnd x hx)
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
  -- the senders of `B`, as positions in the sorted order
  have hord_inj : ∀ i < evals.length, ∀ j < evals.length,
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
      B.card :=
    batch_recover_secret_bad_card (fun s => (order.val[s]!).val) evals.length B hord_inj
  have hBs_enough : degree.val + t.val + 1 +
      ((Finset.range evals.length).filter fun s => (order.val[s]!).val ∈ B).card ≤
      (Slice.len evals).val := by
    rw [Slice.len_val]
    omega
  have hhonest_s : ∀ c < bl.val, ∀ j < (Slice.len evals).val,
      j ∉ (Finset.range evals.length).filter (fun s => (order.val[s]!).val ∈ B) →
      batch_recover_secret_value evals order c j =
        (ps c).eval (pts.val[(sorted_ids.val[j]!).val]!) := by
    intro c hc j hj hjB
    rw [Slice.len_val] at hj
    have hnB : (order.val[j]!).val ∉ B := fun h =>
      hjB (Finset.mem_filter.mpr ⟨Finset.mem_range.mpr hj, h⟩)
    unfold batch_recover_secret_value
    rw [hids_get j hj]
    exact hhonest _ (hord j hj) hnB c (by omega)
  -- the fallback: `recover_secret` on the sorted shares of one chunk
  have hdlen : (alloc.vec.Vec.deref sorted_ids).length = evals.length := by
    simp only [Slice.length, batch_recover_secret_deref_val, hids_len]
  have hfall : ∀ c < bl.val, ∀ (degs : Slice Std.Usize) (chunk : Slice F)
      (ident : Slice Std.Usize),
      chunk.val = (List.range (Slice.len evals).val).map
        (fun s => batch_recover_secret_value evals order c s) →
      degs.length = (Slice.len evals).val → (∀ d ∈ degs.val, d = degree) →
      ident.length = (Slice.len evals).val →
      (∀ k < (Slice.len evals).val, (ident.val[k]!).val = k) →
      kernel.recover_secret fi pi (alloc.vec.Vec.deref sorted_ids) degs chunk ident pts t
        ⦃ r => ∃ coeffs secret, r = core.result.Result.Ok (coeffs, secret) ∧
            coeffs.val.getLast? ≠ some 0 ∧ (ofCoeffs coeffs.val).natDegree ≤ degree.val ⦄ := by
    intro c hc degs chunk ident hchunk hdl hdd hil hik
    rw [Slice.len_val] at hchunk hdl hil hik
    have hd_ids : (alloc.vec.Vec.deref sorted_ids).val = sorted_ids.val :=
      batch_recover_secret_deref_val sorted_ids
    have hik' : ∀ k < evals.length, (ident.val[k]!).val = k := hik
    have hhon : ∀ j < (alloc.vec.Vec.deref sorted_ids).length,
        j ∉ (Finset.range evals.length).filter (fun s => (order.val[s]!).val ∈ B) →
        chunk.val[j]! =
          (ps c).eval (pts.val[((alloc.vec.Vec.deref sorted_ids).val[j]!).val]!) := by
      intro j hj hjB
      rw [hdlen] at hj
      rw [hchunk, List.getElem!_map_eq _ _ _ (by rw [List.length_range]; exact hj),
        List.getElem!_range_of_lt _ _ hj, hd_ids]
      exact hhonest_s c hc j (by rw [Slice.len_val]; exact hj) hjB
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
    have hdegs : ∀ d ∈ degs.val, d.val + t.val + 1 ≤ Std.Usize.max := by
      intro d hd
      rw [hdd d hd]
      omega
    have hsorted' : ∀ i j, i < j → j < (alloc.vec.Vec.deref sorted_ids).length →
        ((alloc.vec.Vec.deref sorted_ids).val[(ident.val[i]!).val]!).val <
          ((alloc.vec.Vec.deref sorted_ids).val[(ident.val[j]!).val]!).val := by
      intro i j hij hj
      rw [hdlen] at hj
      rw [hik' i (by omega), hik' j hj, hd_ids]
      exact hsid_mono i j hij hj
    have hrange_d : ∀ j < (alloc.vec.Vec.deref sorted_ids).length,
        ((alloc.vec.Vec.deref sorted_ids).val[j]!).val < pts.length := by
      intro j hj
      rw [hdlen] at hj
      rw [hd_ids]
      exact hsid_range j (by rw [hsid_len]; exact hj)
    have hlen_c : chunk.length = (alloc.vec.Vec.deref sorted_ids).length := by
      rw [hdlen]
      show chunk.val.length = evals.length
      rw [hchunk]; simp
    apply WP.spec_mono (WP.spec_and
      (recover_secret_sound (fi := fi) (pi := pi) (alloc.vec.Vec.deref sorted_ids) degs chunk
        ident pts t hpts hsize ht hdegs (WP.spec_mono hg0 fun _ _ => trivial) (ps c) _
        (hBs.trans hBt) hp' hhon)
      (recover_secret_complete_ok (fi := fi) (pi := pi) (alloc.vec.Vec.deref sorted_ids) degs
        chunk ident pts t degree hpts hsize ht hn (by rw [hdlen]; exact hdl) hdd hlen_c
        (by rw [hdlen]; exact hil) (by intro j hj; rw [hik' j (by rwa [hdlen] at hj)]; exact hj)
        hsorted' hrange_d hg0 (ps c) (hp c) _ (hBs.trans hBt)
        (by rw [hdlen]; rw [Slice.len_val] at hBs_enough; exact hBs_enough) hhon))
    rintro r ⟨hs, coeffs, secret, rfl, hlast⟩
    refine ⟨coeffs, secret, rfl, hlast, ?_⟩
    rw [(hs coeffs secret rfl).1]
    exact hp c
  -- the chunks
  have h5 := batch_complete_loop6 (fi := fi) (pi := pi) evals order pts degree t bl
    (Slice.len evals) sorted_ids needed m verify_matrix basis_matrix
    (alloc.vec.Vec.new (alloc.vec.Vec F)) false kernel.KernelError.DecodingFailed 0#usize ps
    (Slice.len_val evals) hordlen hord hwidth' hneeded_val m_post hneeded_le
    (hids_len.trans (Slice.len_val evals).symm) hsid_range hsize2 hsum hdegfit hvm_len hbm_len
    hpts hsid_distinct hp
    ((Finset.range evals.length).filter fun s => (order.val[s]!).val ∈ B) (hBs.trans hBt)
    hBs_enough hhonest_s hfall (by scalar_tac) rfl (by simp)
  step with h5 as ⟨ results, failed, error, hff, hres ⟩
  subst hff
  simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
  exact ⟨results, rfl⟩

/-! ## The theorem -/

/-- **`batch_recover_secret` is complete.** With at most `t` wrong senders and at least
`degree + t + 1 + |B|` senders, it returns the shared polynomials, chunk by chunk. -/
theorem batch_recover_secret_complete (evals : Slice (Std.Usize × alloc.vec.Vec F))
    (order : Slice Std.Usize) (pts : Slice F) (degree t : Std.Usize)
    (hpts : pts.val.Nodup) (hsize : SizeOk pts.length)
    (ht : 3 * t.val + 1 ≤ Std.Usize.max) (hn : 3 * t.val + 1 ≤ pts.length)
    (hordlen : order.length = evals.length)
    (hord : ∀ j < evals.length, (order.val[j]!).val < evals.length)
    (hsorted : ∀ i j, i < j → j < evals.length →
      ((evals.val[(order.val[i]!).val]!).1).val < ((evals.val[(order.val[j]!).val]!).1).val)
    (hrange : ∀ j < evals.length, ((evals.val[j]!).1).val < pts.length)
    (batch_len : ℕ) (hbl : 0 < batch_len)
    (hwidth : ∀ j < evals.length, (evals.val[j]!).2.length = batch_len)
    (hg0 : pi.domain_vanishing (Slice.len pts) ⦃ g0 => L.toPoly g0 = nodal pts.val ⦄)
    (ps : ℕ → F[X]) (hp : ∀ c, (ps c).natDegree ≤ degree.val)
    (B : Finset ℕ) (hBt : B.card ≤ t.val)
    (henough : degree.val + t.val + 1 + B.card ≤ evals.length)
    (hhonest : ∀ j < evals.length, j ∉ B → ∀ c < batch_len,
      (evals.val[j]!).2.val[c]! = (ps c).eval (pts.val[((evals.val[j]!).1).val]!)) :
    kernel.batch_recover_secret fi pi evals order pts degree t ⦃ r =>
      ∃ results, r = core.result.Result.Ok results ∧ results.length = batch_len ∧
          ∀ c < batch_len, (results.val[c]!).length = degree.val + 1 ∧
            ofCoeffs (results.val[c]!).val = ps c ⦄ := by
  have hpos : 0 < evals.length := by omega
  -- there are at most as many senders as parties, so `degree + t + 1` fits in a `usize`
  have hlen_le : evals.length ≤ pts.length :=
    batch_recover_secret_len_le (fun s => ((evals.val[(order.val[s]!).val]!).1).val)
      evals.length pts.length hsorted (fun j hj => hrange _ (hord j hj))
  have hdeg : degree.val + t.val + 1 ≤ Std.Usize.max := by
    unfold SizeOk at hsize
    have h := Nat.le_mul_self pts.length
    omega
  have hhonest' : ∀ j < evals.length, j ∉ B → ∀ c < (evals.val[j]!).2.length,
      (evals.val[j]!).2.val[c]! = (ps c).eval (pts.val[((evals.val[j]!).1).val]!) := by
    intro j hj hjB c hc
    rw [hwidth j hj] at hc
    exact hhonest j hj hjB c hc
  apply WP.spec_mono (WP.spec_and
    (batch_recover_secret_sound (fi := fi) (pi := pi) evals order pts degree t hpts hsize
      ht hdeg (WP.spec_mono hg0 fun _ _ => trivial) ps hp B hBt hhonest')
    (batch_complete_ok (fi := fi) (pi := pi) evals order pts degree t hpts
      hsize ht hn hordlen hord hsorted hrange batch_len hbl hwidth hg0 ps hp B hBt henough
      hhonest))
  rintro r ⟨hs, results, rfl⟩
  obtain ⟨hl, hcs⟩ := hs results rfl
  have hl' : results.length = batch_len := by rw [hl, hwidth 0 hpos]
  exact ⟨results, rfl, hl', fun c hc => hcs c (by rw [hl']; exact hc)⟩

end Hbmpc.Code
