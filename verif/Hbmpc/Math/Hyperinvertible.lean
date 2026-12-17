module
public import Mathlib.LinearAlgebra.Lagrange
public import Mathlib.LinearAlgebra.Matrix.ToLinearEquiv
public import Mathlib.LinearAlgebra.Matrix.Nondegenerate
public import Mathlib.LinearAlgebra.FiniteDimensional.Lemmas
public import Mathlib.LinearAlgebra.Dimension.Constructions
public import Mathlib.Data.Finset.Sort
public import Hbmpc.Math.Shamir
@[expose] public section

/-!
# Hyperinvertible matrices

The matrix built by `make_hyperinvertible_matrix` in `mpc/src/common/share/mod.rs`, which
RanSha, ZeroSha and RanDouSha use to mix the dealers' inputs (`apply_vandermonde`).

It is Construction 1 of Beerliová-Trubíniová and Hirt, "Perfectly-Secure MPC with Linear
Communication Complexity" (TCC 2008): interpolate through the points `δ` and evaluate at
the points `γ`.
-/

namespace Hbmpc.Hyperinvertible

open Polynomial Matrix

variable {F : Type*} [Field F]

/-! ## Definitions -/

/-- A matrix is hyperinvertible when every square submatrix is invertible: any `k` distinct
rows and any `k` distinct columns pick out a `k × k` matrix with nonzero determinant. -/
def IsHyperinvertible {m n : ℕ} (M : Matrix (Fin m) (Fin n) F) : Prop :=
  ∀ (k : ℕ) (rows : Fin k → Fin m) (cols : Fin k → Fin n),
    Function.Injective rows → Function.Injective cols → (M.submatrix rows cols).det ≠ 0

/-- The matrix of `make_hyperinvertible_matrix`. Entry `(j, d)` is the Lagrange basis
polynomial of the point `δ d` (among all the points `δ`), evaluated at `γ j`. -/
noncomputable def himMatrix {m n : ℕ} (δ : Fin n → F) (γ : Fin m → F) :
    Matrix (Fin m) (Fin n) F :=
  Matrix.of fun j d => (Lagrange.basis Finset.univ δ d).eval (γ j)

/-! ## What the matrix computes -/

/-- **Interpolate, then evaluate.** Multiplying by the matrix takes the values `x` of a
polynomial at the points `δ` to its values at the points `γ`. -/
theorem himMatrix_mulVec {m n : ℕ} (δ : Fin n → F) (γ : Fin m → F) (x : Fin n → F)
    (j : Fin m) :
    (himMatrix δ γ *ᵥ x) j = (Lagrange.interpolate Finset.univ δ x).eval (γ j) := by
  simp only [Matrix.mulVec, dotProduct, himMatrix, Matrix.of_apply, Lagrange.interpolate_apply,
    eval_finsetSum, eval_mul, eval_C]
  exact Finset.sum_congr rfl fun d _ => mul_comm _ _

/-- **The formula the code uses.** Entry `(j, d)` equals
`ell_j * w_d / (γ j - δ d)`, where `ell_j` is the product of `(γ j - δ k)` over all `k` and
`w_d` is the inverse of the product of `(δ d - δ k)` over `k ≠ d`. These are `ell_j`,
`weights[d]` and `denoms[d]` in `make_hyperinvertible_matrix`. -/
theorem himMatrix_apply_eq {m n : ℕ} (δ : Fin n → F) (γ : Fin m → F) (j : Fin m) (d : Fin n)
    (h : γ j ≠ δ d) :
    himMatrix δ γ j d = (Lagrange.nodal Finset.univ δ).eval (γ j) *
      (Lagrange.nodalWeight Finset.univ δ d * (γ j - δ d)⁻¹) := by
  rw [himMatrix, Matrix.of_apply]
  exact Lagrange.eval_basis_not_at_node (Finset.mem_univ d) h

/-! ## Hyperinvertibility -/

/-- **The matrix is hyperinvertible.** If the points `δ` are distinct, the points `γ` are
distinct, and no `γ` equals any `δ`, every square submatrix is invertible.
(Beerliová-Trubíniová and Hirt, Lemma 1.) -/
theorem himMatrix_isHyperinvertible {m n : ℕ} {δ : Fin n → F} {γ : Fin m → F}
    (hδ : Function.Injective δ) (hγ : Function.Injective γ) (hδγ : ∀ j d, γ j ≠ δ d) :
    IsHyperinvertible (himMatrix δ γ) := by
  classical
  intro k rows cols hrows hcols hdet
  -- A singular submatrix has a nonzero vector `v` in its kernel.
  obtain ⟨v, hv, hMv⟩ := Matrix.exists_mulVec_eq_zero_iff.mpr hdet
  -- Extend `v` by zero to all columns and interpolate through the points `δ`.
  have hXcols : ∀ i, Function.extend cols v 0 (cols i) = v i := fun i =>
    hcols.extend_apply v (0 : Fin n → F) i
  have hXoff : ∀ d, d ∉ Set.range cols → Function.extend cols v 0 d = 0 := fun d hd =>
    Function.extend_apply' v (0 : Fin n → F) d hd
  have hδon : Set.InjOn δ (Finset.univ : Finset (Fin n)) := hδ.injOn
  have hfδ : ∀ d, (Lagrange.interpolate Finset.univ δ (Function.extend cols v 0)).eval (δ d)
      = Function.extend cols v 0 d := fun d =>
    Lagrange.eval_interpolate_at_node _ hδon (Finset.mem_univ d)
  have hdeg := Lagrange.degree_interpolate_lt (Function.extend cols v 0) hδon
  rw [Finset.card_univ, Fintype.card_fin] at hdeg
  generalize hX : Function.extend cols v 0 = X at hXcols hXoff hfδ hdeg
  generalize hf : Lagrange.interpolate Finset.univ δ X = f at hfδ hdeg
  -- The polynomial vanishes at `γ (rows i)`, because `v` is in the kernel.
  have hfγ : ∀ i, f.eval (γ (rows i)) = 0 := by
    intro i
    have h1 : ∑ d, himMatrix δ γ (rows i) d * X d
        = ∑ i', himMatrix δ γ (rows i) (cols i') * v i' := by
      calc ∑ d, himMatrix δ γ (rows i) d * X d
          = ∑ d ∈ Finset.univ.image cols, himMatrix δ γ (rows i) d * X d := by
            refine (Finset.sum_subset (Finset.subset_univ _) fun d _ hd => ?_).symm
            rw [hXoff d fun ⟨a, ha⟩ => hd (Finset.mem_image.mpr ⟨a, Finset.mem_univ a, ha⟩),
              mul_zero]
        _ = ∑ i', himMatrix δ γ (rows i) (cols i') * X (cols i') :=
            Finset.sum_image fun a _ b _ h => hcols h
        _ = ∑ i', himMatrix δ γ (rows i) (cols i') * v i' := by simp only [hXcols]
    have h2 : ((himMatrix δ γ).submatrix rows cols *ᵥ v) i = 0 := by rw [hMv]; rfl
    rw [← hf, ← himMatrix_mulVec]
    calc (himMatrix δ γ *ᵥ X) (rows i) = ∑ d, himMatrix δ γ (rows i) d * X d := rfl
      _ = ∑ i', himMatrix δ γ (rows i) (cols i') * v i' := h1
      _ = ((himMatrix δ γ).submatrix rows cols *ᵥ v) i := rfl
      _ = 0 := h2
  -- It also vanishes at `δ d` for every unused column `d`. That is `n` distinct roots for a
  -- polynomial of degree below `n`, so it is zero.
  have hf0 : f = 0 := by
    let e : Fin k ⊕ ↥(Set.range cols)ᶜ ≃ Fin n :=
      (Equiv.sumCongr (Equiv.ofInjective cols hcols) (Equiv.refl _)).trans
        (Equiv.Set.sumCompl (Set.range cols))
    have hnode : Function.Injective
        (Sum.elim (fun i : Fin k => γ (rows i)) fun d : ↥(Set.range cols)ᶜ => δ d) := by
      rintro (a | a) (b | b) h
      · exact congrArg Sum.inl (hrows (hγ h))
      · exact absurd h (hδγ _ _)
      · exact absurd h.symm (hδγ _ _)
      · exact congrArg Sum.inr (Subtype.ext (hδ h))
    refine eq_zero_of_degree_lt_of_eval_index_eq_zero Finset.univ hnode.injOn ?_ ?_
    · rw [Finset.card_univ, Fintype.card_congr e, Fintype.card_fin]
      exact hdeg
    · rintro (i | d) _
      · exact hfγ i
      · show f.eval (δ d) = 0
        rw [hfδ]
        exact hXoff d d.2
  -- So `v` is zero, a contradiction.
  apply hv
  funext i
  have h := hfδ (cols i)
  rw [hf0, eval_zero, hXcols] at h
  exact h.symm

/-! ## The property the protocols use

Write `y = M x` for the `n` inputs `x` and the `n` outputs `y`. Any `n` of these `2n` values
determine the other `n`. (Beerliová-Trubíniová and Hirt, Lemma 2.) -/

/-- **Any `n` values determine the rest.** Pick a set `A` of inputs and a set `B` of
outputs with `|A| + |B| = n`. If two runs agree on the inputs in `A` and on the outputs in
`B`, they have the same inputs everywhere (and so the same outputs). -/
theorem IsHyperinvertible.eq_of_agree {n : ℕ} {M : Matrix (Fin n) (Fin n) F}
    (hM : IsHyperinvertible M) {A B : Finset (Fin n)} (hAB : A.card + B.card = n)
    {x x' : Fin n → F} (hA : ∀ d ∈ A, x d = x' d)
    (hB : ∀ j ∈ B, (M *ᵥ x) j = (M *ᵥ x') j) : x = x' := by
  classical
  -- The difference `z` is zero on `A`, and `M z` is zero on `B`.
  have hzA : ∀ d ∈ A, (x - x') d = 0 := fun d hd => by rw [Pi.sub_apply, hA d hd, sub_self]
  have hzB : ∀ j ∈ B, (M *ᵥ (x - x')) j = 0 := fun j hj => by
    rw [Matrix.mulVec_sub, Pi.sub_apply, hB j hj, sub_self]
  suffices hz0 : x - x' = 0 from sub_eq_zero.mp hz0
  generalize x - x' = z at hzA hzB ⊢
  -- List the inputs outside `A` and the outputs in `B`; there are equally many.
  have hcard : Aᶜ.card = B.card := by
    rw [Finset.card_compl, Fintype.card_fin]
    omega
  obtain ⟨cols, hcolsinj, hcolsimg⟩ : ∃ cols : Fin B.card → Fin n,
      Function.Injective cols ∧ Finset.univ.image cols = Aᶜ :=
    ⟨Aᶜ.orderEmbOfFin hcard, (Aᶜ.orderEmbOfFin hcard).injective,
      Finset.image_orderEmbOfFin_univ _ _⟩
  obtain ⟨rows, hrowsinj, hrowsmem⟩ : ∃ rows : Fin B.card → Fin n,
      Function.Injective rows ∧ ∀ i, rows i ∈ B :=
    ⟨B.orderEmbOfFin rfl, (B.orderEmbOfFin rfl).injective, B.orderEmbOfFin_mem rfl⟩
  -- The square submatrix on those rows and columns kills `z` restricted to the columns.
  have hu : M.submatrix rows cols *ᵥ (fun i => z (cols i)) = 0 := by
    funext i
    calc (M.submatrix rows cols *ᵥ fun i => z (cols i)) i
        = ∑ i', M (rows i) (cols i') * z (cols i') := rfl
      _ = ∑ d ∈ Finset.univ.image cols, M (rows i) d * z d :=
          (Finset.sum_image (f := fun d => M (rows i) d * z d) fun a _ b _ h => hcolsinj h).symm
      _ = ∑ d ∈ Aᶜ, M (rows i) d * z d := by rw [hcolsimg]
      _ = ∑ d, M (rows i) d * z d :=
          Finset.sum_subset (Finset.subset_univ _) fun d _ hd => by
            rw [hzA d (by simpa using hd), mul_zero]
      _ = (M *ᵥ z) (rows i) := rfl
      _ = 0 := hzB (rows i) (hrowsmem i)
  have hzero := Matrix.eq_zero_of_mulVec_eq_zero (hM B.card rows cols hrowsinj hcolsinj) hu
  -- So `z` is zero outside `A` as well.
  funext d
  by_cases hd : d ∈ A
  · exact hzA d hd
  · have hmem : d ∈ Finset.univ.image cols := by
      rw [hcolsimg]
      simpa using hd
    obtain ⟨i, _, rfl⟩ := Finset.mem_image.mp hmem
    exact congrFun hzero i

/-- **Any `n` values can be prescribed.** With `A` and `B` as above, every choice of values
for the inputs in `A` and the outputs in `B` is produced by some input vector. Together
with `eq_of_agree`, exactly one. -/
theorem IsHyperinvertible.exists_of_values {n : ℕ} {M : Matrix (Fin n) (Fin n) F}
    (hM : IsHyperinvertible M) {A B : Finset (Fin n)} (hAB : A.card + B.card = n)
    (a b : Fin n → F) :
    ∃ x : Fin n → F, (∀ d ∈ A, x d = a d) ∧ ∀ j ∈ B, (M *ᵥ x) j = b j := by
  classical
  -- The map `x ↦ (x on A, M x on B)` is linear and injective between spaces of dimension `n`.
  let φ : (Fin n → F) →ₗ[F] (A → F) × (B → F) :=
    { toFun := fun x => (fun d => x d, fun j => (M *ᵥ x) j)
      map_add' := fun x x' => by
        refine Prod.ext (funext fun d => rfl) (funext fun j => ?_)
        simp [Matrix.mulVec_add]
      map_smul' := fun c x => by
        refine Prod.ext (funext fun d => rfl) (funext fun j => ?_)
        simp [Matrix.mulVec_smul] }
  have hinj : Function.Injective φ := by
    intro x x' h
    refine hM.eq_of_agree hAB (fun d hd => ?_) (fun j hj => ?_)
    · exact congrFun (congrArg Prod.fst h) ⟨d, hd⟩
    · exact congrFun (congrArg Prod.snd h) ⟨j, hj⟩
  have hrank : Module.finrank F (Fin n → F) = Module.finrank F ((A → F) × (B → F)) := by
    rw [Module.finrank_prod, Module.finrank_fintype_fun_eq_card,
      Module.finrank_fintype_fun_eq_card, Module.finrank_fintype_fun_eq_card, Fintype.card_fin,
      Fintype.card_coe, Fintype.card_coe, hAB]
  obtain ⟨x, hx⟩ := (LinearMap.injective_iff_surjective_of_finrank_eq_finrank hrank).mp hinj
    (fun d => a d, fun j => b j)
  refine ⟨x, fun d hd => ?_, fun j hj => ?_⟩
  · exact congrFun (congrArg Prod.fst hx) ⟨d, hd⟩
  · exact congrFun (congrArg Prod.snd hx) ⟨j, hj⟩

/-! ## The points used by the code

`make_hyperinvertible_matrix` takes `δ d = ω ^ d` (the evaluation domain) and
`γ j = g * ω ^ j` (the coset of that domain shifted by the field's generator `g`). -/

/-- The domain and its coset give `2n` distinct points, provided `g` is nonzero and is not
itself in the domain (`g ^ m ≠ 1`, where `m` is the size of the domain). -/
theorem coset_points_distinct {ω g : F} {m n : ℕ} (hω : IsPrimitiveRoot ω m) (hn : n ≤ m)
    (hg0 : g ≠ 0) (hg : g ^ m ≠ 1) :
    Function.Injective (fun d : Fin n => ω ^ (d : ℕ)) ∧
      Function.Injective (fun j : Fin n => g * ω ^ (j : ℕ)) ∧
      ∀ j d : Fin n, g * ω ^ (j : ℕ) ≠ ω ^ (d : ℕ) := by
  have hδ := Shamir.rootOfUnity_pts_injective (n := n) hω hn
  refine ⟨hδ, fun i j h => hδ (mul_left_cancel₀ hg0 h), fun j d h => hg ?_⟩
  have h1 : (g * ω ^ (j : ℕ)) ^ m = (ω ^ (d : ℕ)) ^ m := by rw [h]
  rw [mul_pow, ← pow_mul, ← pow_mul, mul_comm (j : ℕ) m, mul_comm (d : ℕ) m, pow_mul, pow_mul,
    hω.pow_eq_one, one_pow, one_pow, mul_one] at h1
  exact h1

/-- **The code's matrix is hyperinvertible**, under the same two conditions on `g`. -/
theorem himMatrix_coset_isHyperinvertible {ω g : F} {m n : ℕ} (hω : IsPrimitiveRoot ω m)
    (hn : n ≤ m) (hg0 : g ≠ 0) (hg : g ^ m ≠ 1) :
    IsHyperinvertible
      (himMatrix (fun d : Fin n => ω ^ (d : ℕ)) fun j : Fin n => g * ω ^ (j : ℕ)) := by
  obtain ⟨h1, h2, h3⟩ := coset_points_distinct (n := n) hω hn hg0 hg
  exact himMatrix_isHyperinvertible h1 h2 h3

end Hbmpc.Hyperinvertible
