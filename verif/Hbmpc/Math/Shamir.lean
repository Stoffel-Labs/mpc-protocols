module
public import Mathlib.LinearAlgebra.Lagrange
public import Mathlib.RingTheory.RootsOfUnity.PrimitiveRoots
public import Mathlib.GroupTheory.Index
@[expose] public section

/-!
# Shamir secret sharing

The three facts the protocols rely on: reconstruction, linearity and `t`-privacy.

Throughout, there are `n` parties indexed by `Fin n`, and `pts i` is the field element at
which party `i`'s share is evaluated. In the Rust (`RobustShare` and `NonRobustShare` in
`mpc/src/honeybadger/robust_interpolate/robust_interpolate.rs` and
`mpc/src/common/share/shamir.rs`) these are the first `n` powers of a root of unity, and the
secret sits at `0`.
-/

namespace Hbmpc.Shamir

open Polynomial

variable {F : Type*} [Field F] {n : ℕ}

/-! ## What a sharing is -/

/-- `s` is a degree-`d` sharing of `secret`: there is a polynomial of degree at most `d`
whose value at `0` is `secret` and whose value at party `i`'s point is that party's share
`s i`. -/
def IsSharing (pts : Fin n → F) (d : ℕ) (secret : F) (s : Fin n → F) : Prop :=
  ∃ p : F[X], p.natDegree ≤ d ∧ p.eval 0 = secret ∧ ∀ i, s i = p.eval (pts i)

/-! ## Reconstruction -/

/-- **Reconstruction.** Take any `d + 1` or more parties. Lagrange-interpolating their shares
of a degree-`d` sharing and evaluating at `0` gives the secret. -/
theorem IsSharing.reconstruct {pts : Fin n → F} (hpts : Function.Injective pts) {d : ℕ}
    {secret : F} {s : Fin n → F} (hs : IsSharing pts d secret s)
    (S : Finset (Fin n)) (hS : d + 1 ≤ S.card) :
    (Lagrange.interpolate S pts s).eval 0 = secret := by
  obtain ⟨p, hdeg, hsecret, hshares⟩ := hs
  have hlt : p.degree < S.card :=
    lt_of_le_of_lt (degree_le_of_natDegree_le hdeg) (by exact_mod_cast hS)
  have hp : p = Lagrange.interpolate S pts s :=
    Lagrange.eq_interpolate_of_eval_eq s hpts.injOn hlt fun i _ => (hshares i).symm
  rw [← hp, hsecret]

/-! ## Linearity

One statement per share operation in `mpc/src/common/mod.rs`. -/

section Linearity

variable {pts : Fin n → F} {d : ℕ} {a b : F} {s s₁ s₂ : Fin n → F}

/-- **Share + share** (`Add for ShamirShare`): adding two sharings party by party shares the
sum of the secrets. -/
theorem IsSharing.add (h₁ : IsSharing pts d a s₁) (h₂ : IsSharing pts d b s₂) :
    IsSharing pts d (a + b) (fun i => s₁ i + s₂ i) := by
  obtain ⟨p, hp, hp0, hps⟩ := h₁
  obtain ⟨q, hq, hq0, hqs⟩ := h₂
  refine ⟨p + q, (natDegree_add_le p q).trans (max_le hp hq), by simp [hp0, hq0], fun i => ?_⟩
  simp [hps i, hqs i]

/-- **Share − share** (`Sub for ShamirShare`). -/
theorem IsSharing.sub (h₁ : IsSharing pts d a s₁) (h₂ : IsSharing pts d b s₂) :
    IsSharing pts d (a - b) (fun i => s₁ i - s₂ i) := by
  obtain ⟨p, hp, hp0, hps⟩ := h₁
  obtain ⟨q, hq, hq0, hqs⟩ := h₂
  refine ⟨p - q, (natDegree_sub_le p q).trans (max_le hp hq), by simp [hp0, hq0], fun i => ?_⟩
  simp [hps i, hqs i]

/-- **Share × public value** (`Mul<F> for ShamirShare`): every party multiplying its share
by the same public `k` shares `a * k`. -/
theorem IsSharing.mul_const (h : IsSharing pts d a s) (k : F) :
    IsSharing pts d (a * k) (fun i => s i * k) := by
  obtain ⟨p, hp, hp0, hps⟩ := h
  refine ⟨p * C k, (natDegree_mul_C_le p k).trans hp, by simp [hp0], fun i => ?_⟩
  simp [hps i]

/-- **Share + public value** (`Add<F> for ShamirShare`): every party adding the same public
`k` to its share shares `a + k`. -/
theorem IsSharing.add_const (h : IsSharing pts d a s) (k : F) :
    IsSharing pts d (a + k) (fun i => s i + k) := by
  obtain ⟨p, hp, hp0, hps⟩ := h
  refine ⟨p + C k, (natDegree_add_le p (C k)).trans (max_le hp (by simp)), by simp [hp0],
    fun i => ?_⟩
  simp [hps i]

/-- **Share − public value** (`Sub<F> for ShamirShare`). -/
theorem IsSharing.sub_const (h : IsSharing pts d a s) (k : F) :
    IsSharing pts d (a - k) (fun i => s i - k) := by
  obtain ⟨p, hp, hp0, hps⟩ := h
  refine ⟨p - C k, (natDegree_sub_le p (C k)).trans (max_le hp (by simp)), by simp [hp0],
    fun i => ?_⟩
  simp [hps i]

/-- **Public value − share** (`ShamirShare::from_scalar_sub`). -/
theorem IsSharing.const_sub (h : IsSharing pts d a s) (k : F) :
    IsSharing pts d (k - a) (fun i => k - s i) := by
  obtain ⟨p, hp, hp0, hps⟩ := h
  refine ⟨C k - p, (natDegree_sub_le (C k) p).trans (max_le (by simp) hp), by simp [hp0],
    fun i => ?_⟩
  simp [hps i]

end Linearity

/-! ## Privacy

Privacy is stated by counting. The dealer's randomness is the vector `c` of the `d`
non-constant coefficients, drawn uniformly from all `|F| ^ d` possibilities. If every
possible view of a set of parties is produced by the same number of vectors `c`, then that
view is uniformly distributed, and it is the same distribution for every secret. -/

section Privacy

/-- The sharing polynomial with constant term `secret` and non-constant coefficients `c`:
`secret + c 0 * X + c 1 * X ^ 2 + ⋯ + c (d - 1) * X ^ d`. -/
noncomputable def sharingPoly {d : ℕ} (secret : F) (c : Fin d → F) : F[X] :=
  C secret + ∑ j : Fin d, C (c j) * X ^ (j.val + 1)

/-- The value of a sharing polynomial at `x`, written out. -/
theorem eval_sharingPoly {d : ℕ} (secret : F) (c : Fin d → F) (x : F) :
    (sharingPoly secret c).eval x = secret + ∑ j : Fin d, c j * x ^ (j.val + 1) := by
  simp [sharingPoly, eval_finsetSum]

/-- The shares of a sharing polynomial form a degree-`d` sharing of its constant term, so
`sharingPoly` and `IsSharing` talk about the same thing. -/
theorem isSharing_sharingPoly (pts : Fin n → F) {d : ℕ} (secret : F) (c : Fin d → F) :
    IsSharing pts d secret (fun i => (sharingPoly secret c).eval (pts i)) := by
  refine ⟨sharingPoly secret c, ?_, by simp [eval_sharingPoly], fun _ => rfl⟩
  refine (natDegree_add_le _ _).trans (max_le (by simp) ?_)
  refine natDegree_sum_le_of_forall_le _ _ fun j _ => ?_
  exact (natDegree_C_mul_X_pow_le (c j) (j.val + 1)).trans j.isLt

/-- Auxiliary: the part of the view that depends on the random coefficients,
`c ↦ (∑ j, c j * (pts i) ^ (j + 1))` for `i ∈ T`. It is additive in `c`. -/
def viewMap (pts : Fin n → F) (d : ℕ) (T : Finset (Fin n)) : (Fin d → F) →+ (T → F) where
  toFun c i := ∑ j : Fin d, c j * pts i ^ (j.val + 1)
  map_zero' := by funext i; simp
  map_add' c c' := by funext i; simp [add_mul, Finset.sum_add_distrib]

/-- Auxiliary: with distinct nonzero points and at most `d` parties, every combination of
values is reached by `viewMap`. -/
theorem viewMap_surjective {pts : Fin n → F} (hinj : Function.Injective pts)
    (h0 : ∀ i, pts i ≠ 0) {d : ℕ} (T : Finset (Fin n)) (hT : T.card ≤ d) :
    Function.Surjective (viewMap pts d T) := by
  intro w
  have hnodes : Set.InjOn (fun i : T => pts i) (Finset.univ : Finset T) :=
    fun a _ b _ h => Subtype.ext (hinj h)
  set q : F[X] :=
    Lagrange.interpolate Finset.univ (fun i : T => pts i) (fun i => w i / pts i) with hq
  have hqdeg : q.degree < (T.card : WithBot ℕ) := by
    have h := Lagrange.degree_interpolate_lt (fun i : T => w i / pts i) hnodes
    have hcard : (Finset.univ : Finset T).card = T.card := by
      rw [Finset.card_univ, Fintype.card_coe]
    rw [hcard] at h
    exact h
  refine ⟨fun j => q.coeff j, ?_⟩
  funext i
  have hTpos : 0 < T.card := Finset.card_pos.mpr ⟨i, i.2⟩
  have hnat : q.natDegree < d := by
    rcases eq_or_ne q 0 with h | h
    · rw [h, natDegree_zero]; omega
    · exact (natDegree_lt_iff_degree_lt h).2 (lt_of_lt_of_le hqdeg (by exact_mod_cast hT))
  have hval : q.eval (pts i) = w i / pts i :=
    Lagrange.eval_interpolate_at_node _ hnodes (Finset.mem_univ i)
  change ∑ j : Fin d, q.coeff j * pts i ^ (j.val + 1) = w i
  calc ∑ j : Fin d, q.coeff j * pts i ^ (j.val + 1)
      = ∑ j ∈ Finset.range d, q.coeff j * pts i ^ (j + 1) :=
        Fin.sum_univ_eq_sum_range (fun j => q.coeff j * pts i ^ (j + 1)) d
    _ = pts i * ∑ j ∈ Finset.range d, q.coeff j * pts i ^ j := by
        rw [Finset.mul_sum]
        exact Finset.sum_congr rfl fun j _ => by ring
    _ = pts i * q.eval (pts i) := by rw [eval_eq_sum_range' hnat]
    _ = w i := by rw [hval, mul_div_cancel₀ _ (h0 i)]

variable [Fintype F] [DecidableEq F]

/-- The coefficient vectors `c` for which the parties in `T` see exactly the shares `v`
when `secret` is shared at degree `d`. -/
noncomputable def coeffsGivingView (pts : Fin n → F) (d : ℕ) (T : Finset (Fin n))
    (secret : F) (v : T → F) : Finset (Fin d → F) :=
  Finset.univ.filter fun c => ∀ i : T, (sharingPoly secret c).eval (pts i) = v i

/-- **`t`-privacy, strong form.** If the points are distinct and nonzero, then for any `d`
or fewer parties, every possible combination `v` of their shares is produced by exactly
`|F| ^ (d - |T|)` coefficient vectors, whatever the secret is. So their shares are uniformly
random. -/
theorem card_coeffsGivingView {pts : Fin n → F} (hinj : Function.Injective pts)
    (h0 : ∀ i, pts i ≠ 0) {d : ℕ} (T : Finset (Fin n)) (hT : T.card ≤ d) (secret : F)
    (v : T → F) :
    (coeffsGivingView pts d T secret v).card = Fintype.card F ^ (d - T.card) := by
  classical
  -- The view is `secret` plus `viewMap`, so the condition is a fibre of `viewMap`.
  have hfibre : coeffsGivingView pts d T secret v
      = Finset.univ.filter fun c => viewMap pts d T c = fun i => v i - secret := by
    ext c
    simp only [coeffsGivingView, Finset.mem_filter, Finset.mem_univ, true_and, eval_sharingPoly]
    constructor
    · intro h
      funext i
      exact eq_sub_of_add_eq' (h i)
    · intro h i
      have hi : ∑ j : Fin d, c j * pts i ^ (j.val + 1) = v i - secret := congrFun h i
      rw [hi]
      ring
  rw [hfibre]
  -- Every fibre of a surjective additive map has the same size.
  have hsurj := viewMap_surjective hinj h0 T hT
  have hsame : ∀ w : T → F,
      (Finset.univ.filter fun c => viewMap pts d T c = w).card
        = (Finset.univ.filter fun c => viewMap pts d T c = fun i => v i - secret).card :=
    fun w => AddMonoidHom.card_fiber_eq_of_mem_range (viewMap pts d T) (hsurj w) (hsurj _)
  -- Sorting all coefficient vectors by their image gives `|F|^d = |F|^|T| * (fibre size)`.
  have hsum : Fintype.card (Fin d → F)
      = ∑ w : T → F, (Finset.univ.filter fun c => viewMap pts d T c = w).card := by
    rw [← Finset.card_univ]
    exact Finset.card_eq_sum_card_fiberwise fun c _ => Finset.mem_coe.2 (Finset.mem_univ _)
  simp only [hsame, Finset.sum_const, Finset.card_univ, smul_eq_mul, Fintype.card_fun,
    Fintype.card_fin, Fintype.card_coe] at hsum
  have hpow : Fintype.card F ^ d = Fintype.card F ^ T.card * Fintype.card F ^ (d - T.card) := by
    rw [← pow_add, Nat.add_sub_cancel' hT]
  have hpos : 0 < Fintype.card F ^ T.card := pow_pos Fintype.card_pos _
  exact (Nat.eq_of_mul_eq_mul_left hpos (hsum.symm.trans hpow))

/-- **`t`-privacy.** For any `d` or fewer parties and any combination `v` of their shares,
two different secrets produce `v` equally often. So their shares tell them nothing about the
secret. -/
theorem privacy {pts : Fin n → F} (hinj : Function.Injective pts) (h0 : ∀ i, pts i ≠ 0)
    {d : ℕ} (T : Finset (Fin n)) (hT : T.card ≤ d) (secret secret' : F) (v : T → F) :
    (coeffsGivingView pts d T secret v).card = (coeffsGivingView pts d T secret' v).card := by
  rw [card_coeffsGivingView hinj h0 T hT, card_coeffsGivingView hinj h0 T hT]

end Privacy

/-! ## The evaluation points used by the code -/

/-- The first `n` powers of a primitive `m`-th root of unity, with `n ≤ m`, are pairwise
distinct. -/
theorem rootOfUnity_pts_injective {ω : F} {m : ℕ} (hω : IsPrimitiveRoot ω m) (hn : n ≤ m) :
    Function.Injective fun i : Fin n => ω ^ (i : ℕ) := by
  intro i j hij
  exact Fin.ext (hω.pow_inj (lt_of_lt_of_le i.isLt hn) (lt_of_lt_of_le j.isLt hn) hij)

/-- Every power of a primitive `m`-th root of unity (`m > 0`) is nonzero. -/
theorem rootOfUnity_pts_ne_zero {ω : F} {m : ℕ} (hω : IsPrimitiveRoot ω m) (hm : 0 < m)
    (i : ℕ) : ω ^ i ≠ 0 :=
  pow_ne_zero i (hω.ne_zero hm.ne')

end Hbmpc.Shamir
