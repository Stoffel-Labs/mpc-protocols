use crate::honeybadger::{
    bitwise::{AppRecPrep, PRandMPrep, PreBitLTPrep, PreMod2mPrep, PreMulCPrep, SufOrPrep},
    fpdiv::{
        fpdiv::{FpDivIterPrep, FpDivPrep},
        fpdiv_theta,
    },
    robust_interpolate::robust_interpolate::RobustShare,
    triple_gen::ShamirBeaverTriple,
    HoneyBadgerError,
};

use ark_ff::FftField;
use std::collections::BTreeMap;
use tracing::error;

/// Raw preprocessing material that a batch of planned online operations will
/// consume.
///
/// HoneyBadger is preprocessing-based: material is generated in bulk offline
/// and only *drawn* online. Sizing it by hand is awkward because operations
/// consume two layers at once — the flat pools directly, and *derived* material
/// (PreMulC bundles, ([r],[r^-1]) pairs) whose own generation draws from those
/// same pools. Every `demand_for_*` constructor reports the **total** across
/// both layers, so `run_preprocessing` sizes the offline phase in one pass and
/// callers never redo the arithmetic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreprocDemand {
    pub triples: usize,
    pub random_shares: usize,
    pub randbit: usize,
    pub prandint: usize,
    pub zero_shares: usize,
    pub rand_inv_pairs: usize,
    /// PreMulC bundles keyed by the `pk` they must be generated at. A bundle is
    /// only usable at the width it was built for, and one node can serve several
    /// widths at once (LTZ at k=8 wants pk=7 while FpDiv at k=15 wants pk=14),
    /// so this is a map rather than a single (count, size) pair.
    pub premulc: BTreeMap<usize, usize>,
}

impl PreprocDemand {
    /// Folds in `count` PreMulC bundles at `pk`, including their generation
    /// cost: `ensure_premulc_shares` draws `(pk-1) + pk` triples, `2*pk` random
    /// shares and `pk` zero-sharings per bundle.
    pub fn add_premulc(&mut self, pk: usize, count: usize) {
        if pk == 0 || count == 0 {
            return;
        }
        *self.premulc.entry(pk).or_default() += count;
        self.triples += count * (2 * pk - 1);
        self.random_shares += count * 2 * pk;
        self.zero_shares += count * pk;
    }

    /// Folds in `count` ([r], [r^-1]) pairs, including their generation cost:
    /// each pair reveals one product via MulPub, drawing 2 random shares and 1
    /// degree-2t zero-sharing.
    pub fn add_rand_inv_pairs(&mut self, count: usize) {
        self.rand_inv_pairs += count;
        self.random_shares += 2 * count;
        self.zero_shares += count;
    }

    /// Folds in `count` randbit draws, including their generation cost: RandBit
    /// consumes 1 random share and 1 degree-2t zero-sharing per output bit.
    pub fn add_randbit(&mut self, count: usize) {
        self.randbit += count;
        self.random_shares += count;
        self.zero_shares += count;
    }

    /// Accumulates another demand (pools add, PreMulC bundles merge per `pk`).
    pub fn add(&mut self, other: &PreprocDemand) {
        self.triples += other.triples;
        self.random_shares += other.random_shares;
        self.randbit += other.randbit;
        self.prandint += other.prandint;
        self.zero_shares += other.zero_shares;
        self.rand_inv_pairs += other.rand_inv_pairs;
        for (&pk, &count) in &other.premulc {
            *self.premulc.entry(pk).or_default() += count;
        }
    }

    /// How many triples and random shares must actually be generated, given
    /// what is already pooled.
    ///
    /// The other pools are simple shortfalls that each `ensure_*` computes for
    /// itself, but these two are coupled and need care:
    ///
    /// * triples come out of TripleGen in whole groups of `2t+1`, so a shortfall
    ///   is rounded up to a group boundary;
    /// * generating a triple *itself* consumes 2 random shares, so that cost is
    ///   added on top of the random-share shortfall
    ///
    /// Returns `(0, 0)` when both pools are already satisfied.
    pub fn to_generate(&self, have: &PreprocMaterialLength, threshold: usize) -> GenerationPlan {
        let group_size = 2 * threshold + 1;

        let triples = if have.beaver_triples >= self.triples {
            0
        } else {
            (self.triples - have.beaver_triples).div_ceil(group_size) * group_size
        };

        let random_shortfall = self.random_shares.saturating_sub(have.random_shr);
        let random_shares = random_shortfall + 2 * triples;

        GenerationPlan {
            triples,
            random_shares,
        }
    }

    /// What must still be sitting in the flat pools once a generation pass sized from
    /// this demand has completed — as opposed to [`PreprocDemand::to_generate`]'s total,
    /// which prices everything that pass must *produce*, including material consumed
    /// immediately building derived preprocessing (PreMulC bundles, rand-inv-pairs,
    /// RandBit outputs).
    ///
    /// `triples`/`random_shares`/`zero_shares` bundle in that derived-build cost by
    /// design (see `add_premulc`/`add_rand_inv_pairs`/`add_randbit`, and
    /// `demand_for_fpdiv`'s doc comment for a caller that folds the same cost in by
    /// hand) — correct for sizing a from-scratch generation pass, wrong for re-checking
    /// sufficiency afterward, since that build cost is gone from the flat pools the
    /// moment the derived material exists and is itself checked separately (via
    /// `premulc_len`, the `randbit`/`rand_inv_pairs` counts here). A caller that
    /// compares a flat pool directly against this struct's raw fields double-counts
    /// that cost as if it still had to be sitting in the pool after generation — this
    /// is the number that doesn't.
    pub fn steady_state_floor(&self) -> PreprocMaterialLength {
        let premulc_triples: usize = self.premulc.iter().map(|(&pk, &c)| c * (2 * pk - 1)).sum();
        let premulc_random: usize = self.premulc.iter().map(|(&pk, &c)| c * 2 * pk).sum();
        let premulc_zero: usize = self.premulc.iter().map(|(&pk, &c)| c * pk).sum();

        PreprocMaterialLength {
            beaver_triples: self.triples.saturating_sub(premulc_triples),
            random_shr: self
                .random_shares
                .saturating_sub(premulc_random)
                .saturating_sub(2 * self.rand_inv_pairs)
                .saturating_sub(self.randbit),
            randbit: self.randbit,
            premulc: 0,
            zero_shares: self
                .zero_shares
                .saturating_sub(premulc_zero)
                .saturating_sub(self.rand_inv_pairs)
                .saturating_sub(self.randbit),
            rand_inv_pairs: self.rand_inv_pairs,
        }
    }

    /// This demand repeated `n` times (`n` executions of the same operation).
    pub fn scaled(&self, n: usize) -> PreprocDemand {
        PreprocDemand {
            triples: self.triples * n,
            random_shares: self.random_shares * n,
            randbit: self.randbit * n,
            prandint: self.prandint * n,
            zero_shares: self.zero_shares * n,
            rand_inv_pairs: self.rand_inv_pairs * n,
            premulc: self.premulc.iter().map(|(&pk, &c)| (pk, c * n)).collect(),
        }
    }
}

/// The amounts `run_preprocessing` must actually generate for the two coupled
/// pools, after accounting for what is already held. See
/// [`PreprocDemand::to_generate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GenerationPlan {
    /// Rounded up to a whole number of `2t+1` TripleGen groups.
    pub triples: usize,
    /// Shortfall plus the 2 shares each generated triple consumes.
    pub random_shares: usize,
}

impl GenerationPlan {
    /// Nothing to do — both pools already cover the demand.
    pub fn is_empty(&self) -> bool {
        self.triples == 0 && self.random_shares == 0
    }
}

/// Total demand of `count` secure multiplications (`mul`, and each element of a
/// `mul_int` batch): one Beaver triple apiece.
///
/// The random shares triple *generation* consumes are not counted here —
/// `run_preprocessing` already adds `2` per generated triple on top of whatever
/// the pools are asked for.
pub fn demand_for_mul(count: usize) -> PreprocDemand {
    PreprocDemand {
        triples: count,
        ..Default::default()
    }
}

/// Total demand of one `mul_fixed` at fractional precision `f`: one triple for
/// the product plus a TruncPr mask (`f` randbit draws and one PRandInt).
pub fn demand_for_fpmul(f: usize) -> PreprocDemand {
    let mut d = PreprocDemand {
        triples: 1,
        prandint: 1,
        ..Default::default()
    };
    d.add_randbit(f);
    d
}

/// Total demand of one `div_with_const_fixed` at fractional precision `f`: a
/// TruncPr mask only, since the divisor is public.
pub fn demand_for_fpdiv_const(f: usize) -> PreprocDemand {
    let mut d = PreprocDemand {
        prandint: 1,
        ..Default::default()
    };
    d.add_randbit(f);
    d
}

/// Total demand of `count` random-share draws (`rand`, and input masks): one
/// pooled random share apiece.
pub fn demand_for_rand(count: usize) -> PreprocDemand {
    PreprocDemand {
        random_shares: count,
        ..Default::default()
    }
}

/// Total demand of one `ltz_int` at bit width `k`.
///
/// LTZ runs PreMod2m(a, k, m = k-1); its inner PreBitLT needs one PreMulC
/// bundle at `pk = m`.
pub fn demand_for_ltz(k: usize) -> PreprocDemand {
    let (triples, randbit, prandint) = crate::honeybadger::comparison::ltz_prep_counts(k);
    let mut d = PreprocDemand {
        triples,
        prandint,
        ..Default::default()
    };
    d.add_randbit(randbit);
    d.add_premulc(k - 1, 1);
    d
}

/// Total demand of one `eqz_int` at bit width `k`.
///
/// EQZ needs no PreMulC bundle; its derived material is the `m` ([r],[r^-1])
/// pairs KOrCS consumes, where `m = floor(log2(k)) + 1`.
pub fn demand_for_eqz(k: usize) -> PreprocDemand {
    let (triples, randbit, prandint, pairs) = crate::honeybadger::comparison::eqz_prep_counts(k);
    let mut d = PreprocDemand {
        triples,
        prandint,
        ..Default::default()
    };
    d.add_randbit(randbit);
    d.add_rand_inv_pairs(pairs);
    d
}

/// Total demand of one `div_fixed` at precision `(k, f)`.
///
/// Note `fpdiv_prep_counts` differs in contract from the LTZ/EQZ counterparts:
/// its `triples`/`random_shares` **already include** what generating FpDiv's two
/// PreMulC bundles costs. So the bundles are recorded here without re-adding
/// that cost — only the zero-sharings, which it does not cover.
pub fn demand_for_fpdiv(k: usize, f: usize) -> PreprocDemand {
    let (triples, random_shares, randbit, prandint) =
        crate::honeybadger::fpdiv::fpdiv_prep_counts(k, f);
    let pk = k - 1;
    let mut premulc = BTreeMap::new();
    premulc.insert(pk, 2);
    let mut d = PreprocDemand {
        triples,
        random_shares,
        prandint,
        zero_shares: 2 * pk,
        rand_inv_pairs: 0,
        premulc,
        ..Default::default()
    };
    d.add_randbit(randbit);
    d
}

/// Preprocessing material for the HoneyBadgerMPCNode protocol.
#[derive(Clone, Debug)]
pub struct HoneyBadgerMPCNodePreprocMaterial<F: FftField> {
    /// A pool of random double shares used for secure multiplication.
    beaver_triples: Vec<ShamirBeaverTriple<F>>,
    /// A pool of random shares used for inputing private data for the protocol.
    random_shares: Vec<RobustShare<F>>,
    /// A pool of RandBit outputs for truncation
    randbit_shares: Vec<RobustShare<F>>,
    premulc_preps: BTreeMap<usize, Vec<PreMulCPrep<F>>>,
    zero_shares: Vec<RobustShare<F>>,
    rand_inv_pairs: Vec<(RobustShare<F>, RobustShare<F>)>,
}

#[derive(PartialEq, Debug, Copy, Clone)]
pub struct PreprocMaterialLength {
    pub beaver_triples: usize,
    pub random_shr: usize,
    pub randbit: usize,
    pub premulc: usize,
    pub zero_shares: usize,
    pub rand_inv_pairs: usize,
}

impl PreprocMaterialLength {
    pub fn zero() -> Self {
        Self {
            beaver_triples: 0,
            random_shr: 0,
            randbit: 0,
            premulc: 0,
            zero_shares: 0,
            rand_inv_pairs: 0,
        }
    }
}

impl<F> HoneyBadgerMPCNodePreprocMaterial<F>
where
    F: FftField,
{
    /// Generates empty preprocessing material storage.
    pub fn empty() -> Self {
        Self {
            random_shares: Vec::new(),
            beaver_triples: Vec::new(),
            randbit_shares: Vec::new(),
            premulc_preps: BTreeMap::new(),
            zero_shares: Vec::new(),
            rand_inv_pairs: Vec::new(),
        }
    }

    /// Files a freshly generated bundle under its own width.
    pub fn add_premulc_prep(&mut self, prep: PreMulCPrep<F>) {
        self.premulc_preps.entry(prep.pk()).or_default().push(prep);
    }

    /// How many bundles are ready at exactly `pk`.
    pub fn premulc_len(&self, pk: usize) -> usize {
        self.premulc_preps.get(&pk).map_or(0, Vec::len)
    }

    /// Bundles ready across every width. Reporting only — a consumer can never
    /// draw from a bucket other than its own.
    pub fn premulc_len_total(&self) -> usize {
        self.premulc_preps.values().map(Vec::len).sum()
    }

    /// Widths currently held, with their counts.
    pub fn premulc_widths(&self) -> Vec<(usize, usize)> {
        self.premulc_preps
            .iter()
            .map(|(&pk, v)| (pk, v.len()))
            .collect()
    }

    /// Takes one bundle of width exactly `pk`.
    ///
    /// Bundles of other widths are left untouched. The pool is bucketed by
    /// width precisely so that a node alternating between (say) FpDiv at pk=15
    /// and LTZ on an int8 at pk=7 keeps both stocks intact, rather than
    /// discarding whichever width it is not currently asking for.
    pub fn take_premulc_prep(&mut self, pk: usize) -> Result<PreMulCPrep<F>, HoneyBadgerError> {
        match self.premulc_preps.get_mut(&pk) {
            Some(bucket) if !bucket.is_empty() => {
                let prep = bucket.remove(0);
                if bucket.is_empty() {
                    self.premulc_preps.remove(&pk);
                }
                Ok(prep)
            }
            _ => {
                error!(
                    "Error trying to take a PreMulC bundle of width {pk}: none ready (widths held: {:?})",
                    self.premulc_widths()
                );
                Err(HoneyBadgerError::NotEnoughPreprocessing)
            }
        }
    }

    /// Adds newly-generated zero-sharings to the pool.
    pub fn add_zero_shares(&mut self, mut shares: Vec<RobustShare<F>>) {
        self.zero_shares.append(&mut shares);
    }

    /// Take up to n zero-sharings from the preprocessing material.
    pub fn take_zero_shares(
        &mut self,
        n_shares: usize,
    ) -> Result<Vec<RobustShare<F>>, HoneyBadgerError> {
        if n_shares > self.zero_shares.len() {
            error!("Error trying to take zero shares: There is no enough preprocessing");
            return Err(HoneyBadgerError::NotEnoughPreprocessing);
        }
        Ok(self.zero_shares.drain(0..n_shares).collect())
    }

    /// Adds newly-generated ([r], [r^-1]) pairs to the pool.
    pub fn add_rand_inv_pairs(&mut self, mut pairs: Vec<(RobustShare<F>, RobustShare<F>)>) {
        self.rand_inv_pairs.append(&mut pairs);
    }

    /// Take up to n ([r], [r^-1]) pairs from the preprocessing material.
    pub fn take_rand_inv_pairs(
        &mut self,
        n_pairs: usize,
    ) -> Result<Vec<(RobustShare<F>, RobustShare<F>)>, HoneyBadgerError> {
        if n_pairs > self.rand_inv_pairs.len() {
            error!("Error trying to take random inverse pairs: There is no enough preprocessing");
            return Err(HoneyBadgerError::NotEnoughPreprocessing);
        }
        Ok(self.rand_inv_pairs.drain(0..n_pairs).collect())
    }

    /// Adds the provided new preprocessing material to the current pool.
    pub fn add(
        &mut self,
        mut triples: Option<Vec<ShamirBeaverTriple<F>>>,
        mut random_shares: Option<Vec<RobustShare<F>>>,
        mut randbit_shares: Option<Vec<RobustShare<F>>>,
    ) {
        if let Some(pairs) = &mut triples {
            self.beaver_triples.append(pairs);
        }

        if let Some(shares) = &mut random_shares {
            self.random_shares.append(shares);
        }

        if let Some(shares) = &mut randbit_shares {
            self.randbit_shares.append(shares);
        }
    }

    /// Returns the number of random double share pairs, and the number of random shares
    /// respectively.
    pub fn length(&self) -> PreprocMaterialLength {
        PreprocMaterialLength {
            beaver_triples: self.beaver_triples.len(),
            random_shr: self.random_shares.len(),
            randbit: self.randbit_shares.len(),
            premulc: self.premulc_len_total(),
            zero_shares: self.zero_shares.len(),
            rand_inv_pairs: self.rand_inv_pairs.len(),
        }
    }

    /// Take up to n pairs of random double sharings from the preprocessing material.
    pub fn take_beaver_triples(
        &mut self,
        n_triples: usize,
    ) -> Result<Vec<ShamirBeaverTriple<F>>, HoneyBadgerError> {
        if n_triples > self.beaver_triples.len() {
            error!("Error trying to take triples: There is no enough preprocessing");
            return Err(HoneyBadgerError::NotEnoughPreprocessing);
        }
        Ok(self.beaver_triples.drain(0..n_triples).collect())
    }

    /// Take up to n random shares from the preprocessing material.
    pub fn take_random_shares(
        &mut self,
        n_shares: usize,
    ) -> Result<Vec<RobustShare<F>>, HoneyBadgerError> {
        if n_shares > self.random_shares.len() {
            error!("Error trying to take random shares: There is no enough preprocessing");
            return Err(HoneyBadgerError::NotEnoughPreprocessing);
        }
        Ok(self.random_shares.drain(0..n_shares).collect())
    }

    pub fn take_randbit_shares(
        &mut self,
        n_randbit: usize,
    ) -> Result<Vec<RobustShare<F>>, HoneyBadgerError> {
        if n_randbit > self.randbit_shares.len() {
            error!("Error trying to take RandBit shares: There is no enough preprocessing");
            return Err(HoneyBadgerError::NotEnoughPreprocessing);
        }
        Ok(self.randbit_shares.drain(0..n_randbit).collect())
    }

    // ── FpDiv preprocessing assembly ──────────────────────────────────────
    //
    // PRandInt masks for these are NOT drawn from a shared pool. Each top-level operation
    // derives its own flat batch directly from PRSS, keyed by its own SessionId (see
    // `PRandIntNode::generate_prss_at`), and passes it in here as `local_prandint` — a plain
    // front-to-back queue scoped to this one call. This is what removes the cross-node mask-
    // index agreement gap a shared, FIFO-drained pool had: which operation a node happens to
    // service first no longer determines which secret a mask resolves to.

    /// Draws `n` masks off the front of this operation's own local batch (not the shared pool).
    fn take_local_prandint(
        local_prandint: &mut Vec<RobustShare<F>>,
        n: usize,
    ) -> Result<Vec<RobustShare<F>>, HoneyBadgerError> {
        if n > local_prandint.len() {
            error!("Error trying to take PRandInt shares: local batch undersized by {} — a demand_for_* formula and this assembly's draw sequence have drifted apart", n - local_prandint.len());
            return Err(HoneyBadgerError::NotEnoughPreprocessing);
        }
        Ok(local_prandint.drain(0..n).collect())
    }

    /// A `m`-bit PRandM bundle (a PRandInt draw plus `m` randbit draws,
    /// combined via `PRandMPrep::from_prand_outputs`).
    pub fn take_prandm_prep(
        &mut self,
        local_prandint: &mut Vec<RobustShare<F>>,
        m: usize,
    ) -> Result<PRandMPrep<F>, HoneyBadgerError> {
        let r_double_prime = Self::take_local_prandint(local_prandint, 1)?.remove(0);
        let r_prime_bits = self.take_randbit_shares(m)?;
        Ok(PRandMPrep::from_prand_outputs(
            r_double_prime,
            r_prime_bits,
        )?)
    }

    /// Mod2's own degenerate PRandM (m=1, no bit decomposition needed —
    /// `r_prime` is used directly as the random bit, `r_prime_bits` stays
    /// empty).
    pub fn take_mod2_prandm_prep(
        &mut self,
        local_prandint: &mut Vec<RobustShare<F>>,
    ) -> Result<PRandMPrep<F>, HoneyBadgerError> {
        let r_double_prime = Self::take_local_prandint(local_prandint, 1)?.remove(0);
        let r_prime = self.take_randbit_shares(1)?.remove(0);
        Ok(PRandMPrep {
            r_double_prime,
            r_prime,
            r_prime_bits: vec![],
        })
    }

    /// A `PreMod2mPrep` for `PreMod2m(k, m)`: the PRandM(k, m) reveal mask plus
    /// the inner PreBitLT material (which operates on `m`-bit inputs, so it
    /// needs `m-1` triples and `m` degenerate Mod2 PRandM bundles).
    /// `suf_mul_inv_prep` must already be sized at pk = m. `local_prandint` must
    /// hold exactly this call's share of `demand_for_ltz`/`demand_for_fpdiv`'s `prandint` total.
    pub fn build_premod2m_prep(
        &mut self,
        local_prandint: &mut Vec<RobustShare<F>>,
        m: usize,
        suf_mul_inv_prep: PreMulCPrep<F>,
    ) -> Result<PreMod2mPrep<F>, HoneyBadgerError> {
        let prandm = self.take_prandm_prep(local_prandint, m)?;
        let mul_triples = self.take_beaver_triples(m - 1)?;
        let mut mod2_preps = Vec::with_capacity(m);
        for _ in 0..m {
            mod2_preps.push(self.take_mod2_prandm_prep(local_prandint)?);
        }
        Ok(PreMod2mPrep {
            prandm,
            pre_bitlt: PreBitLTPrep {
                suf_mul_inv_prep,
                mul_triples,
                mod2_preps,
            },
        })
    }

    /// Packages a full `FpDivPrep(k, f)` from the pool plus the two
    /// already-generated PreMulC bundles (`bitdec_suf_mul_inv_prep`,
    /// `sufor_prep` — both pk=k-1). `local_prandint` must hold exactly
    /// `demand_for_fpdiv(k, f).prandint` shares, drawn under this call's own SessionId.
    pub fn build_fpdiv_prep(
        &mut self,
        local_prandint: &mut Vec<RobustShare<F>>,
        k: usize,
        f: usize,
        bitdec_suf_mul_inv_prep: PreMulCPrep<F>,
        sufor_prep: PreMulCPrep<F>,
    ) -> Result<FpDivPrep<F>, HoneyBadgerError> {
        let bitdec_prep =
            self.build_premod2m_prep(local_prandint, k - 1, bitdec_suf_mul_inv_prep)?;

        // SufOr runs on k-1 inputs (AppRec's xor_bits); PreOrC needs a Mod2
        // call for each of those but the first — see suf_or.rs.
        let sufor_mod2_count = (k - 1).saturating_sub(1);
        let mut sufor_mod2_preps = Vec::with_capacity(sufor_mod2_count);
        for _ in 0..sufor_mod2_count {
            sufor_mod2_preps.push(self.take_mod2_prandm_prep(local_prandint)?);
        }
        let sufor_prep = SufOrPrep {
            premulc_prep: sufor_prep,
            mod2_preps: sufor_mod2_preps,
        };

        let apprec_trunc_prandm = self.take_prandm_prep(local_prandint, 2 * (k - f - 1))?;
        let app_rec_prep = AppRecPrep {
            bitdec_prep,
            sufor_prep,
            xor_triples: self.take_beaver_triples(k - 1)?,
            batch_triples: self.take_beaver_triples(2)?,
            final_triple: self.take_beaver_triples(1)?,
            trunc_r_bits: apprec_trunc_prandm.r_prime_bits,
            trunc_r_int: apprec_trunc_prandm.r_double_prime,
        };

        let step3_trunc_prandm = self.take_prandm_prep(local_prandint, f)?;
        let num_iters = fpdiv_theta(k).saturating_sub(1);
        let mut iters = Vec::with_capacity(num_iters);
        for _ in 0..num_iters {
            let round_a_triples = self.take_beaver_triples(2)?;
            let step6 = self.take_prandm_prep(local_prandint, 2 * f)?;
            let step7 = self.take_prandm_prep(local_prandint, 2 * f)?;
            iters.push(FpDivIterPrep {
                round_a_triples,
                step6_trunc_r_bits: step6.r_prime_bits,
                step6_trunc_r_int: step6.r_double_prime,
                step7_trunc_r_bits: step7.r_prime_bits,
                step7_trunc_r_int: step7.r_double_prime,
            });
        }

        // Step 8 (Round B) runs once, after the loop — not per iteration.
        let round_b_triple = self.take_beaver_triples(1)?;
        let step8 = self.take_prandm_prep(local_prandint, 2 * f)?;

        Ok(FpDivPrep {
            app_rec_prep,
            step3_4_triples: self.take_beaver_triples(2)?,
            step3_trunc_r_bits: step3_trunc_prandm.r_prime_bits,
            step3_trunc_r_int: step3_trunc_prandm.r_double_prime,
            iters,
            round_b_triple,
            step8_trunc_r_bits: step8.r_prime_bits,
            step8_trunc_r_int: step8.r_double_prime,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::honeybadger::HoneyBadgerError;
    use crate::honeybadger::{
        robust_interpolate::robust_interpolate::RobustShare, triple_gen::ShamirBeaverTriple,
    };
    use ark_bn254::Fr;

    #[test]
    fn steady_state_floor_excludes_premulc_build_cost() {
        // k=64: base (triples=62, randbit=126, prandint=64) + one PreMulC bundle at
        // pk=63, which costs 125 triples, 126 random shares, 63 zero-sharings to build.
        // `to_generate` is right to size generation at the full 187 triples; a readiness
        // check must see only the 62 that remain once the bundle is built.
        let d = demand_for_ltz(64);
        assert_eq!(d.triples, 187, "sizing total unchanged by this fix");

        let floor = d.steady_state_floor();
        assert_eq!(
            floor.beaver_triples, 62,
            "post-build remainder, not the 187 sizing total"
        );
        assert_eq!(
            floor.random_shr, 0,
            "fully spent building RandBit outputs + the bundle"
        );
        assert_eq!(floor.randbit, 126);
        assert_eq!(
            d.prandint, 64,
            "per-operation one-shot draw total, unaffected by this fix"
        );
    }

    #[test]
    fn steady_state_floor_is_unaffected_when_nothing_derived_needs_building() {
        // EQZ never calls `add_premulc`, so its `triples` was never inflated — the floor
        // must equal the raw demand for the fields with no derived-material cost folded
        // in, confirming the fix is a no-op where the bug never existed.
        let d = demand_for_eqz(64);
        let floor = d.steady_state_floor();
        assert_eq!(floor.beaver_triples, d.triples);
        assert_eq!(floor.randbit, d.randbit);
        assert_eq!(floor.rand_inv_pairs, d.rand_inv_pairs);
    }

    #[test]
    fn steady_state_floor_handles_a_hand_built_premulc_map() {
        // `demand_for_fpdiv` folds its two PreMulC bundles' build cost into
        // `triples`/`random_shares` directly rather than via `add_premulc` — the floor
        // must still back it out correctly, since it reads the cost from the `premulc`
        // map itself rather than from bookkeeping `add_premulc` leaves behind.
        let d = demand_for_fpdiv(64, 16);
        let pk = 63;
        let premulc_triples = 2 * (2 * pk - 1);
        let premulc_random = 2 * 2 * pk;
        assert_eq!(
            d.steady_state_floor().beaver_triples,
            d.triples - premulc_triples
        );
        assert_eq!(
            d.steady_state_floor().random_shr,
            d.random_shares.saturating_sub(premulc_random + d.randbit)
        );
    }

    #[test]
    fn to_generate_rounds_triples_and_adds_two_shares_each() {
        let t = 1;
        let group = 2 * t + 1; // 3
        let mut have = PreprocMaterialLength::zero();

        // 7 triples wanted, none held -> round 7 up to 9 (3 groups of 3),
        // and 9 generated triples pull 2 random shares each.
        let d = PreprocDemand {
            triples: 7,
            ..Default::default()
        };
        let plan = d.to_generate(&have, t);
        assert_eq!(plan.triples, 9);
        assert_eq!(plan.triples % group, 0);
        assert_eq!(plan.random_shares, 18);

        // Direct random-share demand is added on top of the per-triple cost.
        let d = PreprocDemand {
            triples: 7,
            random_shares: 4,
            ..Default::default()
        };
        assert_eq!(d.to_generate(&have, t).random_shares, 4 + 18);

        // Already-held material offsets the shortfall.
        have.beaver_triples = 9;
        have.random_shr = 4;
        let plan = d.to_generate(&have, t);
        assert!(plan.is_empty(), "satisfied demand should generate nothing");

        // Held triples but a random-share gap: no triples, no per-triple cost.
        have.random_shr = 1;
        let plan = d.to_generate(&have, t);
        assert_eq!(plan.triples, 0);
        assert_eq!(plan.random_shares, 3);
    }

    #[tokio::test]
    async fn test_preproc_material_add_and_take() {
        let mut cache = HoneyBadgerMPCNodePreprocMaterial::<Fr>::empty();

        // Create dummy data
        let triple = ShamirBeaverTriple::<Fr>::new(
            RobustShare::new(Fr::from(0), 1, 1),
            RobustShare::new(Fr::from(0), 1, 1),
            RobustShare::new(Fr::from(0), 1, 1),
        );
        let share = RobustShare::new(Fr::from(0), 1, 1);

        cache.add(
            Some(vec![triple.clone(), triple.clone()]),
            Some(vec![share.clone()]),
            None,
        );

        assert_eq!(
            cache.length(),
            PreprocMaterialLength {
                beaver_triples: 2,
                random_shr: 1,
                randbit: 0,
                premulc: 0,
                zero_shares: 0,
                rand_inv_pairs: 0
            }
        );

        // Take Beaver triples
        let triples = cache.take_beaver_triples(1).unwrap();
        assert_eq!(triples.len(), 1);
        assert_eq!(
            cache.length(),
            PreprocMaterialLength {
                beaver_triples: 1,
                random_shr: 1,
                randbit: 0,
                premulc: 0,
                zero_shares: 0,
                rand_inv_pairs: 0
            }
        );

        // Take too many → error
        let err = cache.take_beaver_triples(10).unwrap_err();
        assert!(matches!(err, HoneyBadgerError::NotEnoughPreprocessing));
    }
}
