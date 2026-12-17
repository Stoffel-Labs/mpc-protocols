module
public import Mathlib.Algebra.Field.Defs
public import Mathlib.Tactic.Ring
@[expose] public section

/-!
# Beaver multiplication

The identity behind secure multiplication with a Beaver triple, in the form the Rust
computes it (`finalize_mul` in `mpc/src/honeybadger/mul/multiplication.rs`).

Names used below, and what they are in `finalize_mul`:

* `x`, `y`  — the two inputs being multiplied (`input_a`, `input_b`)
* `a`, `b`, `c` — the Beaver triple, with `c = a * b` (`triple_mult` is `c`)
* `a - x`, `b - y` — the two values the parties open (`subtraction_a`, `subtraction_b`)

This file is about plain field values. The same statement for shares follows from the
linearity of Shamir sharing and is proved where multiplication is modelled.
-/

namespace Hbmpc

/-- **Beaver multiplication is correct.** If `c = a * b`, then the value the protocol
computes from the triple and the two opened values is exactly the product `x * y`. -/
theorem beaver_mul_correct {F : Type*} [Field F] (x y a b c : F) (hc : c = a * b) :
    c - (a - x) * (b - y) - (a - x) * y - (b - y) * x = x * y := by
  subst hc
  ring

end Hbmpc
