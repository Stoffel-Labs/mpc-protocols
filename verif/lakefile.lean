import Lake
open Lake DSL

/-!
Lean project for the formal verification of HoneyBadgerMPC.

The Aeneas library is pinned to the commit of the Aeneas binary used to translate
the Rust code. That commit fixes the Lean and Mathlib versions for this project,
so `lean-toolchain` and the Mathlib tag below must match what it requires.
-/

require aeneas from git
  "https://github.com/AeneasVerif/aeneas.git" @ "b89ab1eb38812ae8d668fae9974bbb92ca3eb37f" / "backends" / "lean"

require mathlib from git
  "https://github.com/leanprover-community/mathlib4.git" @ "v4.36.0"

package «hbmpc» where

@[default_target] lean_lib «Hbmpc» where
