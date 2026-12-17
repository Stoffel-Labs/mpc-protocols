#!/usr/bin/env bash
# Regenerates Hbmpc/Code/Kernel.lean, the Lean translation of
# mpc/src/honeybadger/robust_interpolate/kernel.rs. Run it after every change to that file.
#
# Needs `charon` and `aeneas` on PATH, built from the Aeneas commit pinned in lakefile.lean.
# CHARON_TARGET_DIR overrides where Charon keeps its build cache.
set -euo pipefail
cd "$(dirname "$0")/.."

out=target/charon
mkdir -p "$out"
charon cargo --preset=aeneas \
  --start-from 'crate::honeybadger::robust_interpolate::kernel' \
  --dest-file "$out/kernel.llbc" \
  -- -p stoffelcrypto --lib --locked --target-dir "${CHARON_TARGET_DIR:-$out/target}"
aeneas -backend lean -dest verif/Hbmpc/Code -no-progress-bar "$out/kernel.llbc"
