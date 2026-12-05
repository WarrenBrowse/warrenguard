#!/usr/bin/env bash
# Select the Rust toolchain a CI job builds with from the repo's
# rust-toolchain.toml, without ever touching rustup's default.
#
#   bash scripts/ci/rust_toolchain.sh <dir> [--components a,b] [--targets x,y]
#
# The macOS runners of the CI Mac run as one user and share one ~/.rustup, so
# `rustup default` (which dtolnay/rust-toolchain runs at every call) moves the
# toolchain of every other job on that machine, and a cargo that resolves
# rustup's default builds with whatever another job set last (warren-sdk-ts
# compiled its napi crate with 1.89 where the engine needs 1.91, 2026-12-05).
# This script, run in place of that action on those runners:
#   1. refuses unless a rust-toolchain(.toml) file governs <dir>: rustup's
#      default and a directory override are both shared state another job or
#      a person on the Mac can change at any second;
#   2. installs that toolchain with the file's components and targets, plus
#      the extra ones given, with --no-self-update, and never runs
#      `rustup default`, `rustup override` or `rustup set`;
#   3. exports RUSTUP_TOOLCHAIN=<it> to $GITHUB_ENV, so every later step of the
#      job names it in every directory, siblings and repo root included;
#   4. prints the toolchain, why it is active and `rustc --version`, so the log
#      of every job says what it built with.
# It also sets CARGO_INCREMENTAL=0 and CARGO_TERM_COLOR=always when the
# workflow left them unset, as the action it replaces does.
#
# Canonical copy: warren-workspace `shared/ci/rust_toolchain.sh`; repos carry a
# byte-identical copy at `scripts/ci/rust_toolchain.sh`.
set -euo pipefail

usage() { echo "usage: $0 <dir> [--components a,b] [--targets x,y]" >&2; exit 2; }
[ $# -ge 1 ] || usage
dir="$1"; shift
components=""; targets=""
while [ $# -gt 0 ]; do
  case "$1" in
    --components) components="${2:?}"; shift 2 ;;
    --targets) targets="${2:?}"; shift 2 ;;
    *) usage ;;
  esac
done
cd "$dir"

# Only the file may answer: an inherited RUSTUP_TOOLCHAIN would hide a
# directory that has none.
unset RUSTUP_TOOLCHAIN
rustup toolchain install --profile minimal --no-self-update
line="$(rustup show active-toolchain)"
name="${line%% *}"
case "$line" in
  *"(overridden by '"*rust-toolchain*"')") ;;
  *)
    echo "::error title=rust toolchain::no rust-toolchain.toml governs $(pwd): rustup answers \"$line\". That is rustup's shared state on this machine, which another job or a person can move at any second: name the toolchain in a rust-toolchain.toml at the place cargo runs."
    exit 1 ;;
esac

if [ -n "$components" ]; then
  # shellcheck disable=SC2086 # a comma list, split on purpose
  rustup component add --toolchain "$name" ${components//,/ }
fi
if [ -n "$targets" ]; then
  # shellcheck disable=SC2086
  rustup target add --toolchain "$name" ${targets//,/ }
fi

echo "rust toolchain: $line"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "RUSTUP_TOOLCHAIN=$name" >> "$GITHUB_ENV"
  [ -n "${CARGO_INCREMENTAL+set}" ] || echo "CARGO_INCREMENTAL=0" >> "$GITHUB_ENV"
  [ -n "${CARGO_TERM_COLOR+set}" ] || echo "CARGO_TERM_COLOR=always" >> "$GITHUB_ENV"
  echo "exported RUSTUP_TOOLCHAIN=$name for every later step of this job"
else
  echo "not in a job (no GITHUB_ENV): export RUSTUP_TOOLCHAIN=$name yourself"
fi
RUSTUP_TOOLCHAIN="$name" rustc --version
