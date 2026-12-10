#!/usr/bin/env bash
# Prints `changed=true` when the commits under test change the dependency set,
# `changed=false` otherwise; append it to "$GITHUB_OUTPUT".
#
# Why: an advisory published upstream reddened every unrelated push to main in
# five repos until someone triaged it, which is what the daily advisory watch
# (advisory_watch.py) now handles through one issue per advisory. A push still
# owns the advisories of the dependencies IT changes, so the push gate keeps its
# advisory check blocking exactly when this prints `changed=true`.
#
# Usage: deps_changed.sh <base-sha> [<path>...]
#   <base-sha>  github.event.before on a push, the pull request's base sha on a PR
#   <path>...   scope the probe to these files (one ecosystem's lock and its
#               scanner config), so a Cargo.lock change does not make an npm
#               advisory published the same day block the push; default: every
#               lockfile, manifest and advisory config of the repo
# Fails safe: an empty, all-zero or unreachable base prints `changed=true`.
#
# Canonical copy: warren-workspace `shared/ci/deps_changed.sh`; repos carry a
# byte-identical copy at `scripts/ci/deps_changed.sh`.
set -euo pipefail

# The answer goes to stdout for $GITHUB_OUTPUT, and its reason to the log.
emit() { echo "changed=$1"; echo "deps_changed: $1, $2" >&2; exit 0; }

base="${1:-}"
shift || true
if [ "$#" -gt 0 ]; then
  paths=("$@")
else
  paths=(':(glob)**/Cargo.lock' ':(glob)**/Cargo.toml'
    ':(glob)**/deny.toml' ':(glob)**/.cargo/audit.toml' ':(glob)**/osv-scanner.toml'
    ':(glob)**/package-lock.json' ':(glob)**/pnpm-lock.yaml'
    ':(glob)**/Gemfile.lock' ':(glob)**/verification-metadata.xml')
fi
if [ -z "$base" ] || [ -z "${base//0/}" ]; then
  emit true "no base commit to compare with"
fi
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  # --depth only in a checkout that is already shallow (CI's): in a complete
  # clone it turns the whole repository shallow at that commit, and log,
  # merge-base and describe stopped there in two developer clones (2026-12-09).
  depth=()
  [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = true ] && depth=(--depth=1)
  git fetch --no-tags --quiet ${depth[@]+"${depth[@]}"} origin "$base" 2>/dev/null || true
fi
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  emit true "base ${base:0:12} is unreachable"
fi
if git diff --quiet "$base" HEAD -- "${paths[@]}"; then
  emit false "no lockfile, manifest or advisory config moved since ${base:0:12}"
else
  emit true "the dependency set moved since ${base:0:12}"
fi
