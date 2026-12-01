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
# Usage: deps_changed.sh <base-sha>   (github.event.before on a push,
#                                       the pull request's base sha on a PR)
# Fails safe: an empty, all-zero or unreachable base prints `changed=true`.
#
# Canonical copy: warren-workspace `shared/ci/deps_changed.sh`; repos carry a
# byte-identical copy at `scripts/ci/deps_changed.sh`.
set -euo pipefail

base="${1:-}"
if [ -z "$base" ] || [ -z "${base//0/}" ]; then
  echo "changed=true"
  exit 0
fi
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  git fetch --no-tags --quiet --depth=1 origin "$base" 2>/dev/null || true
fi
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  echo "changed=true"
  exit 0
fi
if git diff --quiet "$base" HEAD -- \
  ':(glob)**/Cargo.lock' ':(glob)**/Cargo.toml' \
  ':(glob)**/deny.toml' ':(glob)**/.cargo/audit.toml' ':(glob)**/osv-scanner.toml' \
  ':(glob)**/package-lock.json' ':(glob)**/pnpm-lock.yaml' \
  ':(glob)**/Gemfile.lock' ':(glob)**/verification-metadata.xml'; then
  echo "changed=false"
else
  echo "changed=true"
fi
