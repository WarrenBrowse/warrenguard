#!/usr/bin/env python3
"""Turn a dependency advisory scan into one GitHub issue per advisory.

Why this exists: an advisory is published upstream, on nobody's schedule, and a
scheduled scan that simply fails turns it into one red run (and one email) per
repo per day until someone acts. Over two weeks of November 2026 that was the
largest single source of red runs across the Warren repos, while the same
advisory was triaged separately, days apart, in each of them.

This script reads the JSON a scanner already produced (cargo-audit or
osv-scanner) and keeps the repo's issues in step with it:

- a finding with no open issue opens one, which is the notification;
- a finding already tracked updates nothing anyone is notified of;
- an open issue whose finding is gone (the lock moved, or the advisory was
  accepted in the repo's config) is closed with a comment.

The run itself stays green whatever the scan found: the issue is the work item.
It exits non-zero only when it cannot read the scan, which is a broken pipeline
and deserves the red.

Canonical copy: warren-workspace `shared/ci/advisory_watch.py`. Each repo carries
a byte-identical copy at `scripts/ci/advisory_watch.py`;
`scripts/sync-shared-ci.sh --check` in the workspace reports a drifted copy.
Standard library only, Python 3.9 or newer (the libra runner image is Debian 11).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import AbstractSet, Dict, Iterable, List, Optional, Sequence

LABEL = "advisory-watch"
MARKER_RE = re.compile(r"<!-- advisory-watch scope=(\S+) key=(\S+) -->")
ID_RE = re.compile(r"\b(?:RUSTSEC-\d{4}-\d{4}|GHSA(?:-[0-9a-z]{4}){3}|CVE-\d{4}-\d{4,})\b")
VERSION_RE = re.compile(r"^\s*>=\s*(\d+)\.(\d+)\.(\d+)")


@dataclass
class Finding:
    key: str
    kind: str
    package: str
    version: str
    title: str
    url: str = ""
    patched: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    ecosystem: str = "crates.io"

    def merge(self, other: "Finding") -> None:
        for src in other.sources:
            if src not in self.sources:
                self.sources.append(src)


# ---------------------------------------------------------------- parsing


def accepted_ids(config_texts: Iterable[str]) -> set:
    """Advisory ids a repo has already accepted.

    deny.toml and .cargo/audit.toml carry advisory ids only in their ignore
    lists, so any id found in them counts as accepted. cargo-audit applies
    `.cargo/audit.toml` alone, which is how the two lists drifted apart and the
    same advisory was accepted by one gate and red in the other.
    """
    ids: set = set()
    for text in config_texts:
        ids.update(ID_RE.findall(text))
    return ids


def _semver(version: str):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    return tuple(int(x) for x in m.groups()) if m else None


def compatible_fix(current: str, patched: Sequence[str]) -> Optional[str]:
    """The lowest patched version a plain `cargo update` can reach, if any.

    Cargo treats 0.x.y as compatible within 0.x, and x.y.z within x.
    """
    cur = _semver(current)
    if cur is None:
        return None
    best = None
    for req in patched:
        for clause in req.split(","):
            m = VERSION_RE.match(clause)
            if not m:
                continue
            low = tuple(int(x) for x in m.groups())
            same_line = low[0] == cur[0] and (cur[0] != 0 or low[1] == cur[1])
            if same_line and low > cur and (best is None or low < best):
                best = low
    return ".".join(str(x) for x in best) if best else None


def cargo_audit_findings(
    report: dict, source: str, accepted: set, skip_kinds: Sequence[str] = ()
) -> List[Finding]:
    """Findings of a `cargo audit --json` report, minus what the repo accepted.

    Every warning kind counts (unmaintained, unsound, yanked, notice), as with
    `cargo audit --deny warnings`, unless the caller skips it: a released tag's
    lock cannot be changed, so a crate yanked after the tag is nothing to act on.
    """
    out: List[Finding] = []
    vulns = (report.get("vulnerabilities") or {}).get("list") or []
    for v in vulns:
        adv = v.get("advisory") or {}
        aid = adv.get("id", "")
        if aid in accepted or set(adv.get("aliases") or []) & accepted:
            continue
        pkg = v.get("package") or {}
        out.append(
            Finding(
                key=aid,
                kind="vulnerability",
                package=pkg.get("name", "?"),
                version=pkg.get("version", "?"),
                title=adv.get("title", ""),
                url=adv.get("url") or f"https://rustsec.org/advisories/{aid}",
                patched=list((v.get("versions") or {}).get("patched") or []),
                sources=[source],
            )
        )
    for kind, items in (report.get("warnings") or {}).items():
        if kind in skip_kinds:
            continue
        for w in items or []:
            pkg = w.get("package") or {}
            adv = w.get("advisory") or {}
            name, version = pkg.get("name", "?"), pkg.get("version", "?")
            if adv:
                aid = adv.get("id", "")
                if aid in accepted or set(adv.get("aliases") or []) & accepted:
                    continue
                key, title = aid, adv.get("title", "")
                url = adv.get("url") or f"https://rustsec.org/advisories/{aid}"
            else:
                key, title, url = f"{kind}-{name}-{version}", f"{name} {version} is {kind}", ""
            patched = list((w.get("versions") or {}).get("patched") or [])
            out.append(Finding(key, w.get("kind", kind), name, version, title, url, patched, [source]))
    return out


def _primary_id(ids: Sequence[str]) -> str:
    for prefix in ("RUSTSEC-", "GHSA-", "CVE-"):
        for i in ids:
            if i.startswith(prefix):
                return i
    return sorted(ids)[0]


def osv_findings(report: dict, accepted: AbstractSet[str] = frozenset()) -> List[Finding]:
    """Findings of an `osv-scanner --format json` report, minus what the repo accepted.

    osv-scanner applies its own config (and its `ignoreUntil` expiry) before
    writing the report. A Rust repo records its acceptances in deny.toml and
    .cargo/audit.toml, which osv-scanner never reads, so an id accepted there
    (any alias of the group) is dropped here too. osv-scanner is what sees the
    GitHub-only advisories (no RUSTSEC id) that cargo-audit misses.
    """
    out: List[Finding] = []
    for result in report.get("results") or []:
        src = (result.get("source") or {}).get("path", "?")
        src = os.path.relpath(src) if os.path.isabs(src) else src
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            groups = pkg.get("groups") or [{"ids": [i]} for i in vulns]
            for group in groups:
                ids = group.get("ids") or []
                if not ids or set(ids) & accepted:
                    continue
                key = _primary_id(ids)
                vuln = next((vulns[i] for i in ids if i in vulns), {})
                out.append(
                    Finding(
                        key=key,
                        kind="vulnerability",
                        package=info.get("name", "?"),
                        version=info.get("version", "?"),
                        title=vuln.get("summary") or vuln.get("details", "")[:120],
                        url=f"https://osv.dev/vulnerability/{key}",
                        sources=[src],
                        ecosystem=info.get("ecosystem", "?"),
                    )
                )
    return out


def built_packages(tree_text: str) -> set:
    """(name, version) pairs of a `cargo tree --prefix none --format '{p}'` listing.

    A lock lists crates that are never compiled: sqlx's weak driver features put
    `rsa` and `libsqlite3-sys` in the lock of a Postgres-only service. cargo-deny
    reasons on the build graph and stays green; cargo-audit reads the lock and
    would open an issue nobody can act on. Filtering on this listing gives the
    watch the graph cargo-deny sees.
    """
    pairs = set()
    for line in tree_text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            pairs.add((parts[0], parts[1][1:]))
    return pairs


def only_built(findings: List[Finding], built: set) -> List[Finding]:
    return [f for f in findings if f.ecosystem != "crates.io" or (f.package, f.version) in built]


def merge(findings: Iterable[Finding]) -> Dict[str, Finding]:
    """One entry per advisory key, the same advisory in two locks included."""
    merged: Dict[str, Finding] = {}
    for f in findings:
        key = f"{f.key}:{f.package}"
        if key in merged:
            merged[key].merge(f)
        else:
            merged[key] = f
    return merged


# ---------------------------------------------------------------- issues


def issue_title(f: Finding) -> str:
    return f"Advisory {f.key}: {f.package} {f.version} ({f.kind})"


def issue_body(f: Finding, scope: str, key: str, run_url: str) -> str:
    lines = [
        f"<!-- advisory-watch scope={scope} key={key} -->",
        f"**{f.title or f.key}**",
        "",
        f"- package: `{f.package}` {f.version} ({f.ecosystem})",
        f"- kind: {f.kind}",
    ]
    if f.url:
        lines.append(f"- advisory: {f.url}")
    if f.patched:
        lines.append(f"- patched: {', '.join(f.patched)}")
    lines.append("- found in: " + ", ".join(f"`{s}`" for s in f.sources))
    lines += ["", "**Remediation**", ""]
    fix = compatible_fix(f.version, f.patched) if f.ecosystem == "crates.io" else None
    if f.kind == "yanked":
        lines.append(f"`cargo update -p {f.package}@{f.version}` takes the next published version.")
    elif fix:
        lines.append(
            f"A compatible release fixes it: `cargo update -p {f.package}@{f.version} --precise {fix}`."
        )
    else:
        lines.append(
            "No compatible release fixes it. Upgrade the dependent that pulls it in, or accept it "
            "with its reason in every list this repo keeps (`deny.toml`, `.cargo/audit.toml`, "
            "`osv-scanner.toml` where present), the same day in every Warren repo it affects."
        )
    lines += [
        "",
        "This issue closes itself once the scan stops reporting it.",
        f"Opened by {run_url}" if run_url else "",
    ]
    return "\n".join(lines).rstrip() + "\n"


class GitHub:
    """The few REST calls the sync needs, through urllib."""

    def __init__(self, repo: str, token: str, api: str = "https://api.github.com"):
        self.repo, self.token, self.api = repo, token, api.rstrip("/")

    def _call(self, method: str, path: str, payload: Optional[dict] = None):
        req = urllib.request.Request(
            f"{self.api}{path}",
            method=method,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read()
            return json.loads(body) if body else None

    def ensure_label(self) -> None:
        try:
            self._call("GET", f"/repos/{self.repo}/labels/{LABEL}")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            self._call(
                "POST",
                f"/repos/{self.repo}/labels",
                {"name": LABEL, "color": "b60205", "description": "Opened by the daily advisory scan"},
            )

    def open_issues(self) -> List[dict]:
        issues, page = [], 1
        while True:
            batch = self._call(
                "GET", f"/repos/{self.repo}/issues?state=open&labels={LABEL}&per_page=100&page={page}"
            )
            issues += [i for i in batch if "pull_request" not in i]
            if len(batch) < 100:
                return issues
            page += 1

    def create(self, title: str, body: str) -> None:
        self._call("POST", f"/repos/{self.repo}/issues", {"title": title, "body": body, "labels": [LABEL]})

    def update(self, number: int, body: str) -> None:
        self._call("PATCH", f"/repos/{self.repo}/issues/{number}", {"body": body})

    def close(self, number: int, comment: str) -> None:
        self._call("POST", f"/repos/{self.repo}/issues/{number}/comments", {"body": comment})
        self._call("PATCH", f"/repos/{self.repo}/issues/{number}", {"state": "closed", "state_reason": "completed"})


def plan(findings: Dict[str, Finding], open_issues: List[dict], scope: str, run_url: str):
    """The actions that bring the issues in step with the findings.

    Only issues of this scope are considered, so a repo running two scans
    (cargo and osv, or main and its release tag) never closes the other's.
    """
    tracked: Dict[str, dict] = {}
    for issue in open_issues:
        m = MARKER_RE.search(issue.get("body") or "")
        if m and m.group(1) == scope:
            tracked[m.group(2)] = issue
    actions = []
    for key, f in sorted(findings.items()):
        body = issue_body(f, scope, key, run_url)
        if key not in tracked:
            actions.append(("create", issue_title(f), body))
        elif tracked[key].get("body") != body:
            actions.append(("update", tracked[key]["number"], body))
    for key, issue in sorted(tracked.items()):
        if key not in findings:
            note = "The scan no longer reports this advisory"
            note += f" ({run_url})." if run_url else "."
            actions.append(("close", issue["number"], note))
    return actions


def _same_report(old_body: str, new_body: str) -> bool:
    """True when only the run link changed, which is not worth an edit."""
    strip = lambda b: re.sub(r"Opened by \S+", "", b or "")  # noqa: E731
    return strip(old_body) == strip(new_body)


# ---------------------------------------------------------------- main


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--scope", required=True, help="names this scan, e.g. cargo-main, osv")
    ap.add_argument("--cargo-audit", action="append", default=[], metavar="LOCK=REPORT.json",
                    help="a cargo-audit JSON report and the lock it scanned (repeatable)")
    ap.add_argument("--osv", action="append", default=[], metavar="REPORT.json",
                    help="an osv-scanner JSON report (repeatable)")
    ap.add_argument("--accept-from", action="append", default=[], metavar="FILE",
                    help="config whose advisory ids are accepted (deny.toml, .cargo/audit.toml)")
    ap.add_argument("--skip-kind", action="append", default=[], metavar="KIND",
                    help="a cargo-audit warning kind not to report (e.g. yanked on a release lock)")
    ap.add_argument("--graph", action="append", default=[], metavar="TREE.txt",
                    help="cargo tree listing of the crates actually built; crates.io findings "
                         "outside every listing are dropped (repeatable, one per lock)")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    ap.add_argument("--dry-run", action="store_true", help="print the actions, touch no issue")
    args = ap.parse_args(argv)

    accepted = accepted_ids(open(p).read() for p in args.accept_from if os.path.exists(p))
    findings: List[Finding] = []
    try:
        for spec in args.cargo_audit:
            lock, _, path = spec.partition("=")
            with open(path) as fh:
                findings += cargo_audit_findings(json.load(fh), lock, accepted, args.skip_kind)
        for path in args.osv:
            with open(path) as fh:
                findings += osv_findings(json.load(fh), accepted)
        if args.graph:
            built: set = set()
            for path in args.graph:
                with open(path) as fh:
                    built |= built_packages(fh.read())
            if not built:
                raise ValueError("the build graph listing is empty")
            findings = only_built(findings, built)
    except (OSError, ValueError) as e:
        print(f"::error::advisory-watch: cannot read a scan report: {e}", file=sys.stderr)
        return 2

    merged = merge(findings)
    for key, f in sorted(merged.items()):
        print(f"::warning::{issue_title(f)} in {', '.join(f.sources)}")
    if not merged:
        print(f"advisory-watch[{args.scope}]: nothing to report")

    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_id = os.environ.get("GITHUB_RUN_ID")
    run_url = f"{server}/{args.repo}/actions/runs/{run_id}" if run_id and args.repo else ""

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if args.dry_run or not token or not args.repo:
        for action in plan(merged, [], args.scope, run_url):
            print(f"would {action[0]}: {action[1]}")
        return 0

    gh = GitHub(args.repo, token, os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    gh.ensure_label()
    existing = gh.open_issues()
    bodies = {i["number"]: i.get("body") or "" for i in existing}
    for action in plan(merged, existing, args.scope, run_url):
        kind, target, payload = action
        if kind == "create":
            gh.create(target, payload)
        elif kind == "update" and not _same_report(bodies.get(target, ""), payload):
            gh.update(target, payload)
        elif kind == "close":
            gh.close(target, payload)
        else:
            continue
        print(f"{kind}: {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
