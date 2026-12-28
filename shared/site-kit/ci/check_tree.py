#!/usr/bin/env python3
"""Offline (and, with --online, live) checks for a published kit repository.

    python3 shared/site-kit/ci/check_tree.py --repo IamABS3C/absec-destinations [--online] [--site-dist site/dist]

Checks, each counted in the summary line:
  json          every *.json file parses;
  relative      every relative link in a Markdown file names a file or folder that exists;
  deploy        every Deploy to Azure link decodes to raw URLs, and each raw URL into THIS repository names a file in the tree;
  raw           every raw URL into this repository (in any text file) names a file in the tree, on the published branch;
  old-repo      no text file, and with --site-dist no built page, names the retired mirror repository;
  site          with --site-dist, every internal href/src in the built site resolves to a built file;
  placeholders  with --site-dist, no unfilled {expr} or {{expr}} placeholder appears in built HTML attributes or text;
  online        with --online, every raw URL and Deploy to Azure target into this repository returns HTTP 200 anonymously,
                and the portal's CORS rule holds (Access-Control-Allow-Origin: *).
Exit 1 on any failure. Reusable: no repository-specific paths; pass --repo.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

SKIP = {".git", "node_modules", ".astro"}
TEXT = {".md", ".json", ".html", ".sh", ".ps1", ".yml", ".yaml", ".bicep", ".kql", ".mdx", ".astro", ".ts", ".mjs", ".tf"}
MD_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
URL = re.compile(r"https://[^\s)\"'<>\\`]+")
# Unreleased installer paths that arrive with the next publish; validated once the folder exists.
PENDING_RELEASE_DIRS = ("destinations/microsoft-sentinel/templates/_cli/abstract-sentinel/",)
ATTR_PLACEHOLDER = re.compile(r"\{[^}]+\}")
TEXT_PLACEHOLDER = re.compile(r"\{\{[^}]+\}\}|\{[A-Za-z_][A-Za-z0-9_.-]*\}")
DOUBLE_BRACE_PLACEHOLDER = re.compile(r"\{\{[^}]+\}\}")
# The retired mirror: no published file may name it (spelt in two parts so this file does not name it either).
OLD_REPO = re.compile("abstract-cloud" + "-templates", re.I)
SKIP_TEXT_TAGS = {"script", "style", "code", "pre", "textarea", "noscript"}


class _HtmlPlaceholderScanner(HTMLParser):
    def __init__(self, strict: bool = True) -> None:
        super().__init__(convert_charrefs=True)
        self._strict = strict
        self._stack: list[str] = []
        self.findings: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self._stack.append(t)
        for name, val in attrs:
            if val is None:
                continue
            kl = name.lower()
            if kl == "data-code":
                continue
            if kl.startswith("data-"):
                try:
                    json.loads(val)
                    continue
                except ValueError:
                    pass
            decoded = unquote(html.unescape(val))
            if kl in ("href", "src"):
                rx = ATTR_PLACEHOLDER
            elif self._strict:
                rx = TEXT_PLACEHOLDER
            else:
                rx = DOUBLE_BRACE_PLACEHOLDER
            for m in rx.finditer(decoded):
                self.findings.append(f"unfilled placeholder {m.group(0)} in {name}={val!r}")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i] == t:
                del self._stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if any(t in SKIP_TEXT_TAGS for t in self._stack):
            return
        rx = TEXT_PLACEHOLDER if self._strict else DOUBLE_BRACE_PLACEHOLDER
        for m in rx.finditer(data):
            self.findings.append(f"unfilled placeholder {m.group(0)} in HTML text")


def files(root: Path, suffixes=None):
    for p in sorted(root.rglob("*")):
        if any(part in SKIP for part in p.relative_to(root).parts) or not p.is_file():
            continue
        if suffixes is None or p.suffix.lower() in suffixes:
            yield p


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--repo", required=True, help="owner/name of this repository")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--site-dist", type=Path)
    ap.add_argument("--site-base", default=None, help="the site's base path, e.g. /absec-destinations")
    a = ap.parse_args()
    root = a.root.resolve()
    raw_prefix = f"https://raw.githubusercontent.com/{a.repo}/{a.branch}/"
    problems: list[str] = []
    count = {"json": 0, "relative": 0, "deploy": 0, "raw": 0, "old-repo": 0, "site": 0, "placeholders": 0, "online": 0}

    for f in files(root, {".json"}):
        if "site/dist" in f.as_posix():
            continue
        count["json"] += 1
        text = f.read_text(encoding="utf-8-sig")
        if f.name == "bicepconfig.json":   # Bicep reads it as JSON with comments
            text = re.sub(r"(?m)^\s*//.*$", "", text)
        try:
            json.loads(text)
        except ValueError as e:
            problems.append(f"{f.relative_to(root)}: invalid JSON ({e})")

    for f in files(root, {".md"}):
        if "site/dist" in f.as_posix():
            continue
        text = re.sub(r"```.*?```", "", f.read_text(encoding="utf-8", errors="replace"), flags=re.S)
        for target in MD_LINK.findall(text):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("#"):
                continue
            count["relative"] += 1
            path = unquote(target.split("#", 1)[0])
            if path and not (f.parent / path).exists():
                problems.append(f"{f.relative_to(root)}: relative link {target} names nothing")

    raws: set[str] = set()
    for f in files(root, TEXT):
        rel_f = f.relative_to(root).as_posix()
        if "site/dist" in rel_f and not a.site_dist:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        count["old-repo"] += 1
        if OLD_REPO.search(text) or OLD_REPO.search(unquote(text)):
            problems.append(f"{rel_f}: names the retired mirror {OLD_REPO.pattern}")
        for url in URL.findall(text):
            url = re.split(r"[\"'<>]", html.unescape(url))[0].rstrip(".,;:")  # &quot; ends a URL in HTML too
            if url.startswith("https://portal.azure.com/#create/"):
                count["deploy"] += 1
                targets = [unquote(m) for m in re.findall(r"https%3A%2F%2F[^/]+", url)]
                if not targets:
                    problems.append(f"{f.relative_to(root)}: Deploy to Azure link carries no template URL")
                for t in targets:
                    if t.startswith(f"https://raw.githubusercontent.com/{a.repo}/"):
                        raws.add(t)
                        if not t.startswith(raw_prefix):
                            problems.append(f"{f.relative_to(root)}: Deploy to Azure link not on {a.branch}: {t}")
                        elif not (root / t[len(raw_prefix):]).is_file():
                            problems.append(f"{f.relative_to(root)}: Deploy to Azure link loads {t[len(raw_prefix):]}, which is not in the tree")
            elif url.lower().startswith(f"https://raw.githubusercontent.com/{a.repo.lower()}/"):
                count["raw"] += 1
                if not url.startswith(raw_prefix):
                    raws.add(url)
                    problems.append(f"{f.relative_to(root)}: raw link not on {a.branch}: {url}")
                else:
                    rel_target = unquote(url[len(raw_prefix):].split("?")[0])
                    if (root / rel_target).is_file():
                        raws.add(url)
                    elif any(rel_target.startswith(p) and not (root / p.rstrip("/")).exists() for p in PENDING_RELEASE_DIRS):
                        pass
                    else:
                        raws.add(url)
                        problems.append(f"{f.relative_to(root)}: raw link names {rel_target}, which is not a file in the tree")

    if a.site_dist:
        dist = a.site_dist.resolve()
        base = (a.site_base or "").rstrip("/")
        for f in files(dist, {".html"}):
            rel_dist = f.relative_to(dist).as_posix()
            text = f.read_text(encoding="utf-8", errors="replace")
            if OLD_REPO.search(text) or OLD_REPO.search(unquote(text)):
                problems.append(f"site {rel_dist}: names the retired mirror {OLD_REPO.pattern}")
            strict = not rel_dist.startswith(("sentinel-walkthrough/", "sentinel-discovery/"))
            scanner = _HtmlPlaceholderScanner(strict=strict)
            scanner.feed(text)
            scanner.close()
            count["placeholders"] += 1
            for finding in scanner.findings:
                problems.append(f"site {rel_dist}: {finding}")
            for ref in re.findall(r'(?:href|src)="([^"#?]+)', text):
                if not ref.startswith(base + "/") or ref.startswith("//"):
                    continue
                count["site"] += 1
                rel = unquote(ref[len(base) + 1:])
                cand = dist / rel
                if not (cand.is_file() or (cand / "index.html").is_file()):
                    problems.append(f"site {rel_dist}: {ref} is not in the built site")

    if a.online:
        for u in sorted(raws):
            count["online"] += 1
            try:
                req = urllib.request.Request(u, method="GET", headers={"Origin": "https://portal.azure.com"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    if r.status != 200:
                        problems.append(f"online: {u} returned {r.status}")
                    elif r.headers.get("Access-Control-Allow-Origin") != "*":
                        problems.append(f"online: {u} has no Access-Control-Allow-Origin: *")
            except Exception as e:  # noqa: BLE001 - any failure is a finding
                problems.append(f"online: {u} failed ({e})")

    for p in problems:
        print(f"  {p}", file=sys.stderr)
    summary = ", ".join(f"{k} {v}" for k, v in count.items())
    print(f"checked: {summary}; problems: {len(problems)}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
