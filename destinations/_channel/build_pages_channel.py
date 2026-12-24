#!/usr/bin/env python3
"""Assemble the GitHub Pages channel of the destinations repository: the built site, the kit tree, and one frozen folder per
released abstract-sentinel version, so customers can download everything from Pages instead of raw.githubusercontent.com.

Published to the destinations repository as destinations/_channel/build_pages_channel.py (tools/templates/homes.json,
"channel") and run by that repository's Pages workflow, after the site is built:

  python3 destinations/_channel/build_pages_channel.py --repo . --site site/dist --out _site \
      --site-url https://iamabs3c.github.io/absec-destinations/

What it writes into --out (the folder the workflow uploads with actions/upload-pages-artifact):

  <the built site>                                   copied from --site
  destinations/**, shared/brand/**                   the kit tree at its repository paths, so a raw URL
                                                     raw.githubusercontent.com/<owner>/<repo>/main/<p> is <site-url><p>
  dl/sentinel/v<version>/destinations/microsoft-sentinel/templates/**
                                                     every released version, rebuilt from its abstract-sentinel-v<version>
                                                     tag with git archive on every run (an Actions deploy replaces the whole
                                                     site, so a version survives only because each build writes it again)
  dl/sentinel/index.json                             every version: its base address, manifest sha256 and tree sha256
  dl/sentinel/latest.json                            the newest version that is not a prerelease

Released means confirmed, not tagged: a version is released once main's install.sh has named it (first-parent history of
HEAD). The publisher of 1.6.1 and earlier pushed the tag before the release was confirmed, so a declined or failed release
left a tag that main never named. Such a tag is never served, and never latest. A version main named whose tag is missing,
or a shallow checkout, stops the build.

Since 1.6.1 install.sh names no version: it follows main live (RAW_PATH ".../<repo>/main/...", one commit per run), and
no new version is frozen. The versions main named before then are still served here, unchanged, for anyone pinned to one.

Never deleting a released version: before it writes anything it reads the index the live site serves now (--previous, by
default <site-url>dl/sentinel/index.json). A released version listed there must be in the new build with the same manifest
and the same tree, and latest may not go backwards from a released version; otherwise it stops with exit 1 and nothing is
deployed. A live version this checkout's main never named is kept too: it stops the build, because the likeliest cause is a
stale checkout (a re-run of an older workflow run checks out the older commit, whose history has not named the newer
releases yet), and dropping it would delete downloads customers use and move latest back. Such a version is dropped only
when the operator names it with --allow-drop <version> (an unconfirmed tag an earlier build published). The workflow also
refuses to build or deploy any commit but the current main. A 404 means no channel was published yet. Any other failure to read it stops the build too, unless --previous none is given
on purpose.

Python 3.9+ standard library only. Reads the repository and its tags; writes only --out.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath

KIT_ROOTS = ("destinations", "shared/brand")
SKIP_IN_KIT = ("destinations/_channel",)            # this tool: published so the workflow can run it, not a download
TEMPLATES = "destinations/microsoft-sentinel/templates"
MANIFEST = f"{TEMPLATES}/_cli/abstract-sentinel/manifest.json"
INSTALL_SH = f"{TEMPLATES}/_cli/abstract-sentinel/install.sh"
# The line of install.sh that names its version (1.6.1 and earlier), and the line of a live install.sh, which follows main.
NAMED_RE = re.compile(r'^RAW_PATH="[^"]*/abstract-sentinel-v([0-9][0-9A-Za-z.\-]*)/', re.M)
LIVE_RE = re.compile(r'^RAW_PATH="/[^"/]+/[^"/]+/main/', re.M)
TAG_RE = re.compile(r"^abstract-sentinel-v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
DL = "dl/sentinel"
SIZE_FAIL = 950 * 1024 * 1024                         # GitHub Pages refuses a site over 1 GB
SIZE_WARN = 800 * 1024 * 1024


class ChannelError(Exception):
    def __init__(self, problems: list[str]):
        super().__init__("\n".join(problems))
        self.problems = problems


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout


def version_key(v: str) -> tuple:
    """Semantic-version order: 1.10.0 after 1.9.0, and 1.3.0-rc.1 before 1.3.0."""
    m = TAG_RE.match("abstract-sentinel-v" + v)
    if not m:
        raise ValueError(f"not a version: {v}")
    pre = m.group(4)
    pre_key = tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")) if pre else ()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, pre_key)


def released_versions(repo: Path) -> list[str]:
    """Every version main's install.sh has named (first-parent history of HEAD), oldest first: the record of a confirmed
    release. A bare tag is not one, because the publisher pushes it before the owner confirms. Read from history, never from
    tag ancestry: the tag sits on the publish pull request's head, which a squash merge never makes an ancestor of main."""
    if _git(repo, "rev-parse", "--is-shallow-repository").decode().strip() == "true":
        raise ChannelError(["the checkout is shallow, so main's history (which versions were released) is incomplete; "
                            "check out with fetch-depth: 0"])
    commits = _git(repo, "log", "--first-parent", "--format=%H", "HEAD", "--", INSTALL_SH).decode().split()
    named: set[str] = set()
    for i, h in enumerate(commits):
        try:
            text = _git(repo, "show", f"{h}:{INSTALL_SH}").decode("utf-8", "replace")
        except subprocess.CalledProcessError:
            continue                                   # the commit deleted install.sh
        m = NAMED_RE.search(text)
        if m and TAG_RE.match("abstract-sentinel-v" + m.group(1)):
            named.add(m.group(1))
        elif i == 0 and not LIVE_RE.search(text):
            raise ChannelError([f"main's {INSTALL_SH} names no version (no RAW_PATH=\".../abstract-sentinel-v<version>/\"), "
                                "and does not follow main (RAW_PATH=\".../main/...\"), so no release can be read; if its format changed, update NAMED_RE or LIVE_RE here"])
    tags = set(_git(repo, "tag", "-l", "abstract-sentinel-v*").decode().split())
    missing = sorted((v for v in named if f"abstract-sentinel-v{v}" not in tags), key=version_key)
    if missing:
        raise ChannelError([f"main's install.sh named {v}, but its tag abstract-sentinel-v{v} is missing from this checkout "
                            "(fetch tags, or restore the tag): a released version would be deleted" for v in missing])
    return sorted(named, key=version_key)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_sha256(root: Path) -> tuple[str, int]:
    """One digest over every file below root (sorted 'path NUL sha256' lines), and the file count."""
    lines = []
    for p in sorted(x for x in root.rglob("*") if x.is_file()):
        lines.append(f"{p.relative_to(root).as_posix()}\0{_sha256(p.read_bytes())}\n")
    return _sha256("".join(lines).encode()), len(lines)


def _safe_member(name: str) -> bool:
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts and p.parts[:len(PurePosixPath(TEMPLATES).parts)] == PurePosixPath(TEMPLATES).parts


def export_version(repo: Path, version: str, dest: Path) -> dict:
    """Write the templates folder of tag abstract-sentinel-v<version> below dest (keeping its repository path) and describe it."""
    tag = f"abstract-sentinel-v{version}"
    data = _git(repo, "archive", "--format=tar", f"refs/tags/{tag}", "--", TEMPLATES)
    problems = []
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        for m in tf.getmembers():
            if m.isdir() or m.name == "pax_global_header":
                continue
            if not m.isfile() or not _safe_member(m.name):
                problems.append(f"{tag}: refusing archive member {m.name!r} (not a regular file below {TEMPLATES})")
                continue
            target = dest / m.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tf.extractfile(m).read())
    if problems:
        raise ChannelError(problems)
    man = dest / MANIFEST
    if not man.is_file():
        raise ChannelError([f"{tag}: has no {MANIFEST}, so no installer could read it"])
    body = man.read_bytes()
    try:
        meta = json.loads(body)
    except ValueError as e:
        raise ChannelError([f"{tag}: {MANIFEST} is not JSON ({e})"])
    if meta.get("name") != "abstract-sentinel" or str(meta.get("version")) != version:
        raise ChannelError([f"{tag}: the manifest says name={meta.get('name')!r} version={meta.get('version')!r}, not abstract-sentinel {version}"])
    digest, count = tree_sha256(dest / TEMPLATES)
    return {"version": version, "tag": tag, "manifestSha256": _sha256(body), "treeSha256": digest, "files": count}


def read_previous(source: str, site_url: str) -> dict | None:
    """The index the live channel serves now: from a file, a URL, or <site-url>dl/sentinel/index.json. None when nothing
    was published yet (404) or when 'none' is given. Any other failure raises: a build that cannot see what is live must not
    replace it."""
    if source == "none":
        return None
    if source and not source.startswith(("https://", "http://")):
        return json.loads(Path(source).read_text(encoding="utf-8"))
    url = source or site_url.rstrip("/") + f"/{DL}/index.json"
    req = urllib.request.Request(url, headers={"User-Agent": "abstract-pages-channel", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise ChannelError([f"could not read the live index {url} (HTTP {e.code}); nothing was built. "
                            "Pass --previous none only when you mean to publish without the never-delete check."])
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ChannelError([f"could not read the live index {url} ({e}); nothing was built"])


def unreleased_live(previous: dict | None, released: list[str]) -> list[str]:
    """The versions the live index serves that are not released (an unconfirmed tag an earlier build published)."""
    return [v.get("version") for v in (previous or {}).get("versions", []) if v.get("version") not in set(released)]


def dropped_live(previous: dict | None, released: list[str] | None, allow_drop=()) -> list[str]:
    """The live versions this deploy removes: not released in this checkout's history AND named by the operator."""
    if released is None:
        return []
    return [v for v in unreleased_live(previous, released) if v in set(allow_drop)]


def compare_with_previous(previous: dict | None, index: dict, released: list[str] | None = None,
                          allow_drop=()) -> list[str]:
    """Problems when the new index would delete or change a published version, or move latest backwards. A live version
    this checkout's main never named (released) is dropped only when allow_drop names it; otherwise it is a problem, since
    a stale checkout (an older run re-run) looks exactly like that."""
    if not previous:
        return []
    problems = []
    gone = set(dropped_live(previous, released, allow_drop))
    unnamed = set(unreleased_live(previous, released)) if released is not None else set()
    now = {v["version"]: v for v in index.get("versions", [])}
    for old in previous.get("versions", []):
        if old.get("version") in gone:
            continue
        new = now.get(old.get("version"))
        if new is None and old.get("version") in unnamed:
            problems.append(f"version {old.get('version')} is live but this checkout's main never named it, so this deploy "
                            "would delete it. A re-run of an older workflow run does this (its checkout predates the "
                            "release): run the workflow on the current main instead. Pass --allow-drop "
                            f"{old.get('version')} only to remove a version that was never confirmed")
            continue
        if new is None:
            problems.append(f"version {old.get('version')} is published and would be deleted (its tag "
                            f"{old.get('tag')} is missing from this checkout; fetch tags, or restore the tag)")
            continue
        for k in ("manifestSha256", "treeSha256"):
            if old.get(k) != new.get(k):
                problems.append(f"version {old['version']} is published and would change ({k} {old.get(k)} -> {new.get(k)}): "
                                "a released version never changes, so its tag was moved")
    pl, nl = previous.get("latest"), index.get("latest")
    if pl and pl not in gone and (not nl or version_key(nl) < version_key(pl)):
        problems.append(f"latest would go backwards from {pl} to {nl}")
    return problems


def check_channel(out: Path, previous: dict | None = None, released: list[str] | None = None, allow_drop=()) -> list[str]:
    """Every invariant of an assembled channel folder. The workflow runs it on what it is about to upload."""
    problems = []
    for root in KIT_ROOTS:
        if not (out / root).is_dir() or not any((out / root).rglob("*")):
            problems.append(f"the kit tree {root}/ is not in the site, so no Pages address replaces its raw addresses")
    idx_path, latest_path = out / DL / "index.json", out / DL / "latest.json"
    if not idx_path.is_file():
        return problems + [f"{DL}/index.json is missing, so no client can find a version on Pages"]
    index = json.loads(idx_path.read_text(encoding="utf-8"))
    for v in index.get("versions", []):
        folder = out / DL / f"v{v['version']}"
        man = folder / MANIFEST
        if not man.is_file():
            problems.append(f"version {v['version']} is in the index but {DL}/v{v['version']}/{MANIFEST} is missing")
            continue
        if _sha256(man.read_bytes()) != v.get("manifestSha256"):
            problems.append(f"version {v['version']}: the manifest on the site does not match the index")
        if tree_sha256(folder / TEMPLATES)[0] != v.get("treeSha256"):
            problems.append(f"version {v['version']}: the files on the site do not match the index")
    stable = [v["version"] for v in index.get("versions", []) if TAG_RE.match("abstract-sentinel-v" + v["version"]).group(4) is None]
    if stable:
        if not latest_path.is_file():
            problems.append(f"{DL}/latest.json is missing")
        else:
            latest = json.loads(latest_path.read_text(encoding="utf-8"))
            want = max(stable, key=version_key)
            if latest.get("version") != want or index.get("latest") != want:
                problems.append(f"latest.json names {latest.get('version')} and the index {index.get('latest')}; the newest release is {want}")
    problems += compare_with_previous(previous, index, released, allow_drop)
    return problems


def _dir_size(root: Path) -> int:
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def assemble(repo: Path, site: Path, out: Path, site_url: str, previous: dict | None, allow_drop=()) -> dict:
    """Build the channel into out (which must not exist, or be empty) and return the index. Raises ChannelError."""
    if not site_url.startswith("https://") or not site_url.endswith("/"):
        raise ChannelError([f"--site-url must be https:// and end with / (got {site_url})"])
    if not site.is_dir():
        raise ChannelError([f"--site {site} is not a folder; build the site first"])
    if out.exists() and any(out.iterdir()):
        raise ChannelError([f"--out {out} is not empty"])
    clashes = [r for r in (*KIT_ROOTS, "dl") if (site / r.split("/")[0]).exists()]
    if clashes:
        raise ChannelError([f"the built site already has {', '.join(sorted(set(c.split('/')[0] for c in clashes)))}/, "
                            "which the channel needs for the kit tree and downloads"])
    shutil.copytree(site, out, dirs_exist_ok=True)
    for root in KIT_ROOTS:
        src = repo / root
        if not src.is_dir():
            raise ChannelError([f"{root}/ is not in {repo}"])
        shutil.copytree(src, out / root, ignore=lambda d, names, src=src: [
            n for n in names if (Path(d) / n).relative_to(repo).as_posix() in SKIP_IN_KIT or n == ".git"])
    versions = []
    released = released_versions(repo)
    for v in released:
        entry = export_version(repo, v, out / DL / f"v{v}")
        entry["base"] = f"{site_url}{DL}/v{v}/{TEMPLATES}"
        versions.append(entry)
    stable = [e for e in versions if TAG_RE.match(e["tag"]).group(4) is None]
    latest = max(stable, key=lambda e: version_key(e["version"])) if stable else None
    index = {"name": "abstract-sentinel", "channel": "pages", "siteUrl": site_url,
             "latest": latest["version"] if latest else None, "versions": versions}
    (out / DL).mkdir(parents=True, exist_ok=True)
    (out / DL / "index.json").write_text(json.dumps(index, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if latest:
        doc = {k: latest[k] for k in ("version", "tag", "base", "manifestSha256")}
        doc["name"] = "abstract-sentinel"
        (out / DL / "latest.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    problems = check_channel(out, previous, released, allow_drop)
    for v in dropped_live(previous, released, allow_drop):
        print(f"notice: version {v} is on the live site but main's install.sh never named it, and --allow-drop names it; "
              "this deploy removes it", file=sys.stderr)
    size = _dir_size(out)
    if size > SIZE_FAIL:
        problems.append(f"the site is {size // 1048576} MB; GitHub Pages refuses a site over 1 GB")
    elif size > SIZE_WARN:
        print(f"warning: the site is {size // 1048576} MB, near the 1 GB GitHub Pages limit", file=sys.stderr)
    if problems:
        raise ChannelError(problems)
    return index


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", default=".", help="the destinations repository checkout, with its tags (fetch-depth: 0)")
    ap.add_argument("--site", required=True, help="the built site folder (site/dist)")
    ap.add_argument("--out", required=True, help="the folder to upload as the Pages artifact (new or empty)")
    ap.add_argument("--site-url", required=True, help="the Pages address, ending with /")
    ap.add_argument("--previous", default="", help="the live index: a file, a URL, or 'none' (default <site-url>dl/sentinel/index.json)")
    ap.add_argument("--allow-drop", action="append", default=[], metavar="VERSION",
                    help="remove this live version, which main never named (repeatable); never needed in normal operation")
    a = ap.parse_args(argv)
    try:
        previous = read_previous(a.previous, a.site_url)
        index = assemble(Path(a.repo).resolve(), Path(a.site), Path(a.out), a.site_url, previous, a.allow_drop)
    except ChannelError as e:
        for p in e.problems:
            print(f"PAGES CHANNEL STOPPED: {p}", file=sys.stderr)
        return 1
    dropped = dropped_live(previous, [v["version"] for v in index["versions"]], a.allow_drop)
    kept = len(previous.get("versions", [])) - len(dropped) if previous else 0
    print(f"channel: {len(index['versions'])} version(s) ({', '.join(v['version'] for v in index['versions']) or 'none'}), "
          f"latest {index['latest']}, every one of the {kept} live released version(s) kept unchanged"
          + (f", {len(dropped)} unconfirmed version(s) removed ({', '.join(dropped)})" if dropped else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
