#!/usr/bin/env python3
"""Run ARM-TTK on every template folder that publishes an ARM template, with the same skips as the source repository's
lint (tools/templates/lint.py): "apiVersions Should Be Recent" always, plus each template.yml `lint_skip` entry
`arm-ttk:<test name>`. Fails closed: a missing module, a run with no results or any failed test exits non-zero.

    python3 shared/site-kit/ci/arm_ttk.py --module /opt/arm-ttk/arm-ttk/arm-ttk.psd1 --root destinations
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

import yaml

ALWAYS = ["apiVersions Should Be Recent"]


def q(s: str) -> str:
    return str(s).replace("'", "''")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--module", required=True)
    ap.add_argument("--root", type=Path, required=True)
    a = ap.parse_args()
    folders = sorted(p.parent for p in a.root.rglob("template.yml"))
    ran, failed = 0, 0
    for d in folders:
        meta = yaml.safe_load((d / "template.yml").read_text(encoding="utf-8")) or {}
        if "arm" not in (meta.get("formats") or []) or not (d / "azuredeploy.json").is_file():
            continue
        skips = ALWAYS + [s["check"].split(":", 1)[1] for s in meta.get("lint_skip", []) if str(s.get("check", "")).startswith("arm-ttk:")]
        skip = ",".join(f"'{q(s)}'" for s in skips)
        script = ("$ErrorActionPreference='Stop'; "
                  f"if (-not (Test-Path -LiteralPath '{q(a.module)}' -PathType Leaf)) {{ 'ARM-TTK module not found'; exit 2 }}; "
                  f"Import-Module '{q(a.module)}'; $ErrorActionPreference='Continue'; "
                  f"$r=@(Test-AzTemplate -TemplatePath '{q(d.resolve())}' -File azuredeploy.json -Skip {skip}); "
                  "if (-not $r) { 'ARM-TTK produced no results'; exit 2 }; "
                  "$bad=@($r | Where-Object { -not $_.Passed }); "
                  f"'{q(d.name)}: arm-ttk ' + $r.Count + ' tests, ' + $bad.Count + ' failed'; "
                  "if ($bad) { $bad | ForEach-Object { $_.Name + ': ' + ($_.Errors -join '; ') }; exit 1 }")
        r = subprocess.run(["pwsh", "-NoProfile", "-Command", script], capture_output=True, text=True)
        print((r.stdout + r.stderr).strip())
        ran += 1
        failed += r.returncode != 0
    print(f"arm-ttk: {ran} template folders, {failed} failed")
    return 1 if failed or not ran else 0


if __name__ == "__main__":
    raise SystemExit(main())
