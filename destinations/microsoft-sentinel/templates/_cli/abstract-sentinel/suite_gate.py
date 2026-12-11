#!/usr/bin/env python3
"""Live gate for the four workbooks: run every entry of the assessment catalog against a real workspace.

    python3 suite_gate.py --workspace <customerId> --workspace-resource <resource id> [--days 7] [--out gate.json]

Engines: la (az monitor log-analytics query), arg (az graph query on the workspace's subscription), arm (az rest GET with
the tile's JSONPath applied), merge (the two data steps it joins, left outer, as the workbook does).
An empty result is classified by the entry's control query: 0 means the source is absent or empty (the zero is real), N > 0
means the source holds rows and the tile's filter matched none (read with expect_empty). No control, or a failing one, fails.
Fails (exit 1) on any query error. Reads only.
"""
import argparse, json, re, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Installed with abstract-sentinel, the catalog sits beside this file as assessment.json; in the source tree it is built
# into the Discovery kit's folder.
CAT_FILE = HERE / "assessment.json"
if not CAT_FILE.is_file():
    CAT_FILE = HERE.parents[3] / "tools" / "sentinel-discovery" / "assessment-catalog.json"
CAT = json.loads(CAT_FILE.read_text())
# The Azure CLI by its full path: on Windows it is az.cmd, which subprocess does not find by the bare name.
AZ = shutil.which("az") or "az"


def fill(q, days, ws_rid, sub, defaults=None):
    """The catalog's placeholders filled in. defaults: the model values to use (price, reduction, keep); the catalog's
    own when not given. compare.py passes the values the run was given, so they reach every query that names them."""
    d = defaults or CAT["defaults"]
    for k, v in {"{TimeRange:start}": f"ago({days}d)", "{TimeRange:end}": "now()", "{TimeRange}": f"> ago({days}d)",
                 "{PricePerGB}": d["PricePerGB"], "{ReductionPct}": d["ReductionPct"], "{KeepPct}": d["KeepPct"],
                 "{Workspace}": ws_rid, "{Subscription}": f"/subscriptions/{sub}"}.items():
        q = q.replace(k, v)
    return q


def la(ws, q, days):
    t = time.time()
    r = subprocess.run([AZ, "monitor", "log-analytics", "query", "-w", ws, "--timespan", f"P{days}D", "--analytics-query", q, "-o", "json"],
                       capture_output=True, text=True)
    ms = int((time.time() - t) * 1000)
    if r.returncode:
        m = re.findall(r'"message": "([^"]+)"', r.stderr)
        return None, (m[-1] if m else r.stderr.strip()[-400:]), ms
    return json.loads(r.stdout), None, ms


def arg(sub, q):
    r = subprocess.run([AZ, "graph", "query", "-q", q, "--subscriptions", sub, "--first", "1000", "-o", "json"], capture_output=True, text=True)
    if r.returncode:
        return None, r.stderr.strip()[-400:]
    return json.loads(r.stdout)["data"], None


def jp_get(obj, path):
    """$.a.b, $.a[*].b on one object."""
    parts = [p for p in re.split(r"\.(?![^\[]*\])", path.lstrip("$").lstrip(".")) if p]
    cur = [obj]
    for p in parts:
        star = p.endswith("[*]")
        key = p[:-3] if star else p
        nxt = []
        for c in cur:
            v = c.get(key) if isinstance(c, dict) else None
            if star and isinstance(v, list):
                nxt.extend(v)
            elif v is not None:
                nxt.append(v)
        cur = nxt
    if not cur:
        return None
    return cur if len(cur) > 1 or "[*]" in path else cur[0]


def arm(rid, spec):
    url = "https://management.azure.com" + spec["path"] + "?" + "&".join(f"{u['key']}={u['value']}" for u in spec["urlParams"])
    r = subprocess.run([AZ, "rest", "--method", "get", "--url", url, "-o", "json"], capture_output=True, text=True)
    if r.returncode:
        return None, r.stderr.strip()[-400:]
    body = json.loads(r.stdout)
    s = spec["transformers"][0]["settings"]
    # $.value, $.value[?(@.a.b)] (rows that have the field) or $.value[?(@.a.b == 'text')] (rows whose field equals the text)
    m = re.match(r"^\$\.value(?:\[\?\(@\.([\w.]+)(?:\s*==\s*'([^']*)')?\)\])?$", s["tablePath"])
    if not m:
        return None, f"gate cannot evaluate tablePath {s['tablePath']}"
    rows = body.get("value", [])
    if m.group(1) and m.group(2) is not None:
        rows = [x for x in rows if jp_get(x, "$." + m.group(1)) == m.group(2)]
    elif m.group(1):
        rows = [x for x in rows if jp_get(x, "$." + m.group(1))]
    return [{c["columnid"]: jp_get(x, c["path"]) for c in s["columns"]} for x in rows], None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--workspace-resource", required=True)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--out")
    ap.add_argument("--only")
    a = ap.parse_args()
    sub = a.workspace_resource.split("/")[2]
    results, fails, data = [], 0, {}
    for e in CAT["entries"]:
        if a.only and e["id"] not in a.only.split(","):
            continue
        res = {"id": e["id"], "workbook": e["workbook"], "tab": e["tab"], "engine": e["engine"], "title": e["title"]}
        rows, err, ms = None, None, 0
        if e["engine"] == "la":
            rows, err, ms = la(a.workspace, fill(e["query"], a.days, a.workspace_resource, sub), a.days)
        elif e["engine"] == "arg":
            rows, err = arg(sub, fill(e["query"], a.days, a.workspace_resource, sub))
        elif e["engine"] == "arm":
            spec = json.loads(fill(json.dumps(e["query"]), a.days, a.workspace_resource, sub))
            rows, err = arm(a.workspace_resource, spec)
        elif e["engine"] == "merge":
            q = json.loads(e["query"]) if isinstance(e["query"], str) else e["query"]
            mg = q["merges"][0]
            L, R = data.get(mg["leftTable"]), data.get(mg["rightTable"])
            if L is None or R is None:
                err = "a data step failed"
            else:
                idx = {}
                for r in R:
                    idx.setdefault(str(r.get(mg["rightColumn"])), r)
                rows = []
                for l in L:
                    r = idx.get(str(l.get(mg["leftColumn"])), {})
                    rows.append({p["mergedName"]: (l if p["originalName"].startswith(f"[{mg['leftTable']}]") else r).get(p["originalName"].split("].", 1)[1])
                                 for p in q["projectRename"]})
                res["matched_right"] = sum(1 for l in L if str(l.get(mg["leftColumn"])) in idx)
        data[e["id"]] = rows
        res["ms"] = ms
        if err:
            res.update(status="ERROR", error=err)
            fails += 1
        elif rows:
            res.update(status="ROWS", rows=len(rows), sample=rows[:3])
        elif e["engine"] in ("arm", "arg"):
            # A management read answered 200 with an empty list: the list is the API's own answer, not a filtered query.
            res.update(status="EMPTY-API-LIST", empty_reason="the API answered with an empty list (HTTP 200)")
        else:
            ctrl = None
            if e.get("control"):
                c, cerr, _ = la(a.workspace, fill(e["control"], a.days, a.workspace_resource, sub), a.days)
                ctrl = cerr or (c[0] if c else None)
            res.update(status="EMPTY", control=e.get("control"), control_result=ctrl, expect_empty=e.get("expect_empty"))
            # The control decides what the empty result means. 0: the source table is absent or empty, so nothing could
            # show (the zero is real). N > 0: the source holds rows and this tile's filter matched none of them, which is a
            # finding to read (the entry's expect_empty says when that is the healthy answer). No control, or a control that
            # errors, leaves the zero unproven and fails the gate.
            n = None
            if isinstance(ctrl, dict):
                vals = [v for k, v in ctrl.items() if k != "TableName"]
                n = int(float(vals[0])) if vals and str(vals[0]) not in ("", "None") else None
            if n is None:
                res["status"] = "EMPTY-UNPROVEN"
                fails += 1
            else:
                res["status"] = "EMPTY-SOURCE-ABSENT" if n == 0 else "EMPTY-SOURCE-PRESENT"
                res["empty_reason"] = ("the control returned 0: the source is absent or empty, so the zero is real" if n == 0 else
                                       f"the control returned {n}: the source holds rows and none matched this tile"
                                       + (f" ({e['expect_empty']})" if e.get("expect_empty") else ""))
        results.append(res)
        print(f"{res['status']:15} {e['workbook']:10} {e['id']:20} {res.get('rows', '')} {res.get('error', '')[:160]}", flush=True)
    summary = {"workspace": a.workspace_resource, "days": a.days, "entries": len(results), "failures": fails,
               "by_status": {s: sum(1 for r in results if r["status"] == s) for s in {r["status"] for r in results}}, "results": results}
    if a.out:
        Path(a.out).write_text(json.dumps(summary, indent=1, default=str) + "\n")
    print(json.dumps(summary["by_status"]), "failures", fails)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
