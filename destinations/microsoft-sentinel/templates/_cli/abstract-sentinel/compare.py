#!/usr/bin/env python3
"""Assessment and comparison output for one Sentinel workspace: JSON for the installer, and an HTML page to show.

    python3 compare.py --workspace-resource <workspace resource id> [--days 7] [--out-dir DIR]
                       [--price-per-gb 4.3] [--reduction-pct 30] [--keep-pct 20]

It runs the entries of assessment-catalog.json (the same queries the four workbooks show), then reads the analytics rules,
hunting queries and automation rules from Azure Resource Manager to count what depends on Microsoft-only features and which
rules read each source family. Every number in the output carries a label: Measured (read from the tenant) or Modelled
(a list price or a rate you set, with its source). The Microsoft facts it quotes each carry their Microsoft Learn source; it
lists no Abstract claims.

Needs Python 3.9 or later (standard library only) and the Azure CLI signed in (`az login`) with Microsoft Sentinel Reader,
Log Analytics Reader and Reader on the subscription, and its log-analytics and resource-graph extensions. Reads only.

It runs from the folder the installer puts it in, beside the files it reads (assessment.json, source-coverage.json,
microsoft-facts.json and the two logo files), or from the source tree it is built from.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Installed: every file sits beside this one (the installer's folder). In the source tree they sit where they are built from.
INSTALLED = (HERE / "microsoft-facts.json").is_file()
if INSTALLED:
    CATALOG_FILE, FACTS_FILE, ASSETS = HERE / "assessment.json", HERE / "microsoft-facts.json", HERE
else:
    _SRC = HERE.parents[1] / "tools" / "sentinel-solution"
    sys.path.insert(0, str(_SRC / "content" / "workbooks"))
    CATALOG_FILE, FACTS_FILE, ASSETS = (HERE / "assessment-catalog.json", _SRC / "content" / "workbooks" / "facts" / "assessment-facts.json",
                                        _SRC / "brand" / "assets")
sys.path.insert(0, str(HERE))
import suite_gate as gate  # noqa: E402  (the same query runners the workbook gate uses)
import source_coverage as sc  # noqa: E402  (the Source coverage tab's recognition table and per-source cards)

# The Azure CLI by its full path: on Windows it is az.cmd, which subprocess does not find by the bare name.
AZ = shutil.which("az") or "az"
CATALOG = json.loads(CATALOG_FILE.read_text())
FACTS = json.loads(FACTS_FILE.read_text())
# Where each model value comes from when the run is not given it, and the option that sets it.
DEFAULT_SOURCES = {"PricePerGB": "Azure Retail Prices API, eastus, the report's default", "ReductionPct": "the report's default",
                   "KeepPct": "the report's default", "TimeRange": "time range"}
OPTIONS = {"PricePerGB": "--price-per-gb", "ReductionPct": "--reduction-pct", "KeepPct": "--keep-pct"}
METHOD = {"unparsed": "CEF: user, action and outcome all empty. Syslog: every field is in the message text. Custom tables: "
                      "rows with a RawData value. Forwarded Windows events: parsed by the agent.",
          "value_score": "35 for volume (against the largest source), 35 for the unparsed share, 30 for users and hosts touched "
                         "(against the source touching most). Rules are listed beside the score, not in it.",
          "abstract_line": "Only when the recognition table (source-coverage.json) names an Abstract integration that the snapshot "
                           "of Abstract's integration list shipped with it lists (generic collectors excluded)."}


def logo_svgs() -> str:
    """The official lockups, unchanged, inline at the run report's 40 px: black on a light page, white on a dark one."""
    out = ""
    for name, cls in (("abstract-logo-black.svg", "logo logo-light"), ("abstract-logo-white.svg", "logo logo-dark")):
        svg = (ASSETS / name).read_text().strip()
        out += svg.replace("<svg ", f'<svg class="{cls}" role="img" aria-label="Abstract Security" ', 1)
    return out


FAMILY_OF = [  # the same families as the workbooks (suite.FAMILY_CASE), for rule-to-table attribution
    ("Windows and endpoint", lambda t: t in ("SecurityEvent", "WindowsEvent", "Event", "WindowsFirewall", "SysmonEvent") or t.startswith(("ASimProcess", "ASimRegistry", "ASimFile"))),
    ("Defender and Microsoft 365", lambda t: t.startswith(("Device", "Email", "Identity")) or t in ("CloudAppEvents", "AlertInfo", "AlertEvidence", "UrlClickEvents", "OfficeActivity")),
    ("Azure and Entra ID", lambda t: t in ("AzureActivity", "AzureDiagnostics", "SigninLogs", "AADNonInteractiveUserSignInLogs", "AuditLogs", "AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs", "MicrosoftGraphActivityLogs") or t.startswith(("AZ", "Storage", "AKS"))),
    ("Network, CEF and Syslog", lambda t: t in ("CommonSecurityLog", "Syslog") or t.startswith(("ASimNetwork", "ASimDns", "ASimWeb", "AWSVPC"))),
    ("Custom and SaaS (_CL)", lambda t: t.endswith("_CL")),
    ("Sentinel and workspace", lambda t: t in ("SecurityAlert", "SecurityIncident", "SentinelHealth", "SentinelAudit", "Usage", "Operation", "Heartbeat")),
    ("Normalized (ASIM)", lambda t: t.startswith("ASim")),
]
MICROSOFT_ONLY_KINDS = {"Fusion", "MLBehaviorAnalytics", "MicrosoftSecurityIncidentCreation", "ThreatIntelligence"}


def family(table):
    return next((f for f, test in FAMILY_OF if test(table)), "Other")


def arm_list(rid, path, api):
    r = subprocess.run([AZ, "rest", "--method", "get", "--url", f"https://management.azure.com{rid}{path}?api-version={api}", "-o", "json"],
                       capture_output=True, text=True)
    return (json.loads(r.stdout).get("value", []), None) if r.returncode == 0 else ([], r.stderr.strip()[-300:])


def model_values(overrides):
    """The catalog's model values with the run's options over them. The catalog itself is never changed."""
    return {**CATALOG["defaults"], **{k: v for k, v in (overrides or {}).items() if v not in (None, "")}}


def parameters(overrides):
    """What the report states it used: each model value and where it came from."""
    given = {k for k, v in (overrides or {}).items() if v not in (None, "")}
    return {k: {"value": v, "label": "Modelled", "source": "entered by you" if k in given else DEFAULT_SOURCES.get(k, "the report's default")}
            for k, v in model_values(overrides).items()}


def run_catalog(ws_id, rid, days, overrides):
    sub = rid.split("/")[2]
    d = model_values(overrides)
    out = {}
    for e in CATALOG["entries"]:
        if e["engine"] == "la":
            rows, err, _ = gate.la(ws_id, gate.fill(e["query"], days, rid, sub, d), days)
        elif e["engine"] == "arg":
            rows, err = gate.arg(sub, gate.fill(e["query"], days, rid, sub, d))
        elif e["engine"] == "arm":
            rows, err = gate.arm(rid, json.loads(gate.fill(json.dumps(e["query"]), days, rid, sub, d)))
        else:
            continue
        out[e["id"]] = {"rows": rows or [], "error": err, "title": e["title"], "next_step": e["next_step"]}
    return out


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def assess(rid, days, overrides):
    ws = subprocess.run([AZ, "monitor", "log-analytics", "workspace", "show", "--ids", rid, "--query", "customerId", "-o", "tsv"],
                        capture_output=True, text=True).stdout.strip()
    res = run_catalog(ws, rid, days, overrides)
    rules, rules_err = arm_list(rid, "/providers/Microsoft.SecurityInsights/alertRules", "2024-03-01")
    searches, s_err = arm_list(rid, "/savedSearches", "2020-08-01")
    autos, a_err = arm_list(rid, "/providers/Microsoft.SecurityInsights/automationRules", "2024-03-01")
    installed, i_err = arm_list(rid, "/providers/Microsoft.SecurityInsights/contentPackages", "2024-03-01")
    hub_catalog, h_err = arm_list(rid, "/providers/Microsoft.SecurityInsights/contentProductPackages", "2024-03-01")
    tables, t_err = arm_list(rid, "/tables", "2022-10-01")
    tables_with_data = {r["Table"] for r in res.get("o-tables", {}).get("rows", [])} | {r["Table"] for r in res.get("c-vol-tables", {}).get("rows", [])}
    usage = {r["Table"]: num(r.get("Billable GB a day")) or 0.0 for r in res.get("c-vol-tables", {}).get("rows", [])}

    # Rules: kinds, MITRE, ASIM use, the tables each reads.
    rule_rows = []
    for r in rules:
        p = r.get("properties", {})
        q = p.get("query") or ""
        reads = sorted({t for t in re.findall(r"\b([A-Za-z][A-Za-z0-9_]+)\b", q) if t in tables_with_data})
        rule_rows.append({"name": p.get("displayName"), "kind": r.get("kind"), "enabled": p.get("enabled"),
                          "tactics": p.get("tactics") or [], "asim": bool(re.search(r"\b(_Im_|_ASim_|im[A-Z]\w+\(|ASim\w+Logs)", q)),
                          "reads": reads, "families": sorted({family(t) for t in reads})})
    enabled = [r for r in rule_rows if r["enabled"]]
    custom = [r for r in rule_rows if r["kind"] in ("Scheduled", "NRT")]
    hunting = [s for s in searches if (s.get("properties", {}).get("category") or "").lower().startswith("hunting")]
    functions = [s for s in searches if s.get("properties", {}).get("functionAlias")]
    port = {
        "custom_rules": {"value": len(custom), "label": "Measured", "what": "Scheduled and NRT rules: KQL over Microsoft tables, rewrite before their tables move"},
        "microsoft_only_rules": {"value": sum(1 for r in rule_rows if r["kind"] in MICROSOFT_ONLY_KINDS), "label": "Measured",
                                 "what": "Fusion, ML, Microsoft security incident creation and threat intelligence rules: run only in Sentinel"},
        "rules_on_asim": {"value": sum(1 for r in rule_rows if r["asim"]), "label": "Measured", "what": "Rules that call ASIM parsers or read ASim tables"},
        "hunting_queries": {"value": len(hunting), "label": "Measured", "what": "Hunting queries: KQL over Microsoft tables"},
        "workspace_functions": {"value": len(functions), "label": "Measured", "what": "Saved functions, ASIM and other parsers among them"},
        "automation_rules": {"value": len(autos), "label": "Measured", "what": "Automation rules: Sentinel incident automation"},
        "playbooks": {"value": sum(1 for r in res.get("o-logic-apps", {}).get("rows", []) if str(r.get("Sentinel trigger")).lower() == "true"),
                      "label": "Measured", "what": "Logic Apps started by Sentinel"},
    }
    for r in res.get("a-port-data", {}).get("rows", []):
        port[re.sub(r"\W+", "_", r["Item"].lower()).strip("_")] = {"value": num(r.get("Count")), "gb_a_day": num(r.get("GB a day")),
                                                                     "label": "Measured", "what": r.get("Why")}

    routing = []
    for r in res.get("c-routing", {}).get("rows", []):
        fam = r["Family"]
        fam_rules = [x for x in enabled if fam in x["families"]]
        routing.append({"family": fam, "gb_a_day": {"value": num(r["GB a day"]), "label": "Measured"},
                        "usd_a_month": {k: {"value": num(r.get(k)), "label": "Modelled"} for k in
                                        ("Vendor or ASIM table, Analytics", "Abstract custom table, Analytics", "Basic plan", "Auxiliary plan", "Data lake tier only")},
                        "enabled_rules_reading_it": {"value": len(fam_rules), "label": "Measured", "examples": [x["name"] for x in fam_rules[:5]]},
                        "gives_up": r.get("Gives up when moved off Analytics")})

    scen = [{"scenario": r["Scenario"], "gb_a_day_analytics": {"value": num(r["GB a day into Analytics"]), "label": "Modelled from measured volume"},
             "gb_a_day_auxiliary": {"value": num(r["GB a day into Auxiliary"]), "label": "Modelled"},
             "usd_a_month": {"value": num(r["USD a month (Modelled)"]), "label": "Modelled"},
             "change_vs_today": {"value": num(r["Change vs today"]), "label": "Modelled"}, "changes": r["Changes"]}
            for r in res.get("c-scenarios", {}).get("rows", [])]
    # Scenario 4 (phased), with the measured volume and the rules each step touches.
    big = sorted(routing, key=lambda x: -(x["gb_a_day"]["value"] or 0))
    phased = [
        {"step": 1, "do": "Reduce and shape before ingest (scenario 1)", "affects_gb_a_day": {"value": round(sum(usage.values()), 3), "label": "Measured"},
         "move_first": "Nothing: every table and rule stays where it is."},
        {"step": 2, "do": "Move detections for the largest families, then send findings and only the raw data rules still need (scenario 2)",
         "affects_gb_a_day": {"value": round(sum((x["gb_a_day"]["value"] or 0) for x in big if x["family"] not in ("Defender and Microsoft 365", "Sentinel and workspace")), 3), "label": "Measured"},
         "move_first": {"custom_rules": port["custom_rules"]["value"], "hunting_queries": port["hunting_queries"]["value"],
                        "automation_rules": port["automation_rules"]["value"], "label": "Measured"}},
        {"step": 3, "do": "Optionally retire Sentinel ingestion for the moved families; keep Defender and free tables in Sentinel",
         "affects_gb_a_day": {"value": round(sum(v for t, v in usage.items() if family(t) not in ("Defender and Microsoft 365", "Sentinel and workspace")), 3), "label": "Measured"},
         "move_first": {"playbooks": port["playbooks"]["value"], "microsoft_only_rules_that_stay": port["microsoft_only_rules"]["value"], "label": "Measured"}},
    ]
    score = [{"check": r["Check"], "value": num(r["Value"]), "unit": r["Unit"], "score": r["Score"], "next_step": r["Next step"], "label": "Measured"}
             for r in res.get("a-score", {}).get("rows", [])]
    no_tactic = sum(1 for r in enabled if not r["tactics"] and r["kind"] in ("Scheduled", "NRT"))
    score.append({"check": "Enabled custom rules with a MITRE tactic", "value": len([r for r in enabled if r["tactics"]]), "unit": f"of {len(enabled)} enabled",
                  "score": "Pass" if no_tactic == 0 else "Watch", "next_step": "Keep" if no_tactic == 0 else f"Add tactics to {no_tactic} rules",
                  "label": "Measured"})
    roles = [{"role": r["Role"], "measure": r["Measure"], "value": num(r["Value"]), "label": r["Label"]} for r in res.get("c-compare", {}).get("rows", [])]
    dup = {"exact_copies": [r for r in res.get("c-dup-within", {}).get("rows", []) if (num(r.get("Extra copies")) or 0) > 0],
           "pairs": res.get("c-dup-pairs", {}).get("rows", []), "alerts": res.get("c-dup-alerts", {}).get("rows", []),
           "portal": res.get("c-dup-portal", {}).get("rows", []), "label": "Measured"}
    coverage = source_coverage(ws, rid, days, res, rules, searches, installed, hub_catalog, tables)
    return {
        "workspace": rid, "days": days, "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "parameters": parameters(overrides),
        "comparison": roles, "scenarios": scen, "phased": phased, "routing": routing, "portability": port, "scorecard": score,
        "duplication": dup, "source_coverage": coverage,
        "microsoft_facts": FACTS["microsoft_facts"],
        "errors": {k: v["error"] for k, v in res.items() if v["error"]} | ({"alertRules": rules_err} if rules_err else {})
                  | ({"savedSearches": s_err} if s_err else {}) | ({"automationRules": a_err} if a_err else {})
                  | ({"contentPackages": i_err} if i_err else {}) | ({"contentProductPackages": h_err} if h_err else {})
                  | ({"tables": t_err} if t_err else {}),
    }


def source_coverage(ws, rid, days, res, rules, searches, installed, hub_catalog, tables=()):
    """The Source coverage section: the tab's per-source rows joined with rules, hunting queries, parsers and Content hub."""
    rows = lambda i: res.get(i, {}).get("rows", [])  # noqa: E731
    cov = sc.assess(rows("a-cov-data"), rules, searches, installed, hub_catalog, rows("a-cov-identity"), rows("a-cov-blast"),
                    rows("a-cov-partial"))
    # An empty tile is a claim: each one carries its control's answer, 0 meaning the data it reads is absent.
    controls = {}
    for tile, q in (("a-cov-data", sc.SOURCE_CONTROL), ("a-cov-identity", sc.REFERENCE_CONTROL), ("a-cov-silent", sc.HOST_CONTROL),
                    ("a-cov-partial", sc.SOURCE_CONTROL)):
        if not rows(tile):
            c, err, _ = gate.la(ws, gate.fill(q, days, rid, rid.split("/")[2]), days)
            controls[tile] = {"control": q, "result": None if err or not c else int(float(c[0].get("Count", 0))), "error": err}
    cov.update({
        "kpi": [{"metric": r["Metric"], "value": num(r["Value"]), "label": "Measured"} for r in rows("a-cov-kpi")],
        "collection_gaps": {"partial": [{"source": r["Source"], "gap": r["Gap"], "events": num(r["Events"]), "actions": r.get("Actions", ""),
                                         "admin_or_signin_pct": num(r.get("Admin or sign-in %")), "next_step": r["Next step"], "label": "Measured"}
                                        for r in rows("a-cov-partial")],
                            "silent_hosts": [{"host": r["Host"], "seen_in": r["Seen in"], "next_step": r["Next step"], "label": "Measured"}
                                             for r in rows("a-cov-silent")]},
        "empty_controls": controls,
        # Custom tables still fed by the retired HTTP Data Collector API (or the legacy agent): Tables API subtype Classic.
        "classic_tables": {"tables": [{"table": x.get("name"), "plan": (x.get("properties") or {}).get("plan"),
                                       "retention_days": (x.get("properties") or {}).get("retentionInDays")}
                                      for x in tables if ((x.get("properties") or {}).get("schema") or {}).get("tableSubType") == "Classic"],
                           "custom_tables_checked": {"value": sum(1 for x in tables if ((x.get("properties") or {}).get("schema") or {}).get("tableType") == "CustomLog"),
                                                     "label": "Measured"},
                           "label": "Measured (Tables API)", "microsoft_sources": sc.CLASSIC_SOURCES},
        "see_also": sc.SOC_OPTIMIZATION,
        "method": dict(METHOD),
    })
    return cov


def coverage_html(c, e, v):
    """The Source coverage section of the page: recommended next steps, one card per source, then the collection gaps."""
    if not c:
        return []

    def card(s):
        sol = s["solution"]
        ships = sol.get("ships") or {}
        det = [f"{s['rules_reading_it']['value']} analytics rules and {s['hunting_reading_it']['value']} hunting queries in this workspace read it "
               "<span class='lab measured'>Measured</span>"]
        if sol.get("name"):
            det.append(f"The {e(sol['name'])} Content hub solution ({'installed' if sol.get('installed') else 'not installed'}) ships "
                       f"{ships.get('AnalyticsRule', 0)} analytics rules, {ships.get('HuntingQuery', 0)} hunting queries and "
                       f"{ships.get('Parser', 0)} parsers <span class='lab measured'>Measured</span>")
        if s["parsers_in_workspace"]["value"]:
            det.append("Parsers here that read it: " + e(", ".join(s["parsers_in_workspace"]["value"])))
        idj = s["identity_join"]
        joins = (f"{idj['users_matched']} of {idj['users']} users and {idj['hosts_matched']} of {idj['hosts']} hosts match "
                 "<span class='lab measured'>Measured</span>") if "users" in idj else e(idj["label"])
        parsed = s["parsed_into"]
        parsed_txt = "not measured for this table" if parsed is None else (", ".join(parsed) or "none of user, host, IP, action, outcome")
        b = s["blast_radius"]
        gap = s.get("collection_gap")
        return (f"<div class='card'><h3>{s['rank']}. {e(s['source'])} <small>{e(s['table'])}</small></h3>"
                f"<p class='nums'>{sc.gb(s['gb_a_day']['value'])} GB a day · {v(s['unparsed_pct'])}% unparsed · value score {v(s['value_score'])}</p>"
                f"<h4>Parsed into these fields</h4><p>{e(parsed_txt)}</p>"
                f"<h4>Joins your identity and asset data</h4><p>{joins}</p>"
                f"<h4>Detections and correlations this enables</h4><p>{'<br>'.join(det)}</p>"
                f"<h4>Blast radius</h4><p>{b['users']} users and {b['hosts']} hosts touched <span class='lab measured'>Measured</span>"
                + (f"<br><small>Top users: {e(b['top_users'])}</small>" if b["top_users"] else "")
                + (f"<br><small>Top hosts: {e(b['top_hosts'])}</small>" if b["top_hosts"] else "") + "</p>"
                + (f"<h4>Collection gap</h4><p>{e(gap['gap'])}: {e(gap['next_step'])}</p>" if gap else "")
                + f"<p class='abs'>{e(s['abstract'])}</p></div>")

    cl = c.get("classic_tables") or {"tables": [], "microsoft_sources": sc.CLASSIC_SOURCES, "custom_tables_checked": {"value": None}}
    classic = ("<h3>Custom tables on the retired HTTP Data Collector API</h3><p>A classic custom table (table subtype Classic) is fed by "
               "the HTTP Data Collector API or the legacy agent, not through a data collection rule. Microsoft's sources conflict on what "
               "happens to these tables after 2026-09-14:</p><ul>" +
               "".join(f"<li><a href='{e(s['url'])}'>{e(s['who'])}</a> (page dated {e(s['page_date'])}, read {e(s['retrieved'])}) says "
                       f"{e(s['says'])}.</li>" for s in cl["microsoft_sources"]) + "</ul>" +
               (table(["Table", "Plan", "Retention (days)"], [[e(str(x[k])) if x[k] is not None else "not stated" for k in ("table", "plan", "retention_days")]
                                                               for x in cl["tables"]])
                if cl["tables"] else f"<p>No classic custom table: all {cl['custom_tables_checked']['value']} custom tables here are fed through a "
                                     "data collection rule. <span class='lab measured'>Measured</span></p>"))
    ctl = "".join(f"<li>{e(k)}: " + ("the control could not run, so the empty result is unconfirmed" if x["result"] is None
                                      else f"control returned {e(str(x['result']))}")
                  + (" (the data it reads is absent, so the empty result is real)" if x["result"] == 0 else "")
                  + "</li>" for k, x in c.get("empty_controls", {}).items())
    return [
        "<h2>Source coverage</h2>",
        "<p>Sources on generic ingestion (CEF, Syslog, forwarded Windows events, custom tables), ranked by value. "
        + e(c["method"]["value_score"]) + " Unparsed: " + e(c["method"]["unparsed"]) + "</p>",
        f"<p>{e(sc.SOC_OPTIMIZATION)} Data stored twice is in the Duplicate data section above.</p>",
        "<p>" + " · ".join(f"{e(k['metric'])}: " + (f"{sc.gb(k['value'])} <span class='lab measured'>Measured</span>" if k["metric"].startswith("GB") else v(k))
                           for k in c.get("kpi", [])) + "</p>",
        "<h3>Recommended next steps</h3><ol>" + "".join(f"<li><strong>{e(r['source'])}</strong>: {e(r['do'])}. <small>{e(r['why'])} "
                                                       "<span class='lab measured'>Measured</span></small></li>" for r in c["recommended_next_steps"]) + "</ol>",
        "<div class='cards'>" + "".join(card(s) for s in c["sources"]) + "</div>",
        "<h3>Collection gaps: sources sending part of their events</h3>",
        table(["Source", "Gap", "Events", "Actions seen", "Next step"], [[e(g["source"]), e(g["gap"]), v({"value": g["events"], "label": "Measured"}),
                                                                       e(g["actions"]), e(g["next_step"])] for g in c["collection_gaps"]["partial"]])
        if c["collection_gaps"]["partial"] else "<p>No source sends only part of its events.</p>",
        "<h3>Collection gaps: hosts that send no logs</h3>",
        table(["Host", "Seen in", "Next step"], [[e(h["host"]), e(h["seen_in"]), e(h["next_step"])] for h in c["collection_gaps"]["silent_hosts"]])
        if c["collection_gaps"]["silent_hosts"] else "<p>No host in Heartbeat, DeviceInfo or sign-in data is missing from the logs.</p>",
        classic,
        ("<p class='small'>Empty results and their controls:</p><ul class='small'>" + ctl + "</ul>") if ctl else "",
    ]


# The Phased plan's "Move first" counts, in words: (singular, plural, verb after the count or "").
MOVE_FIRST_WORDS = {"custom_rules": ("custom rule", "custom rules", ""), "hunting_queries": ("hunting query", "hunting queries", ""),
                    "automation_rules": ("automation rule", "automation rules", ""), "playbooks": ("playbook", "playbooks", ""),
                    "microsoft_only_rules_that_stay": ("Microsoft-only rule", "Microsoft-only rules", "stay")}


def move_first_words(m, e):
    """A step's "Move first": its sentence as given, or its counts as words with the step's label as the report's badge,
    e.g. "6 custom rules, 4 hunting queries and 3 automation rules Measured". The JSON keeps the dict."""
    if not isinstance(m, dict):
        return e(str(m))
    parts = []
    for k, n in m.items():
        if k == "label":
            continue
        one, many, verb = MOVE_FIRST_WORDS.get(k, (k.replace("_", " "), k.replace("_", " "), ""))
        if n is None:
            txt = f"{many}: no data"
        elif n == 0:
            txt = f"no {many}"
        else:
            n = int(n) if float(n).is_integer() else n
            txt = f"{n} {one if n == 1 else many}" + (f" {verb + ('s' if n == 1 else '')}" if verb else "")
        parts.append(e(txt))
    words = (", ".join(parts[:-1]) + " and " + parts[-1]) if len(parts) > 1 else "".join(parts) or "Nothing"
    words = words[:1].upper() + words[1:]
    lab = m.get("label") or ""
    # The same badge v() puts after a labelled value.
    return words + (f" <span class='lab {e(lab.split()[0].lower())}'>{e(lab)}</span>" if lab else "")


def priced_at(p):
    """The model values the scenarios used, each with where it came from, e.g. "Priced at USD 4.3 a GB into Analytics
    (Azure Retail Prices API, eastus, the report's default), 30% reduction (...) and 20% of raw events kept (...)"."""
    def e(s):
        return html.escape(s, quote=False)

    def one(k, fmt):
        x = p.get(k) or {}
        return f"{fmt.format(e(str(x.get('value', CATALOG['defaults'].get(k)))))} ({e(x.get('source') or DEFAULT_SOURCES[k])})"
    return ("Priced at " + one("PricePerGB", "USD {} a GB into Analytics") + ", " + one("ReductionPct", "{}% reduction") + " and "
            + one("KeepPct", "{}% of raw events kept") + ". Auxiliary is priced at the Azure retail rate in the query. "
            "Change them with --price-per-gb, --reduction-pct and --keep-pct.")


def table(head, rows):
    e = html.escape
    return ("<table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" +
            "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>")


def page(a):
    e = html.escape

    def v(x):
        if isinstance(x, dict):
            val, lab = x.get("value"), x.get("label", "")
            val = "no data" if val is None else (f"{val:,.2f}".rstrip("0").rstrip(".") if isinstance(val, float) else e(str(val)))
            return f"{val} <span class='lab {e(lab.split()[0].lower()) if lab else ''}'>{e(lab)}</span>"
        return e(str(x))

    def table(head, rows):
        return ("<table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" +
                "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>")

    parts = [
        f"<header>{logo_svgs()}<div class='titles'><h1>Sentinel assessment</h1>"
        f"<p>{e(a['workspace'].split('/')[-1])} · last {a['days']} days · {e(a['generated_utc'])}</p></div></header>",
        "<h2>The workspace in four roles</h2>",
        table(["Role", "Measured or modelled"],
              [[e(role), "<br>".join(f"{e(r['measure'])}: {v(r)}" for r in a["comparison"] if r["role"] == role)]
               for role in ("Data pipeline", "Detections", "SIEM storage", "SOC automation")]),
        "<h2>Scenarios</h2>", f"<p class='small'>{priced_at(a.get('parameters') or {})}</p>", table(["Scenario", "GB a day, Analytics", "GB a day, Auxiliary", "USD a month", "Change", "What changes"],
                                    [[e(s["scenario"]), v(s["gb_a_day_analytics"]), v(s["gb_a_day_auxiliary"]), v(s["usd_a_month"]), v(s["change_vs_today"]), e(s["changes"])] for s in a["scenarios"]]),
        "<h3>Phased plan</h3>", table(["Step", "Do", "Volume it affects (GB a day)", "Move first"],
                                      [[str(p["step"]), e(p["do"]), v(p["affects_gb_a_day"]), move_first_words(p["move_first"], e)] for p in a["phased"]]),
        "<h2>Routing options per source family</h2>", table(["Family", "GB a day", "Analytics", "Basic", "Auxiliary", "Data lake", "Enabled rules reading it", "Gives up"],
            [[e(r["family"]), v(r["gb_a_day"]), v(r["usd_a_month"]["Vendor or ASIM table, Analytics"]), v(r["usd_a_month"]["Basic plan"]),
              v(r["usd_a_month"]["Auxiliary plan"]), v(r["usd_a_month"]["Data lake tier only"]), v(r["enabled_rules_reading_it"]), e(r["gives_up"] or "")] for r in a["routing"]]),
        "<h2>Portability</h2>", table(["Item", "Count", "Why it matters"], [[e(k.replace('_', ' ')), v(x), e(x.get("what") or "")] for k, x in a["portability"].items()]),
        "<h2>SOC scorecard</h2>", table(["Check", "Value", "Score", "Next step"], [[e(s["check"]), v(s) + " " + e(s["unit"]), e(s["score"]), e(s["next_step"])] for s in a["scorecard"]]),
        "<h2>Duplicate data</h2>", table(["Pair", "Matched", "Tables present", "Next step"],
            [[e(p.get("Pair", "")), e(str(p.get("Matched", ""))), e(p.get("Tables present", "")), e(p.get("Next step", ""))] for p in a["duplication"]["pairs"]]),
        "<p>Exact copies inside one table: " + (", ".join(f"{e(r['Table'])} {e(str(r['Extra copies']))}" for r in a["duplication"]["exact_copies"]) or "none found") + " <span class='lab measured'>Measured</span></p>",
        *coverage_html(a.get("source_coverage"), e, v),
        "<h2>Microsoft billing facts used</h2><ul>" + "".join(f"<li>{e(f['fact'])} <a href='{e(f['url'])}'>source</a> ({e(f['page_date'])}, retrieved {e(f['retrieved'])})</li>" for f in a["microsoft_facts"]) + "</ul>",
        "<p class='small'>Measured: read from this workspace or from the Abstract API. Modelled: list prices (Azure Retail Prices API) or a rate you set.</p>",
    ]
    css = """:root{--bg:#ffffff;--fg:#060608;--pink:#FF216B;--mid:#E8005D;--deep:#C2004C;--teal:#01e69d;--amber:#f5c61e;--blue:#2e9bf0;--line:#e4e4ea}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#060608;--fg:#ffffff;--line:#2a2a33}}
:root[data-theme="dark"]{--bg:#060608;--fg:#ffffff;--line:#2a2a33}
body{background:var(--bg);color:var(--fg);font-family:Barlow,system-ui,sans-serif;margin:0 auto;max-width:1100px;padding:24px 16px}
h1,h2,h3{font-family:'Barlow Semi Condensed',Barlow,sans-serif}h2{border-bottom:2px solid var(--pink);padding-bottom:4px;margin-top:32px}
header{display:flex;gap:14px 28px;align-items:center;flex-wrap:wrap;border-bottom:4px solid #FF216B;padding-bottom:14px}
header .logo{height:40px;width:auto;max-width:100%;flex:0 0 auto;display:block}header .logo-dark{display:none}
header .logo.logo-dark{height:21.2px;padding:8.6px 11.3px 10.2px 10px;box-sizing:content-box}
header .titles{flex:1 1 320px;min-width:0}header h1{margin:0;overflow-wrap:anywhere}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]) header .logo-light{display:none}:root:not([data-theme="light"]) header .logo-dark{display:block}}header p{margin:0;opacity:.7}
:root[data-theme="dark"] header .logo-light{display:none}:root[data-theme="dark"] header .logo-dark{display:block}
h2,h3,h4{break-after:avoid;page-break-after:avoid}.keep{break-inside:avoid;page-break-inside:avoid}
@media print{table{display:table;overflow:visible}tr,.card{break-inside:avoid;page-break-inside:avoid}}
table{border-collapse:collapse;width:100%;font-size:14px;display:block;overflow-x:auto}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{color:var(--deep)}.lab{font-family:'JetBrains Mono',monospace;font-size:11px;padding:1px 5px;border-radius:4px;border:1px solid var(--line)}
.lab.measured{color:var(--teal);border-color:var(--teal)}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:12px}.card{border:1px solid var(--line);border-left:4px solid var(--pink);border-radius:6px;padding:10px 14px}
.card h3{margin:0 0 4px}.card h4{margin:10px 0 2px;font-size:13px;color:var(--deep)}.card p{margin:0;font-size:14px}.card .abs{margin-top:10px;font-weight:600}.nums{opacity:.8}.lab.modelled{color:var(--amber);border-color:var(--amber)}.small{font-size:12px;opacity:.7}a{color:var(--blue)}"""
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Sentinel assessment</title><link rel='preconnect' href='https://fonts.googleapis.com'>"
            "<link href='https://fonts.googleapis.com/css2?family=Barlow:wght@400;600&family=Barlow+Semi+Condensed:wght@600&family=JetBrains+Mono&display=swap' rel='stylesheet'>"
            f"<style>{css}</style></head><body>" + "\n".join(parts) + "</body></html>\n")


def _number(lo, hi):
    """An option's value as a plain decimal string within [lo, hi]: it is written into the queries, so nothing else passes."""
    def check(text):
        if not re.fullmatch(r"\d{1,6}(\.\d{1,6})?", text or "") or not lo <= float(text) <= hi:
            raise argparse.ArgumentTypeError(f"a number from {lo:g} to {hi:g}, such as {hi / 2:g} (got '{text}')")
        return text
    return check


def parse_args(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace-resource", required=True)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--out-dir", type=Path, default=Path("."))
    ap.add_argument("--price-per-gb", type=_number(0, 1000), help="USD a GB into Analytics (default 4.3)")
    ap.add_argument("--reduction-pct", type=_number(0, 100), help="percent of volume removed before ingest (default 30)")
    ap.add_argument("--keep-pct", type=_number(0, 100), help="percent of raw events kept in Sentinel in scenario 2 (default 20)")
    return ap.parse_args(argv)


def main():
    a = parse_args()
    over = {k: v for k, v in {"PricePerGB": a.price_per_gb, "ReductionPct": a.reduction_pct, "KeepPct": a.keep_pct}.items() if v}
    result = assess(a.workspace_resource, a.days, over)
    a.out_dir.mkdir(parents=True, exist_ok=True)
    (a.out_dir / "assessment.json").write_text(json.dumps(result, indent=1, default=str) + "\n")
    (a.out_dir / "assessment.html").write_text(page(result))
    print(json.dumps({"out": str(a.out_dir), "errors": result["errors"], "scorecard": len(result["scorecard"]),
                      "routing": len(result["routing"]), "portability": len(result["portability"])}))


if __name__ == "__main__":
    main()
