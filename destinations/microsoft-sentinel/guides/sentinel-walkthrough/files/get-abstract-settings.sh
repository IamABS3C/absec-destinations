#!/usr/bin/env bash
# Write every value the Abstract "Azure Sentinel Destination" needs, with where each one is in the Azure portal, to
# abstract-sentinel-settings.csv and abstract-sentinel-settings.json. Run it in Azure Cloud Shell (Bash) or anywhere
# `az` is signed in. It reads Azure only; it writes nothing to Azure or Abstract.
#
# After the ARM or Bicep deployment (reads the deployment's outputs, including one row set per lane family rule):
#   get-abstract-settings.sh --resource-group RG --deployment azure-destination-sentinel-solution --app-name APP
#
# After a manual setup (reads the endpoint and the rules by name):
#   get-abstract-settings.sh --resource-group RG --dce abstract-dce --dcr abstract-dcr [--dcr abstract-dcr-csl ...] --app-name APP
#
# --app-name is the Entra app Abstract signs in as (display name); --client-id GUID can be given instead.
# --out DIR (default: the current folder).
# The client secret is never read or written: the file says where to find it.
set -euo pipefail

usage() { sed -n '2,14p' "$0" >&2; exit 2; }
die() { echo "error: $*" >&2; exit 1; }

rg=""; dep=""; dce=""; dcrs=(); app=""; client_id=""; out="."
while [ $# -gt 0 ]; do
  case "$1" in
    --resource-group) rg="${2:-}"; shift 2 || usage ;;
    --deployment) dep="${2:-}"; shift 2 || usage ;;
    --dce) dce="${2:-}"; shift 2 || usage ;;
    --dcr) dcrs+=("${2:-}"); shift 2 || usage ;;
    --app-name) app="${2:-}"; shift 2 || usage ;;
    --client-id) client_id="${2:-}"; shift 2 || usage ;;
    --out) out="${2:-}"; shift 2 || usage ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done
[ -n "$rg" ] || die "--resource-group is required"
if [ -n "$dep" ] && [ ${#dcrs[@]} -gt 0 ]; then die "give --deployment or --dcr, not both"; fi
if [ -z "$dep" ] && { [ -z "$dce" ] || [ ${#dcrs[@]} -eq 0 ]; }; then die "give --deployment, or --dce and at least one --dcr"; fi
[ -n "$app" ] || [ -n "$client_id" ] || die "give --app-name or --client-id"
command -v az >/dev/null || die "az is not installed; use Azure Cloud Shell"

tenant_id="$(az account show --query tenantId -o tsv)" || die "az is not signed in; run az login"
if [ -z "$client_id" ]; then
  n="$(az ad app list --display-name "$app" --query "length(@)" -o tsv)" || die "could not search Entra for '$app'"
  [ "$n" = "1" ] || die "$n Entra apps are named '$app'; pass --client-id instead"
  client_id="$(az ad app list --display-name "$app" --query "[0].appId" -o tsv)"
else
  app="$(az ad app show --id "$client_id" --query displayName -o tsv 2>/dev/null || echo "$client_id")"
fi

# One JSON line per Abstract destination: {destination, rule, endpoint, rule_id, stream}
rows="$(mktemp)"; trap 'rm -f "$rows"' EXIT
if [ -n "$dep" ]; then
  az deployment group show -g "$rg" -n "$dep" --query "{o: properties.outputs, p: properties.parameters}" -o json > "$rows.out" \
    || die "could not read deployment '$dep' in '$rg' (deploy.sh and the guides name it azure-destination-sentinel-solution)"
  python3 - "$rows.out" "$rg" > "$rows" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])) or {}
o, prm = d.get("o") or {}, d.get("p") or {}
v = lambda k: (o.get(k) or {}).get("value")
# The template's defaults, used when the deployment did not set the name.
rule_name = (prm.get("dataCollectionRuleName") or {}).get("value") or "abstract-dcr"
dce_name = (prm.get("dataCollectionEndpointName") or {}).get("value") or "abstract-dce"
main = v("abstractDestination") or {}
if not main.get("data_collection_rule_id"):
    sys.exit("the deployment has no abstractDestination output: was the data plane deployed (deployDataPlane)?")
print(json.dumps({"destination": "Main rule (catch-all and every lane not in a family)", "rule": rule_name, "dce": dce_name,
                  "endpoint": main["data_collection_endpoint"], "rule_id": main["data_collection_rule_id"],
                  "stream": main["log_stream_name"]}))
for f in v("laneDataCollectionRules") or []:
    if f:
        print(json.dumps({"destination": f"Lane family {f['family']}", "rule": f.get("data_collection_rule_name", ""), "dce": dce_name,
                          "endpoint": f["data_collection_endpoint"], "rule_id": f["data_collection_rule_id"],
                          "stream": f["log_stream_name"]}))
PY
  rm -f "$rows.out"
else
  endpoint="$(az monitor data-collection endpoint show -g "$rg" -n "$dce" --query logsIngestion.endpoint -o tsv)" \
    || die "no Data Collection Endpoint '$dce' in '$rg'"
  for r in "${dcrs[@]}"; do
    az monitor data-collection rule show -g "$rg" -n "$r" -o json > "$rows.r" || die "no Data Collection Rule '$r' in '$rg'"
    python3 - "$rows.r" "$r" "$endpoint" "$dce" >> "$rows" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); name, endpoint = sys.argv[2], sys.argv[3]
p = d.get("properties", d)
streams = sorted((p.get("streamDeclarations") or d.get("streamDeclarations") or {}).keys())
fam = (d.get("tags") or {}).get("abstract-lane-family", "")
print(json.dumps({"destination": f"Lane family {fam}" if fam else f"Rule {name}", "rule": name, "dce": sys.argv[4], "endpoint": endpoint,
                  "rule_id": p.get("immutableId") or d.get("immutableId") or "",
                  "stream": streams[0] if len(streams) == 1 else " | ".join(streams)}))
PY
  done
  rm -f "$rows.r"
fi

mkdir -p "$out"
TENANT="$tenant_id" CLIENT="$client_id" APP="$app" RG="$rg" OUT="$out" python3 - "$rows" <<'PY'
import csv, json, os, sys
E = os.environ
dests = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
app, rg = E["APP"], E["RG"]

def where(key, d):
    rule, dce = d["rule"], d["dce"]
    return {
      "client_id": (f"Microsoft Entra admin center > App registrations > {app} > Overview > Application (client) ID",
                    f"az ad app list --display-name '{app}' --query [0].appId -o tsv"),
      "client_secret": (f"Microsoft Entra admin center > App registrations > {app} > Certificates & secrets > Client secrets > "
                        "Value. Azure shows it only when it is created: if nobody saved it, add a new secret there. If the "
                        "deployment stored it in Key Vault: Key vaults > <vault> > Secrets.",
                        "Not readable after creation. az ad app credential reset --id <client id> --append creates a new one."),
      "tenant_id": ("Microsoft Entra admin center > Overview > Tenant ID (the same value as the app's Directory (tenant) ID)",
                    "az account show --query tenantId -o tsv"),
      "data_collection_rule_id": (f"Azure portal > Monitor > Data Collection Rules > {rule} > Overview > JSON View > immutableId "
                                  "(starts with dcr-)",
                                  f"az monitor data-collection rule show -g {rg} -n {rule} --query immutableId -o tsv"),
      "data_collection_endpoint": (f"Azure portal > Monitor > Data Collection Endpoints > {dce} > Overview > Logs Ingestion "
                                   "(ends in .ingest.monitor.azure.com)",
                                   f"az monitor data-collection endpoint show -g {rg} -n {dce} --query logsIngestion.endpoint -o tsv"),
      "log_stream_name": (f"Azure portal > Monitor > Data Collection Rules > {rule} > Overview > JSON View > streamDeclarations "
                          "(the key, for example Custom-AbstractEventLogs_CL)",
                          f"az monitor data-collection rule show -g {rg} -n {rule} --query \"keys(streamDeclarations)\" -o tsv"),
    }[key]

FIELDS = [  # (Abstract step, Abstract field label, manifest key, value)
  ("Authentication", "Client ID", "client_id", lambda d: E["CLIENT"]),
  ("Authentication", "Client Secret Value", "client_secret", lambda d: "(not written to this file: see where to find it)"),
  ("Authentication", "Application Tenant ID", "tenant_id", lambda d: E["TENANT"]),
  ("Azure Monitor Details", "Data Collection Rule ID", "data_collection_rule_id", lambda d: d["rule_id"]),
  ("Azure Monitor Details", "Data Collection Endpoint", "data_collection_endpoint", lambda d: d["endpoint"]),
  ("Azure Monitor Details", "Log Stream Name", "log_stream_name", lambda d: d["stream"]),
]
records = []
for i, d in enumerate(dests, 1):
    for step, label, key, val in FIELDS:
        portal, cli = where(key, d)
        records.append({"destination": i, "destination_for": d["destination"], "abstract_step": step,
                        "abstract_field": label, "abstract_key": key, "value": val(d),
                        "where_in_azure_portal": portal, "read_it_with_az": cli})
base = os.path.join(E["OUT"], "abstract-sentinel-settings")
with open(base + ".csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(records[0])); w.writeheader(); w.writerows(records)
json.dump({"integration": "Azure Sentinel Destination", "where_in_abstract": "Pipelines > Integrations > Available > "
           "Azure Sentinel Destination", "destinations": len(dests), "fields": records}, open(base + ".json", "w"), indent=2)
for i, d in enumerate(dests, 1):
    print(f"\nDestination {i}: {d['destination']}")
    for r in records:
        if r["destination"] == i:
            print(f"  {r['abstract_field']:<26} {r['value']}")
print(f"\nWrote {base}.csv and {base}.json ({len(dests)} destination(s), {len(records)} rows).")
if len(dests) > 1:
    print("Create one Abstract destination per row set and route only that family's sources to it.")
PY
