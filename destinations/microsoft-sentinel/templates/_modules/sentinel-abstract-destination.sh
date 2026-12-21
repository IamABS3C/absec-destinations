#!/usr/bin/env bash
# =============================================================================
#  Abstract Security - create or update the Abstract "Azure Sentinel Destination" configurations from a deployment
#
#  Runs inside Microsoft.Resources/deploymentScripts (AzureCLI) as a user-assigned identity that holds Key Vault
#  Secrets User on the Abstract API key secret (and on the app's client secret when that is in Key Vault). The same
#  logic and checks as azure-destination-sentinel-solution/scripts/connect-abstract.sh, for every destination at once
#  (the main rule and each lane family rule):
#    - an existing configuration with the exact name is updated in place (PATCH, its active state kept); otherwise one
#      is created (active as ABSTRACT_ACTIVE says);
#    - every page of results is read, and a name that matches more than one configuration stops the script;
#    - a configuration with the name that is not an Azure Sentinel Destination is never touched;
#    - the integration id is pinned unless ABSTRACT_INTEGRATION_ID is "latest";
#    - after the write, the five non-secret parameters are read back and compared.
#  It creates no route. Secrets live in process memory only: they are never printed, never on a command line, and are
#  removed (raw, JSON-escaped and URL-encoded) from any API error text before it is shown.
#
#  Environment (set by the template):
#    ABSTRACT_API          https base URL of the Abstract API
#    ABSTRACT_VENDOR       vendor account id (X-AS-Vendor-Account-ID)
#    ABSTRACT_INTEGRATION_ID  default.azure_sentinel_destination.<version>, or latest
#    ABSTRACT_ACTIVE       true or false, for a NEW configuration
#    DESTINATIONS          JSON list of {name, tenant_id, client_id, data_collection_endpoint, data_collection_rule_id,
#                          log_stream_name}
#    API_KEY_SECRET_URI    Key Vault secret holding the Abstract API key (the playbooks' secret)
#    CLIENT_SECRET_URI     Key Vault secret holding the app's client secret, or empty
#    CLIENT_SECRET         (secureValue) the client secret itself, when CLIENT_SECRET_URI is empty
#    RBAC_WAIT_MINUTES     how long to retry Key Vault reads while role assignments propagate
# =============================================================================
set -euo pipefail
exec python3 - <<'PY'
import json, os, sys, time, subprocess, urllib.request, urllib.parse, urllib.error

E = os.environ
KIND_PREFIX = "default.azure_sentinel_destination"
api = E["ABSTRACT_API"].rstrip("/")
vendor = E["ABSTRACT_VENDOR"]
integration = E.get("ABSTRACT_INTEGRATION_ID") or "default.azure_sentinel_destination.0_1_1"
new_active = (E.get("ABSTRACT_ACTIVE") or "true").lower() == "true"
dests = json.loads(E["DESTINATIONS"])
wait = int(E.get("RBAC_WAIT_MINUTES") or "20") * 60
SECRETS = []


def say(msg):
    print(msg, flush=True)


def scrub(text):
    for v in SECRETS:
        if not v:
            continue
        j = json.dumps(v)[1:-1]
        for f in sorted({v, j, json.dumps(j)[1:-1], urllib.parse.quote(v, safe=""), urllib.parse.quote_plus(v)}, key=len, reverse=True):
            text = text.replace(f, "***")
    return text


def die(msg):
    print("X " + scrub(msg), file=sys.stderr, flush=True)
    sys.exit(1)


# Security review H3: the API key goes to this address, so only an Abstract host is taken, the same check as the
# template's: https://, a host of a-z 0-9 . and -, ending .abstractsecurity.app, and nothing after it but an optional /. Checked before any secret is read.
_rest = api[len("https://"):] if api.startswith("https://") else ""
_host = _rest.split("/", 1)[0]
if (not api.startswith("https://") or not _host or _rest not in (_host, _host + "/")
        or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in _host) or _host.startswith(".") or ".." in _host
        or not _host.endswith(".abstractsecurity.app")):
    die(f"abstractBaseUrl must be https:// and an Abstract host ending .abstractsecurity.app, "
        f"with no path, port or query (got '{api}'); the API key is sent with every call")
if not vendor:
    die("abstractVendorAccountId is required to create the Abstract destination")


def kv(uri, what):
    """A secret's value, by az with the script identity. Retried while the role assignment propagates."""
    uri = uri.split("?", 1)[0]
    deadline = time.time() + wait
    while True:
        p = subprocess.run(["az", "keyvault", "secret", "show", "--id", uri, "--query", "value", "-o", "tsv"],
                           capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.rstrip("\n")
        if time.time() > deadline:
            die(f"cannot read the {what} from Key Vault ({uri}): {p.stderr.strip()[:300]}")
        say(f"! cannot read the {what} yet (role assignment propagating), retrying in 30s")
        time.sleep(30)


api_key = kv(E["API_KEY_SECRET_URI"], "Abstract API key")
SECRETS.append(api_key)
client_secret = kv(E["CLIENT_SECRET_URI"], "app client secret") if E.get("CLIENT_SECRET_URI") else E.get("CLIENT_SECRET", "")
SECRETS.append(client_secret)
if not client_secret:
    die("no client secret for the Abstract app: give abstractClientSecret or abstractClientSecretUri, or use appMode "
        "CreateWithScript with an app Key Vault")


def call(method, path, fields=None):
    """(status, parsed body). Form fields go as multipart, as connect-abstract.sh sends them with curl --form-string."""
    data, headers = None, {"Authorization": "Bearer " + api_key, "X-AS-Vendor-Account-ID": vendor, "Accept": "application/json"}
    if fields is not None:
        boundary = "abstractarmboundary7f3c"
        parts = []
        for k, v in fields.items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n')
        parts.append(f"--{boundary}--\r\n")
        data = "".join(parts).encode()
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    # Retried with exponential backoff (5, 10, 20, 40 s; 5 tries): 429 always; server errors and dropped connections
    # only for reads and in-place updates, never for a POST that may already have created a destination (the next run
    # finds that one by name instead).
    delay = 5
    for attempt in range(1, 6):
        req = urllib.request.Request(api + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                status, raw = r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read().decode(errors="replace")
        except (urllib.error.URLError, TimeoutError) as e:
            if method != "POST" and attempt < 5:
                say(f"! {method} {path}: could not reach {api} (try {attempt}/5), retrying in {delay}s")
                time.sleep(delay); delay *= 2
                continue
            die(f"{method} {path}: could not reach {api}: {getattr(e, 'reason', e)}")
        retry = status == 429 or (status >= 500 and method != "POST")
        if retry and attempt < 5:
            say(f"! {method} {path}: HTTP {status} (try {attempt}/5), retrying in {delay}s")
            time.sleep(delay); delay *= 2
            continue
        break
    try:
        body = json.loads(raw) if raw else {}
    except ValueError:
        body = {"_text": raw}
    return status, body, raw


def fail(what, status, raw):
    die(f"{what} failed: HTTP {status} {raw[:600]}")


if integration == "latest":
    st, body, raw = call("GET", f"/v2/integrations/versions/?prefixes={KIND_PREFIX}")
    if st // 100 != 2:
        fail("looking up the latest integration version", st, raw)
    found = [v["integration_id"] for p in body for v in p.get("versions", []) if v.get("is_latest")]
    if not found:
        die(f"the API reported no latest version for {KIND_PREFIX}")
    integration = found[0]
if not integration.startswith(KIND_PREFIX + "."):
    die(f"abstractIntegrationId must be {KIND_PREFIX}.<version> or latest (got '{integration}')")

results = []
for d in dests:
    name = d["name"]
    params = {k: d[k] for k in ("tenant_id", "client_id", "data_collection_endpoint", "data_collection_rule_id", "log_stream_name")}
    missing = [k for k, v in params.items() if not v]
    if missing:
        die(f"destination '{name}' has no value for {missing}")
    enc = urllib.parse.quote(name, safe="")
    matches, page = [], 1
    while True:
        st, body, raw = call("GET", f"/v2/configurations/?name={enc}&page_number={page}&page_size=100")
        if st // 100 != 2:
            fail("listing configurations", st, raw)
        items = body.get("items") or []
        matches += [i for i in items if i.get("name") == name]
        if len(matches) > 1:
            die(f"{len(matches)} configurations are already named '{name}'; refusing to guess which to update")
        if not items or body.get("page_number", 1) * body.get("page_size", 0) >= body.get("total_count", 0):
            break
        page += 1
    cid = matches[0]["nanoid"] if matches else ""
    if cid:
        cur_integration = matches[0].get("integration_id") or ""
        if not cur_integration.startswith(KIND_PREFIX + "."):
            die(f"configuration {cid} is named '{name}' but is not an Azure Sentinel Destination "
                f"(integration '{cur_integration or 'none'}'); choose another abstractDestinationName")
        cur_active = bool(matches[0].get("active", True))
    payload = json.dumps({**params, "client_secret": client_secret})
    say(f"plan: {'update' if cid else 'create'} destination '{name}' (integration {integration if not cid else cur_integration})")
    if not cid:
        st, body, raw = call("POST", "/v2/configurations/", {"name": name, "integration_id": integration, "parameters": payload,
                                                             "active": "true" if new_active else "false",
                                                             "store_raw_event": "false"})
        if st // 100 != 2:
            fail(f"creating destination '{name}'", st, raw)
        cid = body.get("nanoid") or ""
        if not cid:
            die("created, but the response carried no configuration id")
        action = "created"
    else:
        # PATCH always needs active; the current value is sent back. parameters carries the real secret, never the mask.
        st, body, raw = call("PATCH", f"/v2/configurations/{cid}", {"parameters": payload, "active": "true" if cur_active else "false"})
        if st // 100 != 2:
            fail(f"updating destination '{name}'", st, raw)
        action = "updated"
    st, body, raw = call("GET", f"/v2/configurations/{cid}")
    if st // 100 != 2:
        fail(f"reading destination '{name}' back", st, raw)
    held = body.get("parameters") or {}
    if isinstance(held, str):
        held = json.loads(held)
    for k, v in params.items():
        if str(held.get(k, "")) != str(v):
            die(f"read-back mismatch on {k} for '{name}': the platform holds '{held.get(k)}', expected '{v}'")
    say(f"+ {action} {cid}; read back the five non-secret parameters (the API masks client_secret)")
    results.append({"name": name, "configurationId": cid, "action": action, "active": body.get("active"),
                    "integrationId": body.get("integration_id"), "verified": True})

with open(E["AZ_SCRIPTS_OUTPUT_PATH"], "w") as f:
    json.dump({"destinations": results}, f)
say("done")
PY
