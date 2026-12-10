#!/usr/bin/env python3
"""Source coverage: sources that arrive through generic ingestion, what leaving them generic costs, and the collection gaps.

One definition, three readers:
  - the Discovery & Assessment workbook's Source coverage tab, whose tiles are built from the KQL here,
  - the installer's assessment queries, the same tiles,
  - compare.py, which adds what Log Analytics cannot read (installed solutions, parsers, the rules and hunting queries that
    read each source, the content each Content Hub solution ships) and writes the per-source cards.

The recognition table is source-coverage.json. A source is "recognised" when a row there names its vendor and product;
every other source is still listed, under the vendor and product its own rows carry. "Abstract has an integration for this
source" is shown only when the row's `abstract` value is a name in the snapshot of Abstract's integration list in that file
and is not a generic collector; every other source reads "Abstract builds this integration on request."
"""
from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA_FILE = HERE / "source-coverage.json"
DATA = json.loads(DATA_FILE.read_text())
HAS = "Abstract has an integration for this source"
ON_REQUEST = "Abstract builds this integration on request."

# Event classes read from a parsed action (DeviceAction). Anything else is "other".
ALLOW = ["accept", "allow", "allowed", "permit", "pass", "passthrough", "bypass", "https bypass", "decrypt", "redirect"]
DENY = ["drop", "deny", "denied", "block", "blocked", "reject", "reset", "sinkhole", "prevent", "dropped"]
DETECT = ["detect", "detected", "alert"]
ADMIN_AUTH = r"(?i)(log ?in|log ?on|logout|log ?off|authenticat|admin|configur|config change|password|vpn user|session opened|session closed|accepted publickey|accepted password|failed password)"
# Categories for which only one class of action means part of the traffic is not being sent.
TRAFFIC = ["firewall", "web", "dns"]


# ------------------------------------------------------------------------------------------------ the integration list
def index_names() -> set[str]:
    return set(DATA["abstract_index"]["names"])


def abstract_integration(row: dict | None) -> str | None:
    """The name of the Abstract integration listed for this source, or None. Generic collectors never count."""
    if not row or not row.get("abstract"):
        return None
    name = row["abstract"]
    if name in DATA["abstract_index"]["generic_collectors"] or name not in index_names():
        return None
    return name


def abstract_line(row: dict | None) -> str:
    return HAS if abstract_integration(row) else ON_REQUEST


# ------------------------------------------------------------------------------------------------ recognising a source
def match(table: str, vendor: str = "", product: str = "", tag: str = "") -> dict | None:
    """The source-coverage.json row for one source, or None. table: CommonSecurityLog, Syslog or a custom table name."""
    v, p, t = (vendor or "").lower(), (product or "").lower(), (tag or "").lower()
    for r in DATA["sources"]:
        if r["table"] == "CommonSecurityLog" and table == "CommonSecurityLog":
            if r["vendor"].lower() == v and (r["product"] == "*" or r["product"].lower() == p):
                return r
        elif r["table"] == "Syslog" and table == "Syslog":
            if t in [x.lower() for x in r.get("tags", [])]:
                return r
        elif r["table"] == "_CL" and table.endswith("_CL") and table.startswith(r["table_prefix"]):
            return r
    return None


def _k(s: str) -> str:
    """A KQL string literal (verbatim, single-quoted)."""
    return "@'" + s.replace("'", "''") + "'"


def kql_map() -> str:
    """The recognition table as a KQL datatable: Key is Table|vendor|product (CEF), Syslog|tag or _CL|prefix, lower case."""
    rows = []
    for r in DATA["sources"]:
        if r["table"] == "CommonSecurityLog":
            keys = [f"commonsecuritylog|{r['vendor'].lower()}|{r['product'].lower()}"]
        elif r["table"] == "Syslog":
            keys = [f"syslog|{t.lower()}" for t in r["tags"]]
        else:
            keys = [f"_cl|{r['table_prefix'].lower()}"]
        for k in keys:
            rows.append(", ".join(_k(x) for x in (k, r["vendor"], r["product"], r["category"], r["solution"], r["parser"],
                                                   abstract_integration(r) or "")))
    return ("datatable(Key:string, SrcVendor:string, SrcProduct:string, Category:string, Solution:string, Parser:string, "
            "Abstract:string)[\n    " + ",\n    ".join(rows) + "]")


def kql_cl_key() -> str:
    """The case() that turns a custom table's name into its recognition key (prefix match)."""
    arms = [f"CustomTable startswith {_k(r['table_prefix'])}, {_k('_cl|' + r['table_prefix'].lower())}"
            for r in DATA["sources"] if r["table"] == "_CL"]
    return "case(" + ", ".join(arms + ["''"]) + ")"


def _list(xs):
    return ", ".join(_k(x) for x in xs)


# ------------------------------------------------------------------------------------------------ the KQL
# One row per event from every generic-ingestion table, normalised: Table, Source, the five key fields, the entities it
# touches and whether a parser had filled the fields. Custom tables are read with union *_CL; Abstract's own tables
# (AbstractEventLogs_CL, AbstractLake_CL) are left out, they are not a source.
def events_kql() -> str:
    return f"""let srcmap = {kql_map()};
let ev = union isfuzzy=true
    (CommonSecurityLog | where TimeGenerated {{TimeRange}}
        | project Table = 'CommonSecurityLog', Vendor = DeviceVendor, Product = DeviceProduct, Size = _BilledSize, Via = CollectorHostName,
            User = coalesce(SourceUserName, DestinationUserName), Host = coalesce(SourceHostName, DestinationHostName),
            IP = coalesce(SourceIP, DestinationIP), Action = DeviceAction, Outcome = EventOutcome, TextUser = '',
            Kind = strcat(Activity, ' ', DeviceEventClassID, ' ', Message), Measured = true,
            K1 = strcat('commonsecuritylog|', tolower(DeviceVendor), '|', tolower(DeviceProduct)), K2 = strcat('commonsecuritylog|', tolower(DeviceVendor), '|*')),
    (Syslog | where TimeGenerated {{TimeRange}}
        | extend Tag = iff(isnotempty(ProcessName), ProcessName, extract(@'^(\\w+)\\s*\\x5b', 1, SyslogMessage))
        | project Table = 'Syslog', Vendor = '', Product = iff(isempty(Tag), strcat('no process name, facility ', Facility), Tag), Size = _BilledSize, Via = CollectorHostName,
            User = '', Host = HostName, IP = HostIP, Action = '', Outcome = '',
            TextUser = extract(@'(?i)\\b(?:for user|from user|user)[= ]+(?:invalid user )?([A-Za-z0-9._@\\\\-]+)', 1, SyslogMessage),
            Kind = SyslogMessage, Measured = true, K1 = strcat('syslog|', tolower(Tag)), K2 = ''),
    (WindowsEvent | where TimeGenerated {{TimeRange}}
        | project Table = 'WindowsEvent', Vendor = 'Windows', Product = Provider, Size = _BilledSize, Via = '', User = '', Host = Computer, IP = '',
            Action = '', Outcome = '', TextUser = '', Kind = tostring(EventID), Measured = false, K1 = '', K2 = ''),
    (union isfuzzy=true withsource = CustomTable *_CL | where TimeGenerated {{TimeRange}} and CustomTable !startswith 'Abstract'
        | project Table = CustomTable, Vendor = '', Product = '', Size = _BilledSize, Via = '', User = '', Host = '', IP = '', Action = '', Outcome = '',
            TextUser = '', Kind = '', Measured = false, Raw = tostring(column_ifexists('RawData', '')),
            K1 = {kql_cl_key()}, K2 = '')
| lookup kind = leftouter srcmap on $left.K1 == $right.Key
| lookup kind = leftouter (srcmap | project-rename Key2 = Key, V2 = SrcVendor, P2 = SrcProduct, C2 = Category, S2 = Solution, Pa2 = Parser, A2 = Abstract) on $left.K2 == $right.Key2
| extend SrcVendor = coalesce(SrcVendor, V2), Category = coalesce(Category, C2), Solution = coalesce(Solution, S2), Parser = coalesce(Parser, Pa2),
         Abstract = coalesce(Abstract, A2), Recognised = isnotempty(coalesce(SrcVendor, V2))
| extend Source = case(Table endswith '_CL', iff(isnotempty(SrcVendor), strcat(SrcVendor, ' ', coalesce(SrcProduct, P2), ' (', Table, ')'), Table),
                       isnotempty(SrcVendor) and Table == 'Syslog', strcat(SrcVendor, ' ', coalesce(SrcProduct, P2)),
                       isnotempty(SrcVendor), strcat(SrcVendor, ' ', Product),
                       Table == 'Syslog', strcat('Syslog: ', Product), strcat(Vendor, ' ', Product))
| extend Unparsed = case(Table == 'Syslog', true, Table endswith '_CL', isnotempty(Raw), Table == 'WindowsEvent', false,
                         isempty(User) and isempty(Action) and isempty(Outcome)),
         EntityUser = tolower(tostring(split(tostring(split(coalesce(User, TextUser), '\\\\')[-1]), '@')[0])),
         EntityHost = iff(isnotnull(parse_ipv4(Host)), Host, tolower(tostring(split(Host, '.')[0])));"""


DAYS = "let days = max_of(1.0, ({TimeRange:end} - {TimeRange:start}) / 1d);"

# Identity and asset data in the workspace, normalised the same way as the entities above (user name before @ and after \,
# host name before the first dot). Watchlist SearchKey values count for both, except from a watchlist whose keys are mostly digits
# and separators: a port or number list is configuration, not identities (a network-session watchlist, for one).
REFERENCE = """let idWatch = union isfuzzy=true
    (Watchlist | where TimeGenerated > ago(30d) | summarize Keys = make_set(SearchKey, 100000), NumShare = avg(iff(SearchKey matches regex @'^[0-9,;\\s-]*$', 1.0, 0.0)) by WatchlistAlias
        | where NumShare < 0.5 | mv-expand N = Keys to typeof(string) | project N, From = 'Watchlist'),
    (datatable(N:string, From:string)[]);
let idUsers = union isfuzzy=true
    (IdentityInfo | where TimeGenerated > ago(14d) | project N = AccountName, From = 'IdentityInfo'),
    (IdentityInfo | where TimeGenerated > ago(14d) | project N = AccountUPN, From = 'IdentityInfo'),
    (SigninLogs | where TimeGenerated {TimeRange} | project N = UserPrincipalName, From = 'SigninLogs'),
    (AADSignInEventsBeta | where TimeGenerated {TimeRange} | project N = AccountUpn, From = 'AADSignInEventsBeta'),
    (idWatch),
    (datatable(N:string, From:string)[])
| extend N = tolower(tostring(split(tostring(split(N, '\\\\')[-1]), '@')[0])) | where isnotempty(N) | summarize From = make_set(From) by N;
let idHosts = union isfuzzy=true
    (Heartbeat | where TimeGenerated {TimeRange} | project N = Computer, From = 'Heartbeat'),
    (DeviceInfo | where TimeGenerated {TimeRange} | project N = DeviceName, From = 'DeviceInfo'),
    (SigninLogs | where TimeGenerated {TimeRange} | project N = tostring(DeviceDetail.displayName), From = 'SigninLogs'),
    (AADSignInEventsBeta | where TimeGenerated {TimeRange} | project N = DeviceName, From = 'AADSignInEventsBeta'),
    (idWatch),
    (datatable(N:string, From:string)[])
| extend N = iff(isnotnull(parse_ipv4(N)), N, tolower(tostring(split(N, '.')[0]))) | where isnotempty(N) | summarize From = make_set(From) by N;"""

# The control for every identity tile: rows in the identity and asset tables. 0 means there is no identity data to join to.
REFERENCE_CONTROL = """union isfuzzy=true (IdentityInfo | take 1), (SigninLogs | take 1), (AADSignInEventsBeta | take 1), (Heartbeat | take 1),
    (DeviceInfo | take 1), (Watchlist | summarize NumShare = avg(iff(SearchKey matches regex @'^[0-9,;\\s-]*$', 1.0, 0.0)) by WatchlistAlias | where NumShare < 0.5 | take 1), (datatable(x:int)[]) | count"""
# The control for the silent-hosts tile: hosts in the asset and sign-in tables (watchlist values are not counted there).
HOST_CONTROL = """union isfuzzy=true (Heartbeat | take 1), (DeviceInfo | take 1), (SigninLogs | take 1), (AADSignInEventsBeta | take 1), (datatable(x:int)[]) | count"""
# The control for every source tile: rows in the generic-ingestion tables.
SOURCE_CONTROL = """union isfuzzy=true (CommonSecurityLog | take 1), (Syslog | take 1), (WindowsEvent | take 1), (datatable(x:int)[]) | count"""

# Per source, shared by the ranked table and the cards so both rank the same way: volume, unparsed rows, the key fields filled,
# the users and hosts touched (exact sets, not dcount estimates).
SUMMARY = """let s = ev
| summarize Events = count(), Bytes = sum(Size), UnparsedN = countif(Unparsed), Measured = max(toint(Measured)),
            Filled = pack_array(countif(isnotempty(User)), countif(isnotempty(Host)), countif(isnotempty(IP)), countif(isnotempty(Action)), countif(isnotempty(Outcome))),
            UserSet = make_set_if(EntityUser, isnotempty(EntityUser), 10000), HostSet = make_set_if(EntityHost, isnotempty(EntityHost), 10000),
            ViaAbstract = countif(Via == 'Abstract'), Recognised = max(toint(Recognised)), Category = take_any(Category), Solution = take_any(Solution),
            Parser = take_any(Parser), Abstract = take_any(Abstract), Vendor = take_any(Vendor), Tags = make_set(Product, 20)
            by Source, Table
| extend Users = array_length(UserSet), Hosts = array_length(HostSet);
let maxGB = toscalar(s | summarize max(Bytes));
let maxEnt = toscalar(s | summarize max(Users + Hosts));"""
# The value score, 0 to 100: 35 for volume (against the largest source), 35 for the unparsed share, 30 for users and hosts touched
# (against the source that touches most). Rule coverage is not in the score: Log Analytics cannot read rule queries, so the
# workbook and the installer report rank the same way, and the report lists the rules that read each source beside it.
VALUE = "round(100 * (0.35 * todouble(Bytes) / max_of(maxGB, 1) + 0.35 * todouble(UnparsedN) / Events + 0.30 * todouble(Users + Hosts) / max_of(maxEnt, 1)))"
SOL = "iff(isnotempty(Solution), Solution, iff(Recognised == 1, 'No Content hub solution for this product', 'Not recognised: search Content hub for the vendor'))"
PCT = lambda i: f"iff(Measured == 1, round(100.0 - 100.0 * toreal(Filled[{i}]) / Events, 1), real(null))"  # noqa: E731


def per_source() -> str:
    """Every source, one row, ranked by the value score."""
    return f"""{DAYS}
{events_kql()}
{SUMMARY}
s
| extend ['GB a day'] = round(Bytes / 1e9 / days, 5), ['Unparsed %'] = round(100.0 * UnparsedN / Events, 1),
         ['User empty %'] = {PCT(0)}, ['Host empty %'] = {PCT(1)}, ['IP empty %'] = {PCT(2)}, ['Action empty %'] = {PCT(3)}, ['Outcome empty %'] = {PCT(4)},
         Value = {VALUE}
| extend Abstract = iff(isnotempty(Abstract), '{HAS}', '{ON_REQUEST}'),
         ['Delivered by'] = case(ViaAbstract == Events, 'Abstract', ViaAbstract > 0, 'Abstract and an agent or forwarder', Table endswith '_CL', 'Not recorded in this table', 'An agent or forwarder'),
         ['Solution to look for'] = {SOL}, SolutionName = Solution,
         ['Next step'] = case(['Unparsed %'] >= 50 and Table == 'Syslog', 'Parse it: the fields are in the message text only',
                              ['Unparsed %'] >= 50, 'Parse it: user, action and outcome are empty on most rows',
                              ['Action empty %'] >= 50, 'Parse the action so allowed and blocked events can be told apart',
                              ['User empty %'] >= 90 and ['Host empty %'] >= 90, 'Map user and host so it joins your identity and asset data',
                              'Keep; review the rules that read it')
| order by Value desc, Bytes desc
| extend Rank = row_number()
| project Rank, Source, Table, ['GB a day'], Events, ['Unparsed %'], ['User empty %'], ['Host empty %'], ['IP empty %'], ['Action empty %'], ['Outcome empty %'],
          Users, Hosts, Value, ['Solution to look for'], Parser, Abstract, ['Delivered by'], ['Next step'], Vendor, Tags = strcat_array(Tags, '|'), SolutionName"""


def cards() -> str:
    """One tile per source, top twelve by the value score: parsed fields, the identity and asset join, blast radius, the Abstract line."""
    return f"""{DAYS}
{events_kql()}
{REFERENCE}
{SUMMARY}
let names = pack_array('User', 'Host', 'IP', 'Action', 'Outcome');
let iu = toscalar(idUsers | summarize make_set(N, 100000));
let ih = toscalar(idHosts | summarize make_set(N, 100000));
s
| extend MatchedUsers = array_length(set_intersect(UserSet, iu)), MatchedHosts = array_length(set_intersect(HostSet, ih)), Value = {VALUE}
| mv-apply i = range(0, 4, 1) to typeof(long) on (
    extend f = toreal(Filled[i]) / Events | where f >= 0.5 | summarize Parsed = strcat_array(make_list(tostring(names[i])), ', '))
| extend ['Parsed into these fields'] = iff(Measured == 0, 'not measured for this table', iff(isempty(Parsed), 'none of user, host, IP, action, outcome', Parsed)),
         ['Joins your identity and asset data'] = iff(array_length(iu) + array_length(ih) == 0, 'no identity or asset data in this workspace',
             strcat(MatchedUsers, ' of ', Users, ' users and ', MatchedHosts, ' of ', Hosts, ' hosts match')),
         ['Blast radius'] = strcat(Users, ' users and ', Hosts, ' hosts touched'),
         Abstract = iff(isnotempty(Abstract), '{HAS}', '{ON_REQUEST}'),
         ['GB a day'] = round(Bytes / 1e9 / days, 5), ['Solution to look for'] = {SOL}
| extend Card = strcat('Joins your identity and asset data: ', ['Joins your identity and asset data'],
                       ' · Detections and correlations: ', iff(isnotempty(Solution), strcat('Content hub solution for this product: ', Solution), 'no Content hub solution recognised for this product'),
                       ' · Blast radius: ', ['Blast radius'], ' · ', Abstract),
         Fields = strcat('Parsed into these fields: ', ['Parsed into these fields'])
| order by Value desc, Bytes desc
| take 12
| project Source, Fields, Card, Value, ['GB a day'], ['Parsed into these fields'], ['Joins your identity and asset data'], ['Blast radius'],
          ['Solution to look for'], Abstract"""


def blast() -> str:
    """Users and hosts each source's activity touches, with counts and the top five of each."""
    return f"""{events_kql()}
let base = ev | extend U = EntityUser, H = EntityHost;
let users = base | where isnotempty(U) | summarize Events = count() by Source, U | order by Events desc | summarize Users = count(), TopUsers = make_list(strcat(U, ' (', Events, ')'), 5) by Source;
let hosts = base | where isnotempty(H) | summarize Events = count() by Source, H | order by Events desc | summarize Hosts = count(), TopHosts = make_list(strcat(H, ' (', Events, ')'), 5) by Source;
base | summarize Events = count() by Source
| join kind = leftouter (users) on Source
| join kind = leftouter (hosts) on Source
| extend Users = coalesce(Users, 0), Hosts = coalesce(Hosts, 0)
| order by Users + Hosts desc
| project Source, Users, Hosts, ['Top users (events)'] = strcat_array(TopUsers, ', '), ['Top hosts (events)'] = strcat_array(TopHosts, ', '), Events"""


def identity() -> str:
    """Whether each source's users and hosts match the identity and asset data in the workspace."""
    return f"""{events_kql()}
{REFERENCE}
let per = ev | summarize UserSet = make_set_if(EntityUser, isnotempty(EntityUser), 10000), HostSet = make_set_if(EntityHost, isnotempty(EntityHost), 10000) by Source;
let iu = toscalar(idUsers | summarize make_set(N, 100000));
let ih = toscalar(idHosts | summarize make_set(N, 100000));
let fromU = toscalar(idUsers | mv-expand From | summarize make_set(tostring(From)));
let fromH = toscalar(idHosts | mv-expand From | summarize make_set(tostring(From)));
per
| extend Users = array_length(UserSet), Hosts = array_length(HostSet),
         ['Users matched'] = array_length(set_intersect(UserSet, iu)), ['Hosts matched'] = array_length(set_intersect(HostSet, ih))
| extend ['Users matched %'] = iff(Users > 0, round(100.0 * ['Users matched'] / Users, 1), real(null)),
         ['Hosts matched %'] = iff(Hosts > 0, round(100.0 * ['Hosts matched'] / Hosts, 1), real(null)),
         ['Identity data'] = iff(array_length(fromU) == 0, 'none in this workspace', strcat_array(fromU, ', ')),
         ['Asset data'] = iff(array_length(fromH) == 0, 'none in this workspace', strcat_array(fromH, ', '))
| where array_length(iu) + array_length(ih) > 0
| extend ['Next step'] = case(Users + Hosts == 0, 'Parse user and host fields first',
                              coalesce(['Users matched %'], 0.0) < 50 and coalesce(['Hosts matched %'], 0.0) < 50, 'Normalise user and host names to the identity data, or add the source to IdentityInfo or a watchlist',
                              'Joins: use it in entity-based rules')
| project Source, Users, ['Users matched'], ['Users matched %'], Hosts, ['Hosts matched'], ['Hosts matched %'], ['Identity data'], ['Asset data'], ['Next step']
| order by Users + Hosts desc"""


def silent_hosts() -> str:
    """Hosts in the identity and asset data that send no logs of their own in the time range."""
    return f"""{REFERENCE}
let logging = union isfuzzy=true
    (SecurityEvent | where TimeGenerated {{TimeRange}} | distinct N = Computer),
    (WindowsEvent | where TimeGenerated {{TimeRange}} | distinct N = Computer),
    (Event | where TimeGenerated {{TimeRange}} | distinct N = Computer),
    (Syslog | where TimeGenerated {{TimeRange}} | distinct N = HostName),
    (CommonSecurityLog | where TimeGenerated {{TimeRange}} | distinct N = DeviceName),
    (DeviceEvents | where TimeGenerated {{TimeRange}} | distinct N = DeviceName),
    (DeviceProcessEvents | where TimeGenerated {{TimeRange}} | distinct N = DeviceName),
    (datatable(N:string)[])
| extend N = iff(isnotnull(parse_ipv4(N)), N, tolower(tostring(split(N, '.')[0]))) | distinct N;
idHosts
| where N !in (logging) and array_length(set_difference(From, dynamic(['Watchlist']))) > 0
| extend ['Seen in'] = strcat_array(From, ', ')
| extend ['Next step'] = case(['Seen in'] has 'Heartbeat', 'The agent reports but collects nothing: add a data collection rule for its security events',
                              ['Seen in'] has 'DeviceInfo', 'Onboarded to Defender: stream its device tables or collect its OS logs',
                              'Signs in but sends no logs: confirm whether it should be collected')
| project Host = N, ['Seen in'], ['Next step']
| order by ['Seen in'] asc, Host asc"""


def partial() -> str:
    """Sources that send only part of their actionable events, read from the parsed action and the event text."""
    return f"""{events_kql()}
ev
| extend Class = case(isempty(Action), '', tolower(Action) in ({_list(ALLOW)}), 'allow', tolower(Action) in ({_list(DENY)}), 'deny',
                      tolower(Action) in ({_list(DETECT)}), 'detect', 'other'),
         AdminAuth = Kind matches regex {_k(ADMIN_AUTH)}
| summarize Events = count(), ActionParsed = countif(isnotempty(Action)), Allow = countif(Class == 'allow'), Deny = countif(Class == 'deny'),
            Detect = countif(Class == 'detect'), AdminAuth = countif(AdminAuth), Classes = make_set_if(tolower(Action), isnotempty(Action), 12),
            Category = take_any(Category) by Source, Table
| extend ['Action parsed %'] = round(100.0 * ActionParsed / Events, 1), ['Allow %'] = round(100.0 * Allow / Events, 1),
         ['Deny %'] = round(100.0 * Deny / Events, 1), ['Detect %'] = round(100.0 * Detect / Events, 1), ['Admin or sign-in %'] = round(100.0 * AdminAuth / Events, 2)
| extend Gap = case(Table == 'Syslog' and Category == 'auth' and AdminAuth == 0, 'No sign-in or admin events',
                    Table != 'CommonSecurityLog', '',
                    ['Action parsed %'] < 50, 'Event types unknown: the action is not parsed',
                    Category in ({_list(TRAFFIC)}) and Allow > 0 and Deny == 0 and Detect == 0, 'Only allowed traffic arrives',
                    Category in ({_list(TRAFFIC)}) and Deny > 0 and Allow == 0, 'Only blocked traffic arrives',
                    Category == '' and Allow > 0 and Deny == 0 and Detect == 0, 'Only allowed traffic arrives',
                    Detect > 0 and Allow + Deny == 0, 'Only detections arrive, no traffic',
                    AdminAuth == 0 and Category in ({_list(TRAFFIC)}), 'No admin or sign-in events',
                    '')
| where isnotempty(Gap)
| extend ['Next step'] = case(Gap startswith 'Only allowed', 'Turn on logging for denied and blocked traffic on the device',
                              Gap startswith 'Only blocked', 'Turn on logging for allowed traffic, or accept that sessions cannot be traced',
                              Gap startswith 'Only detections', 'Send traffic logs too, so detections can be traced to sessions',
                              Gap startswith 'Event types', 'Parse the action first',
                              'Send its system, admin and sign-in logs as well')
| project Source, Gap, Events, ['Action parsed %'], ['Allow %'], ['Deny %'], ['Detect %'], ['Admin or sign-in %'], Actions = strcat_array(Classes, ', '), ['Next step']
| order by Events desc"""


def kpi() -> str:
    return f"""{DAYS}
{events_kql()}
let s = ev | summarize Events = count(), Bytes = sum(Size), UnparsedN = countif(Unparsed), Abstract = take_any(Abstract) by Source;
union (s | summarize Value = todouble(count()) | extend Order = 1, Metric = 'Sources on generic ingestion', Detail = 'Measured'),
      (s | summarize Value = round(sum(Bytes) / 1e9 / days, 3) | extend Order = 2, Metric = 'GB a day from them', Detail = 'Measured'),
      (s | summarize Value = round(100.0 * sum(UnparsedN) / max_of(sum(Events), 1), 1) | extend Order = 3, Metric = 'Rows unparsed (%)', Detail = 'Measured'),
      (s | summarize Value = todouble(countif(isnotempty(Abstract))) | extend Order = 4, Metric = 'Sources Abstract has an integration for', Detail = 'Measured')
| order by Order asc | project Metric, Value, Detail"""


# ------------------------------------------------------------------------------------------------ classic custom tables
# A classic custom table (Tables API: tableType CustomLog, tableSubType Classic) is fed by the HTTP Data Collector API or the
# legacy agent, not through a data collection rule. Microsoft's own pages disagree on what happens to them after 2026-09-14;
# both are quoted as the pages read on 2026-12-05, fetched and checked word for word.
CLASSIC_PATH = "$.value[?(@.properties.schema.tableSubType == 'Classic')]"
CLASSIC_SOURCES = [
    {"who": "Microsoft Learn", "page_date": "2026-11-03", "retrieved": "2026-12-05",
     "url": "https://learn.microsoft.com/en-us/azure/azure-monitor/logs/custom-logs-migrate",
     "says": "\"Support ended for the legacy Data Collector API September 14, 2026, although ingestion continues to function\""},
    {"who": "Microsoft Tech Community", "page_date": "2026-03-17", "retrieved": "2026-12-05",
     "url": "https://techcommunity.microsoft.com/t5/microsoft-security-community/action-required-transition-from-http-data-collector-api-in/ba-p/4499777",
     "says": "from that date connectors and tables on the API \"will no longer be eligible for incident support in Microsoft Sentinel\", "
             "that sources still on it \"may experience ingestion issues\", and that the rules, hunting queries, workbooks, playbooks and "
             "parsers that read the old tables need migrating"},
]
CLASSIC_TEXT = ("**Custom tables still on the retired HTTP Data Collector API.** A classic custom table (table subtype *Classic*) is "
                "fed by the HTTP Data Collector API or the legacy agent, not through a data collection rule. Microsoft's sources "
                "conflict on what happens to these tables after 2026-09-14. " +
                " ".join(f"[{s['who']}]({s['url']}) (page dated {s['page_date']}, read {s['retrieved']}) says {s['says']}."
                         for s in CLASSIC_SOURCES) +
                " Moving a table to a data collection rule can change its name and schema, so list what reads it first.")
SOC_OPTIMIZATION = "For unused tables and MITRE gaps, see SOC optimization in the Defender portal."


# ------------------------------------------------------------------------------------------------ the report side
RULE_TABLE_RE = re.compile(r"\b(CommonSecurityLog|Syslog|WindowsEvent|[A-Za-z0-9]+_CL)\b")


def reads(query: str, source: dict) -> bool:
    """Whether a rule or hunting query reads this source: its table plus, for shared tables, its vendor, product or tag."""
    q = query or ""
    table = source["table"]
    if table.endswith("_CL"):
        return bool(re.search(rf"\b{re.escape(table)}\b", q))
    if not re.search(rf"\b{table}\b", q):
        return False
    if table == "CommonSecurityLog":
        v = source.get("vendor") or ""
        if not v or not re.search(re.escape(v), q, re.I):
            return False
        p = source.get("product") or ""
        # A rule on the vendor without a product filter reads every product of that vendor.
        return not re.search(r"DeviceProduct", q) or bool(p and re.search(re.escape(p), q, re.I))
    tags = source.get("tags") or [source.get("product") or ""]
    return any(t and re.search(rf"\b{re.escape(t)}\b", q, re.I) for t in tags)


def package_content(packages: list[dict], name: str) -> dict:
    """What one Content Hub solution ships (from contentProductPackages): analytics rules, hunting queries, parsers, connectors."""
    for p in packages:
        props = p.get("properties", {})
        if props.get("displayName") == name:
            kinds = [c.get("kind") for c in (props.get("dependencies") or {}).get("criteria", [])]
            return {k: kinds.count(k) for k in ("AnalyticsRule", "HuntingQuery", "Parser", "DataConnector", "Workbook")}
    return {}


def _f(x):
    """A number from a query cell; the Azure CLI writes an empty number as the string 'None'."""
    try:
        return None if x in (None, "", "None", "NaN") else float(x)
    except (TypeError, ValueError):
        return None


def assess(rows: list[dict], rules: list[dict], searches: list[dict], installed: list[dict], catalog_packages: list[dict],
           identity_rows: list[dict], blast_rows: list[dict], partial_rows: list[dict]) -> dict:
    """Join the per-source rows (the a-cov-sources tile) with what Azure Resource Manager says, into one card per source."""
    installed_names = {(p.get("properties") or {}).get("displayName") for p in installed}
    functions = {(s.get("properties") or {}).get("functionAlias"): (s.get("properties") or {}).get("query", "")
                 for s in searches if (s.get("properties") or {}).get("functionAlias")}
    hunting = [s for s in searches if ((s.get("properties") or {}).get("category") or "").lower().startswith("hunting")]
    ident = {r["Source"]: r for r in identity_rows}
    blast_by = {r["Source"]: r for r in blast_rows}
    gaps = {r["Source"]: r for r in partial_rows}
    out = []
    for r in rows:
        src_def = _source_def(r)
        row_map = match(r["Table"], src_def.get("vendor", ""), src_def.get("product", ""), src_def.get("tag", ""))
        q = {**src_def, **({"tags": row_map.get("tags")} if row_map and row_map.get("tags") else {})}
        reading_rules = [x["properties"]["displayName"] for x in rules if reads((x.get("properties") or {}).get("query"), q)]
        reading_hunts = [x["properties"]["displayName"] for x in hunting if reads((x.get("properties") or {}).get("query"), q)]
        # A parser reads the source when its body filters on the source, or when the recognition table names it (ISCBind,
        # for one, recognises BIND by message text and never names the process).
        named = (row_map or {}).get("parser") or ""
        parsers = sorted({a for a, body in functions.items() if reads(body, q)} | ({named} if named in functions else set()))
        solution = (row_map or {}).get("solution") or ""
        ships = package_content(catalog_packages, solution) if solution else {}
        i = ident.get(r["Source"], {})
        b = blast_by.get(r["Source"], {})
        empty = {f: _f(r.get(f"{f} empty %")) for f in ("User", "Host", "IP", "Action", "Outcome")}
        parsed = None if empty["User"] is None else [f for f, x in empty.items() if x is not None and x < 50]
        out.append({
            "rank": int(float(r["Rank"])), "source": r["Source"], "table": r["Table"],
            "gb_a_day": {"value": _f(r["GB a day"]), "label": "Measured"},
            "events": {"value": int(float(r["Events"])), "label": "Measured"},
            "unparsed_pct": {"value": _f(r["Unparsed %"]), "label": "Measured"},
            "key_fields_empty_pct": {f: {"value": x, "label": "Measured"} for f, x in empty.items()},
            "parsed_into": parsed,
            "solution": {"name": solution or None, "installed": (solution in installed_names) if solution else None,
                         "ships": ships, "label": "Measured (Content hub, Azure Resource Manager)"},
            "parsers_in_workspace": {"value": parsers, "label": "Measured"},
            "rules_reading_it": {"value": len(reading_rules), "examples": reading_rules[:5], "label": "Measured"},
            "hunting_reading_it": {"value": len(reading_hunts), "examples": reading_hunts[:5], "label": "Measured"},
            "identity_join": ({"users": int(float(i.get("Users") or 0)), "users_matched": int(float(i.get("Users matched") or 0)),
                               "hosts": int(float(i.get("Hosts") or 0)), "hosts_matched": int(float(i.get("Hosts matched") or 0)),
                               "label": "Measured"} if i else {"value": None, "label": "No identity or asset data in this workspace"}),
            "blast_radius": {"users": int(float(b.get("Users") or 0)), "hosts": int(float(b.get("Hosts") or 0)),
                             "top_users": b.get("Top users (events)") or "", "top_hosts": b.get("Top hosts (events)") or "", "label": "Measured"},
            "collection_gap": ({"gap": gaps[r["Source"]]["Gap"], "next_step": gaps[r["Source"]]["Next step"], "label": "Measured"}
                               if r["Source"] in gaps else None),
            "value_score": {"value": _f(r["Value"]), "label": "Measured"},
            "abstract": r["Abstract"],
            "next_step": r["Next step"],
        })
    # The first three sources, by value, that need something done: unparsed, a collection gap, or no installed solution reading them.
    recommended = [c for c in out if not c["next_step"].startswith("Keep") or c["collection_gap"]][:3]
    return {"sources": out, "recommended_next_steps": [{"source": c["source"],
                                                        "do": c["collection_gap"]["next_step"] if c["next_step"].startswith("Keep") else c["next_step"],
                                                        "why": f"{gb(c['gb_a_day']['value'])} GB a day, {'unparsed share: no data' if c['unparsed_pct']['value'] is None else str(c['unparsed_pct']['value']) + '% unparsed'}, "
                                                               f"{c['blast_radius']['users']} users and {c['blast_radius']['hosts']} hosts touched, "
                                                               f"{c['rules_reading_it']['value']} analytics rules read it",
                                                        "label": "Measured"} for c in recommended]}


def gb(x):
    """GB a day for prose: small lab volumes keep their significant digits instead of printing 8e-05."""
    return "no data" if x is None else (f"{x:,.3f}" if x >= 0.01 else f"{x:.6f}".rstrip("0"))


def _source_def(r: dict) -> dict:
    """Table, vendor and product or tags of a per-source row, as its own rows carry them (the hidden Vendor and Tags columns)."""
    tags = [x for x in str(r.get("Tags") or "").split("|") if x]
    d = {"table": r["Table"], "vendor": r.get("Vendor") or "", "product": tags[0] if tags else "", "tag": tags[0] if tags else ""}
    if r["Table"] == "Syslog":
        d["tags"] = tags
    return d
