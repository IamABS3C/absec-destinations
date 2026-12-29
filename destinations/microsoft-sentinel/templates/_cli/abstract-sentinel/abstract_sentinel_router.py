#!/usr/bin/env python3
"""Abstract Security for Microsoft Sentinel, changed in place.

Assess, add, remove and correct what the Abstract template set up, without
running the template again: routes into Microsoft's own tables (CommonSecurityLog,
Syslog, ASIM, vendor tables) on the Abstract Data Collection Rule (DCR), and the
Abstract content (analytics rules, hunting queries, parsers, workbooks,
automation rules), each written as one resource. No step creates a deployment.

It runs wherever az (signed in) and Python 3.9 or later are: Azure Cloud Shell
in Bash or PowerShell, or any shell. With no options it opens the menu:

  python3 abstract_sentinel_router.py

The same steps from the abstract-sentinel tool (PowerShell): abstract-sentinel inplace

Every menu step can also run on its own:

  python3 abstract_sentinel_router.py --rule <DCR id> assess
  python3 abstract_sentinel_router.py --rule <DCR id> discover
  python3 abstract_sentinel_router.py --rule <DCR id> --routes cef,fortigate,palo-syslog,ftd plan
  python3 abstract_sentinel_router.py --rule <DCR id> --routes ... apply --yes
  python3 abstract_sentinel_router.py --rule <DCR id> --fortigate all --routes ... apply
  python3 abstract_sentinel_router.py --rule <DCR id> verify
  python3 abstract_sentinel_router.py --rule <DCR id> rules
  python3 abstract_sentinel_router.py --rule <DCR id> content
  python3 abstract_sentinel_router.py --rule <DCR id> content install --items <a,b> --set <item.name=value>
  python3 abstract_sentinel_router.py --rule <DCR id> content on --items <a,b>
  python3 abstract_sentinel_router.py --rule <DCR id> rollback <backup.json>
  python3 abstract_sentinel_router.py --rule <DCR id> report
  python3 abstract_sentinel_router.py --rule <DCR id> tables
  python3 abstract_sentinel_router.py --rule <DCR id> tables set --table <name> --total-retention 730
  python3 abstract_sentinel_router.py --rule <DCR id> health
  python3 abstract_sentinel_router.py --rule <DCR id> health on
  python3 abstract_sentinel_router.py --rule <DCR id> --add-routes ftd plan
  python3 abstract_sentinel_router.py --rule <DCR id> --remove-routes ftd apply
  python3 abstract_sentinel_router.py --rule <DCR id> readers
  python3 abstract_sentinel_router.py --rule <DCR id> errors on

Before each change it reads your permissions for exactly that change and says yes, no or could not tell. Rights on
the rule alone are enough to connect, assess the rule and plan; saving the rule (apply, roll back) also needs a right on
the workspace the rule sends to and on the data collection endpoint it names, which the check asks about on rows of
their own. When Azure refuses something, it says which role to ask for and where.

What it changes: the dataFlows of that one rule, after saving a backup in
the current folder; content items you name, each backed up before the change when it exists;
analytics rules you choose in the Rules step; one table's plan or retention (a
PATCH, after saving the table); the Sentinel health diagnostic setting. Assess,
Discover, Verify and Report change nothing. It deletes content it created and nothing else, after you type a
confirmation.
"""
import argparse, datetime, glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile, textwrap, time, urllib.parse, uuid

VERSION = "1.6.1"
# Data Collection Rules: the template's version (azuredeploy.json and family-dcr.bicep emit 2024-03-11), the newest GA
# in the template reference (learn.microsoft.com/azure/templates/microsoft.insights/datacollectionrules).
API = "2024-03-11"
SI_API = "2024-09-01"
IN_STREAM = "Custom-AbstractEventLogs_CL"
CSL, SYSLOG, ALERT = "Microsoft-CommonSecurityLog", "Microsoft-Syslog", "Microsoft-ASimAlertEventLogs"
MARK = "CollectorHostName = 'Abstract'"
MAX_FLOWS, MAX_KQL = 20, 15360          # Azure Monitor service limits for a DCR
STATE_FILE = ".abstract-router.json"
REPORT_DIR = "."
KIT = json.loads(r'''{"asim-alert": {"laneDataFlows": [{"destinations": ["abstractSentinelWorkspace"], "outputStream": "Microsoft-ASimAlertEventLogs", "streams": ["Custom-AbstractEventLogs_CL"], "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) == 'finding' and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _kind = tolower(case(isnotempty(acs_type), acs_type, tostring(['type'])))\n| where _kind == 'finding'\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| where _time > ago(2d)\n| extend _sev = tolower(case(isnotempty(severity), severity, tostring(event.severity)))\n| extend _rule = rule\n| project\n    TimeGenerated = _time,\n    EventCount = iif(isnull(aggregation_count) or aggregation_count < 1, toint(1), toint(aggregation_count)),\n    EventStartTime = case(isnotnull(aggregation_start), aggregation_start, _time),\n    EventEndTime = case(isnotnull(aggregation_end), aggregation_end, _time),\n    EventType = 'Alert',\n    EventSubType = 'Threat',\n    EventResult = 'Success',\n    EventUid = tostring(['id']),\n    EventOriginalUid = tostring(['id']),\n    EventOriginalType = tostring(action),\n    EventSeverity = case(_sev in ('critical', 'high'), 'High', _sev in ('medium', 'warn', 'warning'), 'Medium', _sev == 'low', 'Low', 'Informational'),\n    EventOriginalSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    EventMessage = message,\n    EventProduct = 'Abstract Security Analytics',\n    EventVendor = 'Abstract Security',\n    EventSchemaVersion = '0.1',\n    DvcHostname = host_name,\n    DvcIpAddr = host_ipv4,\n    AlertId = tostring(['id']),\n    AlertName = case(isnotempty(tostring(_rule.name)), tostring(_rule.name), message),\n    AlertDescription = case(isnotempty(tostring(_rule.description)), tostring(_rule.description), message),\n    AlertStatus = 'Active',\n    DetectionMethod = 'Correlation',\n    RuleName = tostring(_rule.name),\n    Rule = tostring(_rule.id),\n    AttackTactics = replace(@'[\\[\\]\"]', '', tostring(threat.tactic_id)),\n    AttackTechniques = replace(@'[\\[\\]\"]', '', tostring(threat.technique_id)),\n    Username = user_name,\n    User = user_name,\n    UsernameType = case(user_name has '@', 'UPN', isnotempty(user_name), 'Simple', ''),\n    UserId = user_id,\n    AdditionalFields = pack('AbstractEventId', tostring(['id']), 'AbstractDataset', tostring(data_stream.dataset), 'AbstractMatchedRules', matched_rules, 'AbstractRelatedEvents', related_events)\n"}], "selectKql": ["tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) == 'finding' and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)"]}, "csl-acs": {"laneDataFlows": [{"destinations": ["abstractSentinelWorkspace"], "outputStream": "Microsoft-CommonSecurityLog", "streams": ["Custom-AbstractEventLogs_CL"], "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) == 'asa') or (tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate') or (tolower(vendor) == 'f5 networks' and tolower(product) == 'big-ip' and tolower(tostring(event.module)) == 'asm')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding'\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| where not(_raw matches regex @'CEF:\\s?\\d+\\|')\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'fortinet' and _p == 'fortigate', 'fortinet', _v == 'f5 networks' and _p == 'big-ip' and tolower(tostring(event.module)) == 'asm', 'f5asm', '')\n| where _lane != ''\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| where _time > ago(2d)\n| extend _action = tolower(tostring(action))\n| extend _asaSev = extract(@'%ASA-(\\d)-\\d+', 1, _raw), _asaId = extract(@'%ASA-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane == 'asa', 'Cisco', _lane == 'fortinet', 'Fortinet', 'F5'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'fortinet', 'Fortigate', 'ASM'),\n    DeviceEventClassID = case(_lane == 'asa', _asaId, isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message) and _lane != 'asa', message, _lane == 'asa', _asaId, tostring(action)),\n    LogSeverity = case(_lane == 'asa', _asaSev, isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, message),\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    SourceTranslatedAddress = tostring(source.nat.ipv4),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = tostring(destination.nat.ipv4),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    CommunicationDirection = case(_lane == 'asa', '', _dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}], "selectKql": ["tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) == 'asa') or (tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate') or (tolower(vendor) == 'f5 networks' and tolower(product) == 'big-ip' and tolower(tostring(event.module)) == 'asm')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)"]}, "csl-cef": {"laneDataFlows": [{"destinations": ["abstractSentinelWorkspace"], "outputStream": "Microsoft-CommonSecurityLog", "streams": ["Custom-AbstractEventLogs_CL"], "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and tostring(event.original) matches regex @'CEF:\\s?\\d+\\|' and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding'\n| extend _raw = tostring(event.original)\n| where _raw matches regex @'CEF:\\s?\\d+\\|'\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| where _time > ago(2d)\n| extend _cefAt = indexof(_raw, 'CEF:')\n| extend _prefix = substring(_raw, 0, _cefAt), _cef = replace(@'^CEF:\\s+', 'CEF:', replace(';', ' ', substring(_raw, _cefAt)))\n| extend _cef = replace(@'^CEF:(\\d+)\\|SmartDefense\\|Check Point\\|', @'CEF:\\1|Check Point|SmartDefense|Check Point|', replace(@'^CEF:(\\d+)\\|\\|', @'CEF:\\1|', _cef))\n| extend d = parse_cef_dictionary(_cef)['Extension'], _h = extract_all(@'((?:[^|\\\\]|\\\\.)*)\\|', _cef)\n| extend _ext = extract(@'^CEF:\\d+(?:\\|(?:[^|\\\\]|\\\\.)*){6}\\|(.*)$', 1, _cef)\n| extend _addl = replace(@'^;', '', replace(@'(?:^|;)(?:DeviceEventClassID|act|app|c6a1|c6a1Label|c6a2|c6a2Label|c6a3|c6a3Label|c6a4|c6a4Label|cat|cfp1|cfp1Label|cfp2|cfp2Label|cfp3|cfp3Label|cfp4|cfp4Label|cn1|cn1Label|cn2|cn2Label|cn3|cn3Label|cnt|cs1|cs1Label|cs2|cs2Label|cs3|cs3Label|cs4|cs4Label|cs5|cs5Label|cs6|cs6Label|destinationDnsDomain|destinationServiceName|destinationTranslatedAddress|destinationTranslatedPort|deviceCustomDate1|deviceCustomDate1Label|deviceCustomDate2|deviceCustomDate2Label|deviceDirection|deviceDnsDomain|deviceExternalId|deviceFacility|deviceInboundInterface|deviceNtDomain|deviceOutboundInterface|devicePayloadId|deviceProcessName|deviceTranslatedAddress|dhost|dmac|dntdom|dpid|dpriv|dproc|dpt|dst|dtz|duid|duser|dvc|dvchost|dvcmac|dvcpid|end|externalId|fileCreateTime|fileHash|fileId|fileModificationTime|filePath|filePermission|fileType|flexDate1|flexDate1Label|flexNumber1|flexNumber1Label|flexNumber2|flexNumber2Label|flexString1|flexString1Label|flexString2|flexString2Label|fname|fsize|in|msg|oldFileCreateTime|oldFileHash|oldFileId|oldFileModificationTime|oldFileName|oldFilePath|oldFilePermission|oldFileSize|oldFileType|out|outcome|proto|reason|request|requestClientApplication|requestContext|requestCookies|requestMethod|rt|shost|smac|sntdom|sourceDnsDomain|sourceServiceName|sourceTranslatedAddress|sourceTranslatedPort|spid|spriv|sproc|spt|src|start|suid|suser|type)=[^;]*', '', strcat(';', replace(@' ([A-Za-z0-9_.-]+)=', @';\\1=', _ext))))\n| extend _h5424 = extract(@'^<\\d{1,3}>\\d\\s+\\S+\\s+(\\S+)', 1, _prefix), _h3164 = extract(@'^(?:<\\d{1,3}>)?[A-Z][a-z]{2}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d\\s+(\\S+)', 1, _prefix)\n| extend _act = tolower(tostring(d['act']))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = replace(@'\\\\(.)', @'\\1', tostring(_h[1])),\n    DeviceProduct = replace(@'\\\\(.)', @'\\1', tostring(_h[2])),\n    DeviceVersion = replace(@'\\\\(.)', @'\\1', tostring(_h[3])),\n    DeviceEventClassID = replace(@'\\\\(.)', @'\\1', tostring(_h[4])),\n    Activity = replace(@'\\\\(.)', @'\\1', tostring(_h[5])),\n    LogSeverity = replace(@'\\\\(.)', @'\\1', tostring(_h[6])),\n    Computer = case(_h5424 != '', _h5424, _h3164 != '', _h3164, isnotempty(host_name), host_name, tostring(d['dvchost'])),\n    CollectorHostName = 'Abstract',\n    EventCount = iif(isnull(toint(d['cnt'])), toint(1), toint(d['cnt'])),\n    ExtID = tostring(d['externalId']),\n    AdditionalExtensions = _addl,\n    SimplifiedDeviceAction = case(_act in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _act startswith 'reset', 'Deny', _act in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted'), 'Allow', tostring(d['act'])),\n    DeviceAction = tostring(d['act']),\n    ApplicationProtocol = tostring(d['app']),\n    DeviceCustomIPv6Address1 = tostring(d['c6a1']),\n    DeviceCustomIPv6Address1Label = tostring(d['c6a1Label']),\n    DeviceCustomIPv6Address2 = tostring(d['c6a2']),\n    DeviceCustomIPv6Address2Label = tostring(d['c6a2Label']),\n    DeviceCustomIPv6Address3 = tostring(d['c6a3']),\n    DeviceCustomIPv6Address3Label = tostring(d['c6a3Label']),\n    DeviceCustomIPv6Address4 = tostring(d['c6a4']),\n    DeviceCustomIPv6Address4Label = tostring(d['c6a4Label']),\n    DeviceEventCategory = tostring(d['cat']),\n    DeviceCustomFloatingPoint1 = toreal(d['cfp1']),\n    DeviceCustomFloatingPoint1Label = tostring(d['cfp1Label']),\n    DeviceCustomFloatingPoint2 = toreal(d['cfp2']),\n    DeviceCustomFloatingPoint2Label = tostring(d['cfp2Label']),\n    DeviceCustomFloatingPoint3 = toreal(d['cfp3']),\n    DeviceCustomFloatingPoint3Label = tostring(d['cfp3Label']),\n    DeviceCustomFloatingPoint4 = toreal(d['cfp4']),\n    DeviceCustomFloatingPoint4Label = tostring(d['cfp4Label']),\n    DeviceCustomNumber1 = toint(d['cn1']),\n    DeviceCustomNumber1Label = tostring(d['cn1Label']),\n    DeviceCustomNumber2 = toint(d['cn2']),\n    DeviceCustomNumber2Label = tostring(d['cn2Label']),\n    DeviceCustomNumber3 = toint(d['cn3']),\n    DeviceCustomNumber3Label = tostring(d['cn3Label']),\n    DeviceCustomString1 = tostring(d['cs1']),\n    DeviceCustomString1Label = tostring(d['cs1Label']),\n    DeviceCustomString2 = tostring(d['cs2']),\n    DeviceCustomString2Label = tostring(d['cs2Label']),\n    DeviceCustomString3 = tostring(d['cs3']),\n    DeviceCustomString3Label = tostring(d['cs3Label']),\n    DeviceCustomString4 = tostring(d['cs4']),\n    DeviceCustomString4Label = tostring(d['cs4Label']),\n    DeviceCustomString5 = tostring(d['cs5']),\n    DeviceCustomString5Label = tostring(d['cs5Label']),\n    DeviceCustomString6 = tostring(d['cs6']),\n    DeviceCustomString6Label = tostring(d['cs6Label']),\n    DestinationDnsDomain = tostring(d['destinationDnsDomain']),\n    DestinationServiceName = tostring(d['destinationServiceName']),\n    DestinationTranslatedAddress = tostring(d['destinationTranslatedAddress']),\n    DestinationTranslatedPort = toint(d['destinationTranslatedPort']),\n    DeviceCustomDate1 = tostring(d['deviceCustomDate1']),\n    DeviceCustomDate1Label = tostring(d['deviceCustomDate1Label']),\n    DeviceCustomDate2 = tostring(d['deviceCustomDate2']),\n    DeviceCustomDate2Label = tostring(d['deviceCustomDate2Label']),\n    CommunicationDirection = tostring(d['deviceDirection']),\n    DeviceDnsDomain = tostring(d['deviceDnsDomain']),\n    DeviceExternalID = tostring(d['deviceExternalId']),\n    DeviceFacility = tostring(d['deviceFacility']),\n    DeviceInboundInterface = tostring(d['deviceInboundInterface']),\n    DeviceNtDomain = tostring(d['deviceNtDomain']),\n    DeviceOutboundInterface = tostring(d['deviceOutboundInterface']),\n    DevicePayloadId = tostring(d['devicePayloadId']),\n    ProcessName = tostring(d['deviceProcessName']),\n    DeviceTranslatedAddress = tostring(d['deviceTranslatedAddress']),\n    DestinationHostName = tostring(d['dhost']),\n    DestinationMACAddress = tostring(d['dmac']),\n    DestinationNTDomain = tostring(d['dntdom']),\n    DestinationProcessId = toint(d['dpid']),\n    DestinationUserPrivileges = tostring(d['dpriv']),\n    DestinationProcessName = tostring(d['dproc']),\n    DestinationPort = toint(d['dpt']),\n    DestinationIP = tostring(d['dst']),\n    DeviceTimeZone = tostring(d['dtz']),\n    DestinationUserID = tostring(d['duid']),\n    DestinationUserName = tostring(d['duser']),\n    DeviceAddress = tostring(d['dvc']),\n    DeviceName = tostring(d['dvchost']),\n    DeviceMacAddress = tostring(d['dvcmac']),\n    ProcessID = toint(d['dvcpid']),\n    EndTime = todatetime(d['end']),\n    ExternalID = toint(d['externalId']),\n    FileCreateTime = tostring(d['fileCreateTime']),\n    FileHash = tostring(d['fileHash']),\n    FileID = tostring(d['fileId']),\n    FileModificationTime = tostring(d['fileModificationTime']),\n    FilePath = tostring(d['filePath']),\n    FilePermission = tostring(d['filePermission']),\n    FileType = tostring(d['fileType']),\n    FlexDate1 = tostring(d['flexDate1']),\n    FlexDate1Label = tostring(d['flexDate1Label']),\n    FlexNumber1 = toint(d['flexNumber1']),\n    FlexNumber1Label = tostring(d['flexNumber1Label']),\n    FlexNumber2 = toint(d['flexNumber2']),\n    FlexNumber2Label = tostring(d['flexNumber2Label']),\n    FlexString1 = tostring(d['flexString1']),\n    FlexString1Label = tostring(d['flexString1Label']),\n    FlexString2 = tostring(d['flexString2']),\n    FlexString2Label = tostring(d['flexString2Label']),\n    FileName = tostring(d['fname']),\n    FileSize = toint(d['fsize']),\n    ReceivedBytes = tolong(d['in']),\n    Message = tostring(d['msg']),\n    OldFileCreateTime = tostring(d['oldFileCreateTime']),\n    OldFileHash = tostring(d['oldFileHash']),\n    OldFileID = tostring(d['oldFileId']),\n    OldFileModificationTime = tostring(d['oldFileModificationTime']),\n    OldFileName = tostring(d['oldFileName']),\n    OldFilePath = tostring(d['oldFilePath']),\n    OldFilePermission = tostring(d['oldFilePermission']),\n    OldFileSize = toint(d['oldFileSize']),\n    OldFileType = tostring(d['oldFileType']),\n    SentBytes = tolong(d['out']),\n    EventOutcome = tostring(d['outcome']),\n    Protocol = tostring(d['proto']),\n    Reason = tostring(d['reason']),\n    RequestURL = tostring(d['request']),\n    RequestClientApplication = tostring(d['requestClientApplication']),\n    RequestContext = tostring(d['requestContext']),\n    RequestCookies = tostring(d['requestCookies']),\n    RequestMethod = tostring(d['requestMethod']),\n    ReceiptTime = tostring(d['rt']),\n    SourceHostName = tostring(d['shost']),\n    SourceMACAddress = tostring(d['smac']),\n    SourceNTDomain = tostring(d['sntdom']),\n    SourceDnsDomain = tostring(d['sourceDnsDomain']),\n    SourceServiceName = tostring(d['sourceServiceName']),\n    SourceTranslatedAddress = tostring(d['sourceTranslatedAddress']),\n    SourceTranslatedPort = toint(d['sourceTranslatedPort']),\n    SourceProcessId = toint(d['spid']),\n    SourceUserPrivileges = tostring(d['spriv']),\n    SourceProcessName = tostring(d['sproc']),\n    SourcePort = toint(d['spt']),\n    SourceIP = tostring(d['src']),\n    StartTime = todatetime(d['start']),\n    SourceUserID = tostring(d['suid']),\n    SourceUserName = tostring(d['suser']),\n    EventType = toint(d['type'])\n"}], "selectKql": ["tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and tostring(event.original) matches regex @'CEF:\\s?\\d+\\|' and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)"]}}''')      # transformations from the Abstract template (kit 1.2.2)
# The template's analytics rules (resource GUID -> its enabledAnalyticsRules id), read from azuredeploy.json at build.
TEMPLATE_RULES = json.loads(r'''{"0a20c889-9dbd-5442-85a5-2b5b3e0108f9": {"id": "finding-multi-source", "name": "Abstract Security - Findings from several sources on one entity"}, "39247486-937c-5d06-bb48-49211a154781": {"id": "finding", "name": "Abstract Security - Finding"}, "3abf8429-d62d-5147-bfc6-88420c0fb37c": {"id": "stored-twice", "name": "Abstract Security - Event stored in two tables"}, "55524617-ba1e-57dd-b1df-26d92628f523": {"id": "table-received-nothing", "name": "Abstract Security - Table received nothing"}, "6126efee-c110-5e32-9653-e66192fc6c77": {"id": "new-source", "name": "Abstract Security - New source seen"}, "6680682b-da30-5a9c-9d66-1ff2b3208d1f": {"id": "playbook-failures", "name": "Abstract Security - Playbook failed"}, "7309f18b-001c-5cac-92da-e84bb7741456": {"id": "finding-severity-raised", "name": "Abstract Security - Finding severity raised"}, "7918c399-841e-5466-ade1-8dc5ac08a6c5": {"id": "repeated-auth-failures", "item": "rule-repeated-auth-failures", "leftTo": "Microsoft's analytics rule \"Brute force attack against user credentials (Uses Authentication Normalization)\", in the Analytics gallery", "name": "Abstract Security - Repeated auth failures followed by success", "tables": ["ASimAuthenticationEventLogs", "AWSCloudTrail", "AbstractEventLogs_CL", "OktaV2_CL", "SecurityEvent", "Syslog"]}, "84a91e4a-ea84-577c-a36d-b30dc37c829e": {"id": "tuned-source-returned", "name": "Abstract Security - Closed finding returned"}, "8c0dfe7d-54e5-5356-8616-1709a3724040": {"id": "ingestion-errors", "name": "Abstract Security - Ingestion errors"}, "982de175-ff77-5c32-8d7c-f78abfac0c00": {"id": "automation-blind", "name": "Abstract Security - Automation blind spot"}, "a8979ebf-506b-5961-8d6a-14d6c6d04cbb": {"id": "data-stopped", "name": "Abstract Security - Data stopped arriving"}, "b775509c-d3e4-53a3-87df-2fecdd3fe4bc": {"id": "finding-no-entity", "name": "Abstract Security - Findings with no entity"}, "c0543ccb-b53d-5e56-917f-9210def2c413": {"id": "high-or-critical", "name": "Abstract Security - High or Critical event"}, "c6f0aa40-be74-5ccb-a773-b868c0e73d94": {"id": "rule-health", "name": "Abstract Security - Abstract analytics rule failing or changed"}, "eefcc398-d2dc-56f4-923d-7cb2a18125db": {"id": "verdict-not-run", "name": "Abstract Security - ASTRO verdict missing"}, "fb1bca66-a598-54fc-b772-bdbfdcd0cf2f": {"id": "finding-no-incident", "name": "Abstract Security - Finding with no incident"}, "ff99ebc5-d373-5a1b-8794-50292846aa2a": {"id": "finding-lag", "name": "Abstract Security - Finding lag above threshold"}}''')

T_EXPR = "case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())"
KIND = "tolower(case(isnotempty(acs_type), acs_type, tostring(['type'])))"
NOT_FINDING = KIND + " != 'finding'"
RECENT = T_EXPR + " > ago(2d)"
COMMON = "%s and %s" % (NOT_FINDING, RECENT)
CEF_RX = r"tostring(event.original) matches regex @'CEF:\s?\d+\|'"
NOT_CEF = "not(%s)" % CEF_RX      # the csl-cef selection, negated: a "CEF: 0|" or "CEF:2|" line is never stored twice
FINDING = KIND + " == 'finding'"
FINDING_SEL = "%s and %s" % (FINDING, RECENT)

# ======================================================================= look
def _tty():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"

COLOR = _tty()
PAL = {"pink": (255, 33, 107), "mid": (232, 0, 93), "deep": (194, 0, 76), "teal": (1, 230, 157),
       "amber": (245, 198, 30), "blue": (46, 155, 240), "grey": (150, 150, 160), "white": (255, 255, 255)}


def c(text, color=None, bold=False, dim=False):
    if not COLOR:
        return str(text)
    pre = ""
    if bold:
        pre += "\033[1m"
    if dim:
        pre += "\033[2m"
    if color:
        r, g, b = PAL[color]
        pre += "\033[38;2;%d;%d;%dm" % (r, g, b)
    return pre + str(text) + "\033[0m"


def width():
    return max(72, min(shutil.get_terminal_size((100, 30)).columns, 120))


def rule_line(ch="─", color="deep"):
    print(c(ch * width(), color))


def banner():
    w = width()
    print()
    print(c("  ▌", "pink") + c("ABSTRACT", "white", bold=True) + c(" SECURITY", "pink", bold=True)
          + c("   Sentinel, changed in place  v" + VERSION, "grey"))
    print(c("  ▌", "pink") + c("Route Abstract sources into Microsoft's own Sentinel tables, by hand, safely.", "grey"))
    print(c("─" * w, "deep"))


def h1(text):
    print()
    print(c("▌ ", "pink") + c(text, "white", bold=True))
    rule_line()


def h2(text):
    print()
    print(c("  " + text, "pink", bold=True))


def ok(text):
    print(c("  ✓ ", "teal", bold=True) + text)


def warn(text):
    print(c("  ! ", "amber", bold=True) + text)


def bad(text):
    print(c("  ✗ ", "pink", bold=True) + text)


def info(text, indent=4):
    # A web address or a resource id is never cut at a hyphen or mid-word: it must stay one piece to be copied.
    for line in textwrap.wrap(text, width() - indent, break_long_words=False, break_on_hyphens=False) or [""]:
        print(" " * indent + line)


def kv(label, value, lw=16):
    lines = textwrap.wrap(str(value), width() - lw - 4) or [""]
    print("  " + c(label.ljust(lw), "grey") + lines[0])
    for line in lines[1:]:
        print("  " + " " * lw + line)


def table(rows, cols, heads=None, colors=None):
    if not rows:
        print(c("    (no rows)", "grey"))
        return
    heads = heads or cols
    cell = lambda r, k: "" if r.get(k) is None else str(r.get(k))
    w = {k: min(46, max(len(h), *(len(cell(r, k)) for r in rows))) for k, h in zip(cols, heads)}
    print("    " + "  ".join(c(h.ljust(w[k]), "grey", bold=True) for k, h in zip(cols, heads)))
    for r in rows:
        parts = []
        for k in cols:
            v = cell(r, k)
            v = v if len(v) <= w[k] else v[:w[k] - 1] + "…"
            col = (colors or {}).get(k)
            parts.append(c(v.ljust(w[k]), col(r) if callable(col) else col) if col else v.ljust(w[k]))
        print("    " + "  ".join(parts))


def num(n):
    try:
        return "{:,}".format(int(n))
    except (TypeError, ValueError):
        return "-"


def pct(n, d):
    return "-" if not d else "%d%%" % round(100.0 * (n or 0) / d)


NONINTERACTIVE = []     # set by --non-interactive: nothing is asked, a question takes its default and a change stops


def ask(prompt, default=""):
    if NONINTERACTIVE:
        return default
    try:
        v = input(c("  › ", "pink", bold=True) + prompt + (c(" [%s]" % default, "grey") if default else "") + " ")
    except EOFError:
        return default
    return v.strip() or default


def confirm(prompt, typed=None):
    if NONINTERACTIVE:
        warn("Stopped before the change: add --yes to allow it (%s)." % prompt.rstrip("?"))
        return False
    if typed:
        v = ask("%s Type %s to go ahead:" % (prompt, c(typed, "amber", bold=True)))
        return v == typed
    return ask(prompt + " (y/N)").lower() in ("y", "yes")


def pause():
    if sys.stdin.isatty():
        ask(c("Enter to go back", "grey"))


# ======================================================================= catalog
# One entry per lane this tool can add. "takes" is the Abstract vendor/product
# test (lower case). Microsoft strings and rule facts were read from the
# Azure-Sentinel repository (commit 079c97c, 2026-12-14) and Microsoft Learn.
LANES = {
    "cef": {
        "title": "CEF from any vendor", "table": "CommonSecurityLog", "out": CSL, "default": True,
        "status": "tested", "family": "cef",
        "what": "Events that arrive as CEF. The CEF header supplies DeviceVendor and DeviceProduct, exactly as "
                "Microsoft's own CEF collector would. The Abstract template's 'CEF sources' transformation.",
        "ms": "Every CEF solution (Palo Alto PAN-OS, Fortinet, Check Point, ...) reads these rows.",
        "terms": ["CommonSecurityLog"],
    },
    "fortigate": {
        "title": "Fortinet FortiGate (key=value)", "table": "CommonSecurityLog", "out": CSL, "default": True,
        "status": "tested", "family": "acs", "vendor": ("fortinet", "fortigate"),
        "what": "FortiGate in its own key=value format (direct or through FortiAnalyzer), mapped from the Abstract "
                "fields. DeviceVendor 'Fortinet', DeviceProduct 'Fortigate'. DeviceName falls back to devname in "
                "the raw line, and DeviceEventCategory takes the FortiGate type (traffic, utm, event) so Microsoft's "
                "ASIM FortiGate parser picks the traffic rows up.",
        "ms": "Fortinet FortiGate solution: 0 analytics rules in the solution; the gallery rule 'Fortinet - Beacon "
              "pattern detected' (traffic). ASIM parsers: NetworkSession (needs DeviceEventCategory 'traffic', "
              "skips action 'dns') and Dns (DNS filter logs, log id ...54000). No Microsoft parser reads FortiGate "
              "UTM (web filter, application control, file filter), system, VPN or user events from "
              "CommonSecurityLog.",
        "terms": ["Fortinet", "FortiGate", "FortinetFortiGate"],
    },
    "asa": {
        "title": "Cisco ASA (key=value fields)", "table": "CommonSecurityLog", "out": CSL, "default": False,
        "status": "built", "family": "acs", "vendor": ("cisco", "asa"),
        "what": "Cisco ASA mapped from the Abstract fields. DeviceVendor 'Cisco', DeviceProduct 'ASA', "
                "DeviceEventClassID the message id.",
        "caution": "Turn this on when your ASA events carry the raw line. Microsoft's ASA parser reads the "
                   "action from Message; with no raw line Message is empty and it reports every 106100 event, "
                   "denied ones included, as Allow. Discover shows the share of ASA events with a raw line.",
        "ms": "Cisco ASA solution: 3 rules (threat detection 733101-733105, attack rate 733100, possible data "
              "exfiltration); ASIM _ASim_NetworkSession_CiscoASA and _ASim_Authentication_CiscoASA.",
        "terms": ["Cisco ASA", "CiscoASA", '"ASA"'],
    },
    "palo-syslog": {
        "title": "Palo Alto PAN-OS (CSV, Strata Logging Service, Abstract fields)", "table": "CommonSecurityLog", "out": CSL, "default": True,
        "status": "tested", "family": "palo", "vendor": ("paloaltonetworks", "*"),
        "what": "Palo Alto firewall events that are not CEF (native PAN-OS syslog CSV, Strata Logging Service CSV, or Abstract fields with no raw line), mapped to the columns Palo Alto's own CEF "
                "format fills: DeviceVendor 'Palo Alto Networks', DeviceProduct 'PAN-OS', Activity the log type, "
                "cs1-cs6 rule, URL category, virtual system, zones and log profile.",
        "ms": "Palo Alto PAN-OS solution: 5 rules (beaconing on TRAFFIC, unusual threat signatures on THREAT, "
              "internal to external port scan, nmap top 100, COVID-19 hash IOC); ASIM PaloAltoCEF parsers for "
              "NetworkSession (Activity TRAFFIC), WebSession, Authentication.",
        "terms": ["Palo Alto Networks", "PaloAlto", "PAN-OS"],
    },
    "ftd": {
        "title": "Cisco Firepower Threat Defense (%FTD syslog)", "table": "CommonSecurityLog", "out": CSL,
        "default": True, "status": "tested", "family": "syslog", "vendor": ("cisco", "firepower"),
        "what": "FTD syslog (%FTD-<sev>-<id>) mapped to what Microsoft's 'Cisco ASA/FTD via AMA' connector "
                "writes: DeviceVendor 'Cisco', DeviceProduct 'FTD', DeviceEventClassID the message id, Message the "
                "%FTD text that the ASIM parser reads with parse-kv.",
        "ms": "Cisco ASA solution: 'Cisco ASA - Possible Data Exfiltration Detection' (DeviceProduct has_any ASA, "
              "FTD) plus the two 7331xx rules; ASIM _ASim_NetworkSession_CiscoFTD (ids 430001/2/3/5/7).",
        "terms": ['"ftd"', "CiscoFTD", "Cisco ASA"],
    },
    "sonicwall": {
        "title": "SonicWall firewall (key=value)", "table": "CommonSecurityLog", "out": CSL, "default": False,
        "status": "tested", "family": "syslog", "vendor": ("sonicwall", "*"),
        "what": "SonicWall's own key=value syslog mapped to CommonSecurityLog: DeviceVendor 'SonicWall', "
                "DeviceEventClassID the message id (m), Message msg, and every key=value pair in "
                "AdditionalExtensions the way Microsoft's parser splits them.",
        "caution": "Microsoft's SonicWall content expects the ArcSight (CEF) format: its ASIM parser keeps just the rows "
                   "with gcat 3, 5, 6 or 10, and the default SonicWall syslog format has no gcat. The rows land, "
                   "but the ASIM parser will not show them until the firewalls send ArcSight format.",
        "ms": "SonicWall Firewall solution: 2 Experimental rules (Capture ATP malicious file, id 1631; allowed "
              "SSH/Telnet/RDP through the ASIM parser); ASIM _ASim_NetworkSession_SonicWallFirewall.",
        "terms": ["SonicWall"],
    },
    "findings": {
        "title": "Abstract findings to ASimAlertEventLogs", "table": "ASimAlertEventLogs", "out": ALERT,
        "default": True, "status": "built", "family": "finding",
        "what": "Abstract findings (type finding) to Microsoft's ASIM Alert table. The Abstract template's "
                "'ASIM Alert' route; the template's 'Abstract Security - Finding' rule reads it.",
        "ms": "Read by the Abstract analytics rules and by any rule on _Im_AlertEvent.",
        "terms": ["ASimAlertEventLogs", "_Im_AlertEvent"],
    },
}
ORDER = ["cef", "fortigate", "asa", "palo-syslog", "ftd", "sonicwall", "findings"]
BUILTIN = set(LANES)

# ----------------------------------------------------------------------- catalog files
# What this file was built with, and what a release's catalog folder can replace without a new tool: the template's
# transformations (KIT), its analytics rules, the routes that are data (DATA: a predicate and a transformation each,
# in the shape of the template's own route files), the vendor catalog and the content bundle. The PowerShell module
# downloads the catalog files of a release, checks each against the manifest's sha256, and names the folder in
# ABSTRACT_SENTINEL_CATALOG; this tool never downloads anything itself.
CATALOG_SCHEMA = 1
DATA = json.loads(r'''{"lanes": [{"exclusiveWith": ["csl-acs"], "family": "csl", "group": "commonsecuritylog", "label": "F5 BIG-IP ASM (WAF)", "match": {"product": ["big-ip"], "vendor": ["f5 networks"]}, "name": "csl-vendors", "option": "f5-asm", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'f5 networks' and tolower(product) == 'big-ip' and tolower(tostring(event.module)) == 'asm')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'f5 networks' and tolower(product) == 'big-ip' and tolower(tostring(event.module)) == 'asm')", "transformChars": 9325, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'f5 networks' and tolower(product) == 'big-ip' and tolower(tostring(event.module)) == 'asm')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}, {"family": "syslog", "familyOnly": true, "group": "syslog", "match": {"messageSelected": ["Cisco ACI", "Cisco SD-WAN", "Cisco Secure Cloud Analytics", "Cisco UCS", "CiscoMeraki", "Digital Guardian Data Loss Prevention", "IllumioSaaS", "OracleDatabaseAudit", "Pulse Connect Secure", "Pure Storage"], "pairs": ["citrix/netscaler", "watchguard/firebox"], "product": ["firebox", "netscaler"], "syslogTags": ["ACTIONidentity", "CISE", "CSCO", "EPOEvents", "ERAServer", "Exabeam", "GitLab-Access-Logs", "GitLab-Application-Logs", "GitLab-Audit-Logs", "RT_FLOW", "RT_IDS", "SymantecServer", "SyslogAlertForwarderNSP", "box_Firewall_Activity", "cisco_wsa", "gw-audit", "hostd-probe", "openvpn", "vmkwarning", "vpxd-main"], "vendor": ["citrix", "watchguard"]}, "name": "syslog-vendors", "option": "syslog-vendors", "outputStream": "Microsoft-Syslog", "provenance": {"columns": "src/tables/Syslog.json", "kind": "authored", "source": "kql/SyslogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and (tostring(event.original) matches regex @'(?i)^(?:<\\d+>)?(?:(?:[a-z]{3}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?|\\d{4}-\\d\\d-\\d\\dT\\S+|\\d\\s+\\d{4}-\\d\\d-\\d\\d\\S*)\\s+(?:[+-]\\d\\d:?\\d\\d\\s+)?)?(?:[^\\s\\[\\]]*[^\\s\\[\\]:]\\s+)?(?:ACTIONidentity|CISE(?:_\\w+)?|CSCO|EPOEvents|ERAServer|Exabeam|GitLab\\-Access\\-Logs|GitLab\\-Application\\-Logs|GitLab\\-Audit\\-Logs|RT_FLOW|RT_IDS|SymantecServer|SyslogAlertForwarderNSP|box_Firewall_Activity|cisco_wsa|gw\\-audit|hostd\\-probe|openvpn|vmkwarning|vpxd\\-main)(?:\\[\\d+\\])?(?::|\\s)' or strcat(tolower(vendor), '/', tolower(product)) in ('citrix/netscaler', 'watchguard/firebox') or tostring(event.original) matches regex @'(?i:%FW-6-LOG_SUMMARY:)|\\[\\*\\*\\].*\\[\\*\\*\\].*\\[\\*\\*\\][^-]*.*->|(?:\\|Lancope\\|Stealthwatch\\|)|%UCSM-\\d-|(?:^(?:<\\d{1,3}>)?1\\s+\\d{9,10}\\.\\d{9}\\s+\\S+\\s+(?:airmarshal_events|bridge_anyconnect_client_vpn_firewall|cellular_firewall|events|firewall|flows|ids-alerts|ip_flow_end|ip_flow_start|security_event|urls|vpn_firewall)\\s)|(?i:illumio_pce/agent)|(?i:illumio_pce/collector)|(?i:Oracle Unified Audit)|\\sPulseSecure:\\s|(?i:purity\\.alert)' or ((tostring(event.original) matches regex @'%LOG_LOCAL' and tostring(event.original) matches regex @'(?i)SYSTEM_MSG') or (tostring(event.original) matches regex @'(?i)managed_device_id' and tostring(event.original) matches regex @'(?i)number_of_incidents'))) and isnotempty(tostring(event.original)) and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "transformChars": 10781, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and (tostring(event.original) matches regex @'(?i)^(?:<\\d+>)?(?:(?:[a-z]{3}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?|\\d{4}-\\d\\d-\\d\\dT\\S+|\\d\\s+\\d{4}-\\d\\d-\\d\\d\\S*)\\s+(?:[+-]\\d\\d:?\\d\\d\\s+)?)?(?:[^\\s\\[\\]]*[^\\s\\[\\]:]\\s+)?(?:ACTIONidentity|CISE(?:_\\w+)?|CSCO|EPOEvents|ERAServer|Exabeam|GitLab\\-Access\\-Logs|GitLab\\-Application\\-Logs|GitLab\\-Audit\\-Logs|RT_FLOW|RT_IDS|SymantecServer|SyslogAlertForwarderNSP|box_Firewall_Activity|cisco_wsa|gw\\-audit|hostd\\-probe|openvpn|vmkwarning|vpxd\\-main)(?:\\[\\d+\\])?(?::|\\s)' or strcat(tolower(vendor), '/', tolower(product)) in ('citrix/netscaler', 'watchguard/firebox') or tostring(event.original) matches regex @'(?i:%FW-6-LOG_SUMMARY:)|\\[\\*\\*\\].*\\[\\*\\*\\].*\\[\\*\\*\\][^-]*.*->|(?:\\|Lancope\\|Stealthwatch\\|)|%UCSM-\\d-|(?:^(?:<\\d{1,3}>)?1\\s+\\d{9,10}\\.\\d{9}\\s+\\S+\\s+(?:airmarshal_events|bridge_anyconnect_client_vpn_firewall|cellular_firewall|events|firewall|flows|ids-alerts|ip_flow_end|ip_flow_start|security_event|urls|vpn_firewall)\\s)|(?i:illumio_pce/agent)|(?i:illumio_pce/collector)|(?i:Oracle Unified Audit)|\\sPulseSecure:\\s|(?i:purity\\.alert)' or ((tostring(event.original) matches regex @'%LOG_LOCAL' and tostring(event.original) matches regex @'(?i)SYSTEM_MSG') or (tostring(event.original) matches regex @'(?i)managed_device_id' and tostring(event.original) matches regex @'(?i)number_of_incidents'))) and isnotempty(tostring(event.original)) and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding'\n| where (tostring(event.original) matches regex @'(?i)^(?:<\\d+>)?(?:(?:[a-z]{3}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?|\\d{4}-\\d\\d-\\d\\dT\\S+|\\d\\s+\\d{4}-\\d\\d-\\d\\d\\S*)\\s+(?:[+-]\\d\\d:?\\d\\d\\s+)?)?(?:[^\\s\\[\\]]*[^\\s\\[\\]:]\\s+)?(?:ACTIONidentity|CISE(?:_\\w+)?|CSCO|EPOEvents|ERAServer|Exabeam|GitLab\\-Access\\-Logs|GitLab\\-Application\\-Logs|GitLab\\-Audit\\-Logs|RT_FLOW|RT_IDS|SymantecServer|SyslogAlertForwarderNSP|box_Firewall_Activity|cisco_wsa|gw\\-audit|hostd\\-probe|openvpn|vmkwarning|vpxd\\-main)(?:\\[\\d+\\])?(?::|\\s)' or strcat(tolower(vendor), '/', tolower(product)) in ('citrix/netscaler', 'watchguard/firebox') or tostring(event.original) matches regex @'(?i:%FW-6-LOG_SUMMARY:)|\\[\\*\\*\\].*\\[\\*\\*\\].*\\[\\*\\*\\][^-]*.*->|(?:\\|Lancope\\|Stealthwatch\\|)|%UCSM-\\d-|(?:^(?:<\\d{1,3}>)?1\\s+\\d{9,10}\\.\\d{9}\\s+\\S+\\s+(?:airmarshal_events|bridge_anyconnect_client_vpn_firewall|cellular_firewall|events|firewall|flows|ids-alerts|ip_flow_end|ip_flow_start|security_event|urls|vpn_firewall)\\s)|(?i:illumio_pce/agent)|(?i:illumio_pce/collector)|(?i:Oracle Unified Audit)|\\sPulseSecure:\\s|(?i:purity\\.alert)' or ((tostring(event.original) matches regex @'%LOG_LOCAL' and tostring(event.original) matches regex @'(?i)SYSTEM_MSG') or (tostring(event.original) matches regex @'(?i)managed_device_id' and tostring(event.original) matches regex @'(?i)number_of_incidents')))\n| extend _raw = tostring(event.original)\n| where isnotempty(_raw) and not(_raw matches regex @'CEF:\\s?\\d+\\|')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| where _time > ago(2d)\n| extend _pri = toint(extract(@'^<(\\d{1,3})>', 1, _raw)), _b = replace(@'^<\\d{1,3}>', '', _raw)\n| extend _is5424 = _b matches regex @'^\\d\\s+\\d{4}-\\d\\d-\\d\\d'\n| extend _ts = case(_is5424, extract(@'^\\d\\s+(\\S+)\\s', 1, _b), extract(@'^(\\d{4}-\\d\\d-\\d\\dT\\S+)\\s', 1, _b) != '', extract(@'^(\\d{4}-\\d\\d-\\d\\dT\\S+)\\s', 1, _b), extract(@'^([A-Z][a-z]{2}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d)\\s', 1, _b))\n| extend _rest = case(_is5424, replace(@'^\\d\\s+\\S+\\s+', '', _b), _ts != '', replace(@'^(?:\\d{4}-\\d\\d-\\d\\dT\\S+|[A-Z][a-z]{2}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d)\\s+', '', _b), _b)\n| extend _host = case(_ts != '', extract(@'^(\\S+)', 1, _rest), '')\n| extend _tail = case(_ts != '', replace(@'^\\S+\\s+', '', _rest), _rest)\n| extend _proc5424 = extract(@'^(\\S+)\\s+\\S+\\s+\\S+\\s+(?:-|\\[.*?\\])\\s*(.*)$', 1, _tail), _msg5424 = extract(@'^(\\S+)\\s+\\S+\\s+\\S+\\s+(?:-|\\[.*?\\])\\s*(.*)$', 2, _tail), _pid5424 = extract(@'^\\S+\\s+(\\d+)\\s', 1, _tail)\n| extend _proc3164 = extract(@'^(?:\\S+\\s+)??([A-Za-z_][\\w./-]*?)(?:\\[\\d+\\])?:\\s', 1, _tail), _pid3164 = extract(@'^(?:\\S+\\s+)??[A-Za-z_][\\w./-]*?\\[(\\d+)\\]:\\s', 1, _tail), _msg3164 = extract(@'^(?:\\S+\\s+)??[A-Za-z_][\\w./-]*?(?:\\[\\d+\\])?:\\s(.*)$', 1, _tail)\n| extend _vhost = extract(@'(?i)^(?:<\\d+>)?(?:(?:[a-z]{3}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?|\\d{4}-\\d\\d-\\d\\dT\\S+|\\d\\s+\\d{4}-\\d\\d-\\d\\d\\S*)\\s+(?:[+-]\\d\\d:?\\d\\d\\s+)?)?(?:([^\\s\\[\\]]*[^\\s\\[\\]:])\\s+)?((?:ACTIONidentity|CISE(?:_\\w+)?|CSCO|EPOEvents|ERAServer|Exabeam|GitLab\\-Access\\-Logs|GitLab\\-Application\\-Logs|GitLab\\-Audit\\-Logs|RT_FLOW|RT_IDS|SymantecServer|SyslogAlertForwarderNSP|box_Firewall_Activity|cisco_wsa|gw\\-audit|hostd\\-probe|openvpn|vmkwarning|vpxd\\-main))(?:\\[(\\d+)\\])?(?::\\s*|\\s+)([\\s\\S]*)', 1, _raw), _vtag = extract(@'(?i)^(?:<\\d+>)?(?:(?:[a-z]{3}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?|\\d{4}-\\d\\d-\\d\\dT\\S+|\\d\\s+\\d{4}-\\d\\d-\\d\\d\\S*)\\s+(?:[+-]\\d\\d:?\\d\\d\\s+)?)?(?:([^\\s\\[\\]]*[^\\s\\[\\]:])\\s+)?((?:ACTIONidentity|CISE(?:_\\w+)?|CSCO|EPOEvents|ERAServer|Exabeam|GitLab\\-Access\\-Logs|GitLab\\-Application\\-Logs|GitLab\\-Audit\\-Logs|RT_FLOW|RT_IDS|SymantecServer|SyslogAlertForwarderNSP|box_Firewall_Activity|cisco_wsa|gw\\-audit|hostd\\-probe|openvpn|vmkwarning|vpxd\\-main))(?:\\[(\\d+)\\])?(?::\\s*|\\s+)([\\s\\S]*)', 2, _raw), _vpid = extract(@'(?i)^(?:<\\d+>)?(?:(?:[a-z]{3}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?|\\d{4}-\\d\\d-\\d\\dT\\S+|\\d\\s+\\d{4}-\\d\\d-\\d\\d\\S*)\\s+(?:[+-]\\d\\d:?\\d\\d\\s+)?)?(?:([^\\s\\[\\]]*[^\\s\\[\\]:])\\s+)?((?:ACTIONidentity|CISE(?:_\\w+)?|CSCO|EPOEvents|ERAServer|Exabeam|GitLab\\-Access\\-Logs|GitLab\\-Application\\-Logs|GitLab\\-Audit\\-Logs|RT_FLOW|RT_IDS|SymantecServer|SyslogAlertForwarderNSP|box_Firewall_Activity|cisco_wsa|gw\\-audit|hostd\\-probe|openvpn|vmkwarning|vpxd\\-main))(?:\\[(\\d+)\\])?(?::\\s*|\\s+)([\\s\\S]*)', 3, _raw), _vmsg = extract(@'(?i)^(?:<\\d+>)?(?:(?:[a-z]{3}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?|\\d{4}-\\d\\d-\\d\\dT\\S+|\\d\\s+\\d{4}-\\d\\d-\\d\\d\\S*)\\s+(?:[+-]\\d\\d:?\\d\\d\\s+)?)?(?:([^\\s\\[\\]]*[^\\s\\[\\]:])\\s+)?((?:ACTIONidentity|CISE(?:_\\w+)?|CSCO|EPOEvents|ERAServer|Exabeam|GitLab\\-Access\\-Logs|GitLab\\-Application\\-Logs|GitLab\\-Audit\\-Logs|RT_FLOW|RT_IDS|SymantecServer|SyslogAlertForwarderNSP|box_Firewall_Activity|cisco_wsa|gw\\-audit|hostd\\-probe|openvpn|vmkwarning|vpxd\\-main))(?:\\[(\\d+)\\])?(?::\\s*|\\s+)([\\s\\S]*)', 4, _raw)\n| extend _vtag = case(_is5424, '', _vtag)\n| extend _m = case(_is5424 and _msg5424 != '', _msg5424, _vtag != '', _vmsg, _msg3164 != '', _msg3164, _tail)\n| extend _m = case(_vtag == '' and ((_raw matches regex @'%LOG_LOCAL' and _raw matches regex @'(?i)SYSTEM_MSG')) and not(((_m matches regex @'%LOG_LOCAL' and _m matches regex @'(?i)SYSTEM_MSG'))) and ((_tail matches regex @'%LOG_LOCAL' and _tail matches regex @'(?i)SYSTEM_MSG')), _tail, _vtag == '' and ((_raw matches regex @'(?i)%FW-6-LOG_SUMMARY:') or (_raw matches regex @'\\[\\*\\*\\].*\\[\\*\\*\\].*\\[\\*\\*\\][^-]*.*->')) and not(((_m matches regex @'(?i)%FW-6-LOG_SUMMARY:') or (_m matches regex @'\\[\\*\\*\\].*\\[\\*\\*\\].*\\[\\*\\*\\][^-]*.*->'))) and ((_tail matches regex @'(?i)%FW-6-LOG_SUMMARY:') or (_tail matches regex @'\\[\\*\\*\\].*\\[\\*\\*\\].*\\[\\*\\*\\][^-]*.*->')), _tail, _vtag == '' and ((_raw matches regex @'\\|Lancope\\|Stealthwatch\\|')) and not(((_m matches regex @'\\|Lancope\\|Stealthwatch\\|'))) and ((_tail matches regex @'\\|Lancope\\|Stealthwatch\\|')), _tail, _vtag == '' and ((_raw matches regex @'%UCSM-\\d-')) and not(((_m matches regex @'^(\\d+\\s+[\\w]+\\s+\\d+\\s[0-9\\:]+)\\s\\w+\\:\\s([\\w%]+)\\-(\\d+)\\-([\\w\\_]+)\\:\\s([\\S\\s]+)?'))) and ((_tail matches regex @'^(\\d+\\s+[\\w]+\\s+\\d+\\s[0-9\\:]+)\\s\\w+\\:\\s([\\w%]+)\\-(\\d+)\\-([\\w\\_]+)\\:\\s([\\S\\s]+)?')), _tail, _vtag == '' and ((_raw matches regex @'^(?:<\\d{1,3}>)?1\\s+\\d{9,10}\\.\\d{9}\\s+\\S+\\s+(?:airmarshal_events|bridge_anyconnect_client_vpn_firewall|cellular_firewall|events|firewall|flows|ids-alerts|ip_flow_end|ip_flow_start|security_event|urls|vpn_firewall)\\s')) and not(((_m matches regex @'(\\d+.\\d+)\\s([\\w\\-\\_]+)\\s([\\w\\-\\_]+)\\s([\\S\\s]+)$'))) and ((_tail matches regex @'(\\d+.\\d+)\\s([\\w\\-\\_]+)\\s([\\w\\-\\_]+)\\s([\\S\\s]+)$')), _tail, _vtag == '' and ((_raw matches regex @'(?i)managed_device_id' and _raw matches regex @'(?i)number_of_incidents')) and not(((_m matches regex @'(?i)managed_device_id' and _m matches regex @'(?i)number_of_incidents'))) and ((_tail matches regex @'(?i)managed_device_id' and _tail matches regex @'(?i)number_of_incidents')), _tail, _vtag == '' and ((_raw matches regex @'(?i)illumio_pce/agent') or (_raw matches regex @'(?i)illumio_pce/collector')) and not(((_m matches regex @'(?i)illumio_pce/agent') or (_m matches regex @'(?i)illumio_pce/collector'))) and ((_tail matches regex @'(?i)illumio_pce/agent') or (_tail matches regex @'(?i)illumio_pce/collector')), _tail, _vtag == '' and ((_raw matches regex @'(?i)Oracle Unified Audit')) and not(((_m matches regex @'(?i)Oracle Unified Audit'))) and ((_tail matches regex @'(?i)Oracle Unified Audit')), _tail, _vtag == '' and ((_raw matches regex @'\\sPulseSecure:\\s')) and not(((_m matches regex @'^(\\d{4}\\-\\d{2}-\\d{2})\\s(\\d{2}\\:\\d{2}:\\d{2})\\s(\\S+)\\s(\\S+)\\s(\\S+)\\s\\[(\\S+)\\]\\s(.*)\\((.*)?\\)\\[(.*)\\]\\s\\-\\s(.*)'))) and ((_tail matches regex @'^(\\d{4}\\-\\d{2}-\\d{2})\\s(\\d{2}\\:\\d{2}:\\d{2})\\s(\\S+)\\s(\\S+)\\s(\\S+)\\s\\[(\\S+)\\]\\s(.*)\\((.*)?\\)\\[(.*)\\]\\s\\-\\s(.*)')), _tail, _vtag == '' and ((_raw matches regex @'(?i)purity\\.alert')) and not(((_m matches regex @'(?i)purity\\.alert'))) and ((_tail matches regex @'(?i)purity\\.alert')), _tail, _m)\n| extend _sev = binary_and(_pri, 7), _fac = binary_shift_right(_pri, 3)\n| extend _facNames = parse_json('[\"kern\",\"user\",\"mail\",\"daemon\",\"auth\",\"syslog\",\"lpr\",\"news\",\"uucp\",\"cron\",\"authpriv\",\"ftp\",\"ntp\",\"audit\",\"alert\",\"clock\",\"local0\",\"local1\",\"local2\",\"local3\",\"local4\",\"local5\",\"local6\",\"local7\"]')\n| extend _sevNames = parse_json('[\"emerg\",\"alert\",\"crit\",\"err\",\"warning\",\"notice\",\"info\",\"debug\"]')\n| project\n    TimeGenerated = _time,\n    EventTime = _time,\n    Computer = case(_vtag != '' and _vhost != '', _vhost, _host != '', _host, isnotempty(host_name), host_name, ''),\n    HostName = case(_vtag != '' and _vhost != '', _vhost, _host != '', _host, isnotempty(host_name), host_name, ''),\n    HostIP = case(isnotempty(host_ipv4), host_ipv4, host_address),\n    Facility = tostring(_facNames[_fac]),\n    SeverityLevel = tostring(_sevNames[_sev]),\n    ProcessName = case(_is5424, _proc5424, _vtag != '', _vtag, _proc3164),\n    ProcessID = toint(case(_is5424, _pid5424, _vtag != '', _vpid, _pid3164)),\n    SyslogMessage = _m,\n    CollectorHostName = 'Abstract'\n"}], "order": ["asim-alert", "slack-audit", "okta", "crowdstrike-hosts", "crowdstrike-fdr-audit", "crowdstrike-fdr-file", "crowdstrike-fdr-network", "crowdstrike-fdr-process", "crowdstrike-fdr-auth", "crowdstrike-fdr-dns", "crowdstrike-fdr-registry", "crowdstrike-fdr-user", "crowdstrike-fdr-other", "aws-cloudtrail", "aws-vpcflow", "aws-waf", "aws-s3-access", "aws-route53-resolver", "aws-guardduty", "aws-alb", "gcp-audit", "windows-securityevent", "windows-event", "csl-cef", "csl-vendors", "csl-acs", "zscaler-nss-web", "zscaler-zia-web", "zscaler-zia-firewall", "zscaler-zia-dns", "palo-strata", "csl-acs-vendors", "syslog", "syslog-appliances", "syslog-vendors", "syslog-f5", "cisco-ios", "cisco-umbrella-web", "cisco-umbrella-dns", "cisco-umbrella-firewall", "proofpoint-tap-clicks-blocked", "proofpoint-tap-clicks-permitted", "proofpoint-tap-messages-blocked", "proofpoint-tap-messages-delivered", "proofpoint-pod-message", "proofpoint-pod-maillog", "tailscale-audit", "meraki-security", "meraki-configuration", "jira-audit", "confluence-audit", "auth0-logs", "openai-audit", "keeper-security-events", "zerofox-alerts", "salesforce", "github", "cloudflare", "netskope-alerts", "netskope-application", "snowflake-query", "snowflake-login", "abnormal-security", "mimecast", "box", "zoom", "onepassword", "databricks", "sentinelone-threats", "sentinelone-activities", "sentinelone-alerts", "qualys", "thinkst", "claude-compliance", "google-workspace", "duo-auth", "sailpoint-events", "duo-activity", "workday-audit", "duo-telephony", "tenable-web-assets", "lookout", "tenable-vulnerabilities", "tenable-assets", "akamai-siem-native", "illumio-flow", "illumio-auditable", "apache", "nginx", "squid", "postgresql", "mongodb", "vcenter", "watchguard", "zscaler-zpa", "aws-cloudfront", "druva", "armis-alerts", "armis-activities", "armis-devices", "gti-alerts", "orca", "pingone", "onelogin", "lastpass", "beyondtrust-audits", "beyondtrust-events", "asim-dhcp", "asim-user-management"], "switchLanes": {"csl-acs-vendors": {"selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and (__VENDOR_TERMS__) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "token": "__VENDOR_TERMS__", "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and (__VENDOR_TERMS__) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, "csl-vendors": {"selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and (__VENDOR_TERMS__) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "token": "__VENDOR_TERMS__", "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and (__VENDOR_TERMS__) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}}, "templateLanes": [{"exclusiveWith": ["csl-acs"], "family": "csl", "group": "commonsecuritylog", "label": "Palo Alto PAN-OS (syslog CSV, Strata Logging Service CSV, or Abstract fields)", "match": {"product": ["firewall", "pan-os", "panos"], "vendor": ["paloaltonetworks", "palo alto networks"]}, "name": "csl-vendors", "option": "palo-syslog", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) in ('paloaltonetworks', 'palo alto networks') and tolower(product) in ('firewall', 'pan-os', 'panos'))) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "tested (lab)", "switchKql": "(tolower(vendor) in ('paloaltonetworks', 'palo alto networks') and tolower(product) in ('firewall', 'pan-os', 'panos'))", "transformChars": 9332, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) in ('paloaltonetworks', 'palo alto networks') and tolower(product) in ('firewall', 'pan-os', 'panos'))) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}, {"exclusiveWith": ["csl-acs", "fortigate-all"], "family": "csl", "group": "commonsecuritylog", "label": "Fortinet FortiGate traffic (key=value)", "match": {"product": ["fortigate"], "vendor": ["fortinet"]}, "name": "csl-vendors", "option": "fortigate", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate' and extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, tostring(event.original)) == 'traffic' and tolower(tostring(action)) != 'dns')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "tested (lab)", "switchKql": "(tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate' and extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, tostring(event.original)) == 'traffic' and tolower(tostring(action)) != 'dns')", "transformChars": 9414, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate' and extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, tostring(event.original)) == 'traffic' and tolower(tostring(action)) != 'dns')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}, {"exclusiveWith": ["csl-acs", "fortigate"], "family": "csl", "group": "commonsecuritylog", "label": "Fortinet FortiGate, every event (key=value)", "match": {"product": ["fortigate"], "vendor": ["fortinet"]}, "name": "csl-vendors", "option": "fortigate-all", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "tested (lab)", "switchKql": "(tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate')", "transformChars": 9280, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}, {"exclusiveWith": ["csl-acs"], "family": "csl", "group": "commonsecuritylog", "label": "Cisco Firepower Threat Defense (%FTD syslog)", "match": {"product": ["firepower", "ftd"], "vendor": ["cisco"]}, "name": "csl-vendors", "option": "ftd", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) in ('firepower', 'ftd') and tostring(event.original) contains '%FTD-')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "tested (lab)", "switchKql": "(tolower(vendor) == 'cisco' and tolower(product) in ('firepower', 'ftd') and tostring(event.original) contains '%FTD-')", "transformChars": 9332, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) in ('firepower', 'ftd') and tostring(event.original) contains '%FTD-')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}, {"exclusiveWith": ["csl-acs"], "family": "csl", "group": "commonsecuritylog", "label": "SonicWall firewall (key=value)", "match": {"product": [], "vendor": ["sonicwall"]}, "name": "csl-vendors", "option": "sonicwall", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'sonicwall')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "tested (lab)", "switchKql": "(tolower(vendor) == 'sonicwall')", "transformChars": 9245, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'sonicwall')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}, {"exclusiveWith": ["csl-acs"], "family": "csl", "group": "commonsecuritylog", "label": "Cisco ASA with the raw %ASA- line", "match": {"product": ["asa"], "vendor": ["cisco"]}, "name": "csl-vendors", "option": "asa", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) == 'asa' and tostring(event.original) contains '%ASA-')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "tested (lab)", "switchKql": "(tolower(vendor) == 'cisco' and tolower(product) == 'asa' and tostring(event.original) contains '%ASA-')", "transformChars": 9317, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) == 'asa' and tostring(event.original) contains '%ASA-')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _raw = tostring(event.original), _v = tolower(vendor), _p = tolower(product)\n| extend _lane = case(_v == 'cisco' and _p == 'asa', 'asa', _v == 'cisco', 'ftd', _v == 'fortinet', 'fortinet', _v == 'f5 networks', 'f5asm', _v == 'sonicwall', 'sonicwall', 'palo')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _dir = tolower(tostring(network.direction)), _dev = case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))\n| extend _cSev = extract(@'%(?:ASA|FTD)-(\\d)-\\d+', 1, _raw), _cId = extract(@'%(?:ASA|FTD)-\\d-(\\d+)', 1, _raw), _asaMsg = extract(@'%ASA-\\d-\\d+:\\s*(.*)$', 1, _raw)\n| extend _ftd = extract(@'(%FTD-\\d-\\d+:.*)$', 1, _raw), _ftdHost = extract(@'(\\S+)\\s*:?\\s+%FTD-', 1, _raw)\n| extend _type = toupper(tostring(event.dataset)), _tid = tostring(threat.group_id), _sev = tolower(tostring(event.severity))\n| extend _c = split(extract(@'(?:^|\\s)(\\d+,\\d{4}/\\d\\d/\\d\\d \\d\\d:\\d\\d:\\d\\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, _raw), ',')\n| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))\n| extend _urlCat = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), '')\n| extend _sw = iif(_lane == 'sonicwall', extract(@'(?:^|\\s)(id=.*)$', 1, _raw), '')\n| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\\1=', strcat(' ', _sw)))\n| extend _swAct = trim(@'\"', extract(@'(?:^|\\s)fw_action=(\"[^\"]*\"|\\S+)', 1, _sw)), _swMsg = trim(@'\"', extract(@'(?:^|\\s)msg=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swProto = extract(@'(?:^|\\s)proto=(\\S+)', 1, _sw), _swNote = trim(@'\"', extract(@'(?:^|\\s)note=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swId = extract(@'(?:^|\\s)id=(\\S+)', 1, _sw), _swSn = extract(@'(?:^|\\s)sn=(\\S+)', 1, _sw), _swFw = extract(@'(?:^|\\s)fw=(\\S+)', 1, _sw)\n| extend _swM = extract(@'(?:^|\\s)m=(\\d+)', 1, _sw), _swPri = extract(@'(?:^|\\s)pri=(\\d+)', 1, _sw)\n| extend _swPolicy = trim(@'\"', extract(@'(?:^|\\s)rule=(\"[^\"]*\"|\\S+)', 1, _sw)), _swApp = trim(@'\"', extract(@'(?:^|\\s)app=(\"[^\"]*\"|\\S+)', 1, _sw))\n| extend _swUser = trim(@'\"', extract(@'(?:^|\\s)usr=(\"[^\"]*\"|\\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\\s)sent=(\\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\\s)rcvd=(\\d+)', 1, _sw))\n| extend _act = case(_lane == 'sonicwall', _swAct, tostring(action))\n| extend _actl = tolower(_act)\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_lane in ('asa', 'ftd'), 'Cisco', _lane == 'fortinet', 'Fortinet', _lane == 'f5asm', 'F5', _lane == 'sonicwall', 'SonicWall', 'Palo Alto Networks'),\n    DeviceProduct = case(_lane == 'asa', 'ASA', _lane == 'ftd', 'FTD', _lane == 'fortinet', 'Fortigate', _lane == 'f5asm', 'ASM', _lane == 'sonicwall', 'Firewall', 'PAN-OS'),\n    DeviceEventClassID = case(_lane in ('asa', 'ftd'), _cId, _lane == 'sonicwall', iif(isnotempty(_swM), _swM, tostring(event.code)), _lane == 'palo', iif(_type == 'THREAT' and isnotempty(_tid), _tid, tostring(message)), isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(_lane == 'asa', _cId, _lane == 'sonicwall', _swMsg, _lane == 'palo', _type, isnotempty(message), tostring(message), _lane == 'ftd', _cId, tostring(action)),\n    LogSeverity = case(_lane in ('asa', 'ftd'), _cSev, _lane == 'sonicwall', _swPri, _lane == 'palo', case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''), isnotempty(severity), severity, tostring(event.severity)),\n    Message = case(_lane == 'asa', _asaMsg, _lane == 'ftd', _ftd, _lane == 'sonicwall', _swMsg, _lane == 'palo', '', tostring(message)),\n    DeviceAction = _act,\n    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'drop-icmp', 'drop icmp', 'block', 'blocked', 'block-url', 'block-continue', 'block-override', 'reject', 'rejected', 'sinkhole') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass', 'trust', 'forward', 'alert', 'continue', 'override'), 'Allow', _act),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),\n    SourceTranslatedPort = toint(source.nat.port),\n    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),\n    DestinationTranslatedPort = toint(destination.nat.port),\n    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),\n    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swApp, _lane == 'palo', tostring(network.application), tostring(network.protocol)),\n    SourceUserName = case(isnotempty(user_name), user_name, _swUser),\n    DestinationUserName = tostring(user.target.name),\n    Computer = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', _swSn, _lane == 'palo', iif(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name), _dev),\n    DeviceName = case(_lane == 'ftd', iif(isnotempty(_ftdHost), _ftdHost, host_name), _lane == 'sonicwall', iif(isnotempty(_swId), _swId, host_name), _lane == 'palo', host_name, _dev),\n    DeviceAddress = _swFw,\n    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _lane == 'sonicwall', _swSn, _lane == 'palo', tostring(device.id), ''),\n    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])), ''),\n    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), _lane == 'palo', iif(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])), ''),\n    DeviceCustomString1Label = iif(_lane in ('ftd', 'palo'), 'Rule', ''),\n    DeviceCustomString1 = case(_lane == 'sonicwall', _swPolicy, _lane in ('ftd', 'palo'), tostring(rule.name), ''),\n    DeviceCustomString2Label = iif(_lane == 'palo', 'URL Category', ''),\n    DeviceCustomString2 = iif(_lane == 'palo', _urlCat, ''),\n    DeviceCustomString3Label = iif(_lane == 'palo', 'Virtual System', ''),\n    DeviceCustomString3 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])), ''),\n    DeviceCustomString4Label = iif(_lane == 'palo', 'Source Zone', ''),\n    DeviceCustomString4 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])), ''),\n    DeviceCustomString5Label = iif(_lane == 'palo', 'Destination Zone', ''),\n    DeviceCustomString5 = iif(_lane == 'palo', iif(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])), ''),\n    DeviceCustomString6Label = iif(_lane == 'palo', 'LogProfile', ''),\n    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, _lane == 'palo', iif(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])), ''),\n    DeviceCustomNumber1Label = iif(_lane == 'palo', 'SessionID', ''),\n    DeviceCustomNumber1 = iif(_lane == 'palo', toint(iif(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))), toint('')),\n    EventCount = iif(_lane == 'palo' and isnotnull(_rep), _rep, toint(1)),\n    SentBytes = iif(_lane == 'sonicwall', _swSent, tolong(network.egress_bytes)),\n    ReceivedBytes = iif(_lane == 'sonicwall', _swRcvd, tolong(network.ingress_bytes)),\n    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), _lane == 'palo', _urlCat, ''),\n    CommunicationDirection = case(_lane in ('fortinet', 'f5asm') and _dir in ('inbound', 'ingress'), '0', _lane in ('fortinet', 'f5asm') and _dir in ('outbound', 'egress'), '1', ''),\n    RequestURL = tostring(url.original),\n    RequestMethod = tostring(http.request.method),\n    RequestClientApplication = tostring(user_agent),\n    FileName = tostring(file.name),\n    FileHash = tostring(file.hash.sha256),\n    AdditionalExtensions = _swKv,\n    Reason = iif(_lane == 'sonicwall', _swNote, tostring(event.reason)),\n    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), _lane == 'sonicwall', extract(@'(?:^|\\s)n=(\\d+)', 1, _sw), _lane == 'palo', tostring(event.id), ''),\n    CollectorHostName = 'Abstract'\n"}, {"exclusiveWith": ["akamai-siem-native"], "family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "Akamai SIEM (Abstract fields)", "match": {"product": ["siem"], "vendor": ["akamai"]}, "name": "csl-acs-vendors", "option": "akamai-siem", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'akamai' and tolower(product) == 'siem')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'akamai' and tolower(product) == 'siem')", "transformChars": 2863, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'akamai' and tolower(product) == 'siem')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, {"family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "Aruba ClearPass (Abstract fields)", "match": {"product": ["clearpass"], "vendor": ["aruba networks"]}, "name": "csl-acs-vendors", "option": "aruba-clearpass", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'aruba networks' and tolower(product) == 'clearpass')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'aruba networks' and tolower(product) == 'clearpass')", "transformChars": 2876, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'aruba networks' and tolower(product) == 'clearpass')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, {"family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "Citrix NetScaler WAF (Abstract fields)", "match": {"product": ["netscaler"], "vendor": ["citrix"]}, "name": "csl-acs-vendors", "option": "netscaler", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'citrix' and tolower(product) == 'netscaler')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'citrix' and tolower(product) == 'netscaler')", "transformChars": 2868, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'citrix' and tolower(product) == 'netscaler')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, {"family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "CyberArk Privilege Cloud (Abstract fields)", "match": {"product": ["cyberark cloud"], "vendor": ["cyberark"]}, "name": "csl-acs-vendors", "option": "cyberark-privilege-cloud", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cyberark' and tolower(product) == 'cyberark cloud')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'cyberark' and tolower(product) == 'cyberark cloud')", "transformChars": 2875, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cyberark' and tolower(product) == 'cyberark cloud')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, {"family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "Delinea Secret Server (Abstract fields)", "match": {"product": ["secret server"], "vendor": ["delinea"]}, "name": "csl-acs-vendors", "option": "delinea-secret-server", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'delinea' and tolower(product) == 'secret server')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'delinea' and tolower(product) == 'secret server')", "transformChars": 2873, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'delinea' and tolower(product) == 'secret server')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, {"family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "Dragos Platform (Abstract fields)", "match": {"product": ["dragos platform"], "vendor": ["dragos"]}, "name": "csl-acs-vendors", "option": "dragos", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'dragos' and tolower(product) == 'dragos platform')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'dragos' and tolower(product) == 'dragos platform')", "transformChars": 2874, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'dragos' and tolower(product) == 'dragos platform')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, {"family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "Illumio Core (Abstract fields)", "match": {"product": ["policy compute engine"], "vendor": ["illumio"]}, "name": "csl-acs-vendors", "option": "illumio", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'illumio' and tolower(product) == 'policy compute engine')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'illumio' and tolower(product) == 'policy compute engine')", "transformChars": 2881, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'illumio' and tolower(product) == 'policy compute engine')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}, {"exclusiveWith": ["meraki-asim"], "family": "csl", "familyOnly": true, "group": "commonsecuritylog", "label": "Cisco Meraki (Abstract fields)", "match": {"product": ["meraki"], "vendor": ["cisco"]}, "name": "csl-acs-vendors", "option": "meraki", "outputStream": "Microsoft-CommonSecurityLog", "provenance": {"columns": "src/tables/CommonSecurityLog.json", "kind": "authored", "source": "kql/CommonSecurityLogAcsVendors.kql"}, "selectKql": "tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) == 'meraki')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)", "status": "built from docs", "switchKql": "(tolower(vendor) == 'cisco' and tolower(product) == 'meraki')", "transformChars": 2864, "transformKql": "source\n| where tolower(case(isnotempty(acs_type), acs_type, tostring(['type']))) != 'finding' and not(tostring(event.original) matches regex @'CEF:\\s?\\d+\\|') and ((tolower(vendor) == 'cisco' and tolower(product) == 'meraki')) and case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)\n| extend _v = tolower(vendor)\n| extend _acsVendor = case(_v == 'akamai', 'akamai', _v == 'aruba networks', 'aruba', _v == 'citrix', 'citrix', _v == 'cyberark', 'cyberark', _v == 'delinea', 'delinea', _v == 'dragos', 'dragos', _v == 'illumio', 'illumio', _v == 'cisco', 'meraki', '')\n| extend _time = case(isnotnull(['timestamp']), ['timestamp'], isnotnull(ingested_time), ingested_time, now())\n| extend _action = tolower(tostring(action))\n| extend _dir = tolower(tostring(network.direction))\n| project\n    TimeGenerated = _time,\n    DeviceVendor = case(_acsVendor == 'akamai', 'Akamai', _acsVendor == 'aruba', 'Aruba Networks', _acsVendor == 'citrix', 'Citrix', _acsVendor == 'cyberark', 'Cyber-Ark', _acsVendor == 'delinea', 'Delinea Software', _acsVendor == 'dragos', 'Dragos', _acsVendor == 'meraki', 'Cisco', 'Illumio'),\n    DeviceProduct = case(_acsVendor == 'akamai', 'akamai_siem', _acsVendor == 'aruba', 'ClearPass', _acsVendor == 'citrix', 'NetScaler', _acsVendor == 'cyberark', 'Vault', _acsVendor == 'delinea', 'Secret Server', _acsVendor == 'dragos', 'Platform', _acsVendor == 'meraki', 'Meraki', tostring(product)),\n    DeviceEventClassID = case(isnotempty(tostring(event.code)), tostring(event.code), tostring(event.id)),\n    Activity = case(isnotempty(message), message, tostring(action)),\n    LogSeverity = case(isnotempty(severity), severity, tostring(event.severity)),\n    Message = message,\n    DeviceAction = tostring(action),\n    SimplifiedDeviceAction = case(_action in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected') or _action startswith 'reset', 'Deny', _action in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'pass'), 'Allow', tostring(action)),\n    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),\n    SourcePort = toint(source_port),\n    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),\n    DestinationPort = toint(dest_port),\n    Protocol = tostring(network.transport),\n    ApplicationProtocol = tostring(network.protocol),\n    SourceUserName = user_name,\n    Computer = host_name,\n    DeviceName = host_name,\n    RequestURL = tostring(url.original),\n    SentBytes = tolong(network.egress_bytes),\n    ReceivedBytes = tolong(network.ingress_bytes),\n    CommunicationDirection = case(_dir in ('inbound', 'ingress'), '0', _dir in ('outbound', 'egress'), '1', ''),\n    Reason = tostring(event.reason),\n    CollectorHostName = 'Abstract'\n"}]}''')
VENDOR_CATALOG = {}
# Every kind of change this tool and abstract-sentinel can make: the REST type, the actions it needs and at which scope,
# the smallest built-in role, Microsoft's page, the by-hand page and the other approach (permissions.src.json at build;
# a release's catalog/permissions.json replaces it). The check before each change and every refusal message read it.
PERMS = json.loads(r'''{"about": "Every kind of change abstract-sentinel can make: the REST type it calls, the Azure actions it needs and where, the smallest built-in role that carries them, the Microsoft Learn page, the by-hand page and the other approach to try when Azure refuses. The source of catalog/permissions.json, of the in-place tool's permission checks and refusal messages, and of the wiki page Permissions for each change. A row's linked list holds a right Azure also checks on a resource the change links to, such as the workspace a rule sends to or the data collection endpoint it names: the action, where it is needed, the built-in roles that carry it and the ones that do not, and whether the lab measured that Azure asks for it. Roles were checked against Azure's built-in role definitions (tools/sentinel-solution/inplace/fixtures/builtin-roles.json) and the Learn page named; a row with confirmed false is not confirmed on Microsoft Learn and is printed as such.", "afterGrant": {"learn": "https://learn.microsoft.com/azure/role-based-access-control/troubleshooting#azure-role-assignments", "learnSays": "Microsoft says a role assignment can take up to 10 minutes to take effect, and that signing out and signing in again forces a refresh.", "measured": "Measured in the lab on 21 December 2026: after signing out and in again a new role worked within one to three minutes (3 of 3 grants); with a sign-in from before the grant it took more than 20 minutes (2 of 2), and Azure's own permissions answer listed the new role while Azure still refused.", "text": "If the role was granted a short while ago: sign out with az account clear (it signs every account out of this Azure CLI), sign in again with az login, wait a minute or two and run this again. Signing in again without signing out can keep the sign-in from before the grant, and with it Azure goes on refusing and the check before a change can answer from before the grant too."}, "changes": [{"anchor": "the-same-change-in-the-azure-portal-by-hand", "api": "2024-03-11", "carriedBy": ["Monitoring Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "routes", "label": "Routes on the rule (apply, roll back, remove)", "learn": "https://learn.microsoft.com/azure/azure-monitor/data-collection/data-collection-rule-create-edit#permissions", "linked": [{"actions": ["Microsoft.OperationalInsights/workspaces/sharedKeys/action"], "carriedBy": ["Monitoring Contributor", "Log Analytics Contributor", "Contributor"], "confirmed": false, "label": "Rule save: right on the linked workspace", "learn": "https://learn.microsoft.com/azure/azure-monitor/logs/manage-access#azure-rbac", "measured": true, "notCarriedBy": ["Log Analytics Reader", "Microsoft Sentinel Contributor"], "note": "Measured in the lab on 21 December 2026. An account with Monitoring Contributor on the rule and nothing else could connect, assess the rule and plan; Azure refused its save of the rule with LinkedAuthorizationFailed and named this action on the workspace. Log Analytics Reader on the workspace did not lift the refusal; Monitoring Contributor on the workspace did. Microsoft Learn does not state this for a Data Collection Rule: it says this action reads the workspace keys and lets a user use the workspace as a destination.", "on": "the workspace the rule sends to", "ops": ["write"], "role": "Monitoring Contributor", "scope": "workspace"}, {"actions": ["Microsoft.Insights/dataCollectionEndpoints/write"], "carriedBy": ["Monitoring Contributor", "Contributor"], "confirmed": false, "label": "Rule save: right on the linked endpoint", "learn": "https://learn.microsoft.com/azure/azure-monitor/data-collection/data-collection-rule-create-edit#permissions", "measured": true, "notCarriedBy": ["Log Analytics Contributor", "Log Analytics Reader", "Microsoft Sentinel Contributor"], "note": "Measured in the lab on 21 December 2026. Once the account held the right on the workspace, Azure refused the same save with LinkedAuthorizationFailed and named this action on the data collection endpoint the rule names. Microsoft Learn's page for creating and editing a rule does not state it. A rule that names no endpoint has no such check.", "on": "the data collection endpoint the rule names", "ops": ["write"], "role": "Monitoring Contributor", "scope": "endpoint"}], "methods": ["put"], "note": "Microsoft Learn names Monitoring Contributor on an existing Data Collection Rule for creating or editing it, and names no right on the workspace or on the data collection endpoint. Azure asked for more in the lab on 21 December 2026: the save of the rule also needs the linked rights of this row.", "other": {"auto": false, "command": "", "text": "None in the tool: a route change is one write of the rule. By hand, Cloud Shell writes the same rule with the same rights, the linked ones included."}, "path": "/providers/microsoft\\.insights/datacollectionrules/[^/]+$", "read": ["Microsoft.Insights/dataCollectionRules/read"], "role": "Monitoring Contributor", "scope": "rule", "side": "inplace", "smallest": {"measured": true, "note": "Measured in the lab on 21 December 2026 with an account holding these three assignments and nothing else: it assessed, planned and saved the rule, verified the routes, took them out and rolled back. With Monitoring Contributor on the rule alone, and then on the rule and the workspace, Apply stopped before the change with exit code 5. Monitoring Contributor on the workspace also carries the hunting queries and the parser, so that account's Apply updated them and left Abstract's analytics rules. Inferred from the role definitions, not run: that one assignment of Monitoring Contributor on a resource group that holds the rule, the workspace and the endpoint is enough.", "text": "Monitoring Contributor on the Data Collection Rule, on the workspace it sends to and on the data collection endpoint it names."}, "step": "", "type": "Microsoft.Insights/dataCollectionRules", "wiki": "microsoft-sentinel/firewall-logs-to-commonsecuritylog", "without": "Plan shows no for this row and says that Apply would stop. Apply and Roll back stop before the backup and the write, with exit code 5. Assess raises a high issue.", "write": ["Microsoft.Insights/dataCollectionRules/write"]}, {"anchor": "what-is-harder-by-hand", "api": "2024-09-01", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "reader-analytics-rules", "label": "Reader update: Abstract analytics rules", "learn": "https://learn.microsoft.com/azure/sentinel/roles", "methods": ["put"], "note": "A reader is an Abstract rule, saved search, parser or workbook that reads a table for the routes it was installed with; after a route change its route list is widened so it sees the moved sources.", "other": {"auto": false, "command": "abstract-sentinel inplace readers --yes", "text": "The routes are applied without it. Someone who can read the rule and holds Microsoft Sentinel Contributor finishes this part later."}, "path": "/providers/microsoft\\.securityinsights/alertrules/[^/]+$", "read": ["Microsoft.SecurityInsights/alertRules/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "", "type": "Microsoft.SecurityInsights/alertRules", "wiki": "microsoft-sentinel/firewall-logs-to-commonsecuritylog", "without": "Apply changes the routes, leaves these readers as they are, lists them and exits with the code for a part left (4 from the in-place tool, 7 from abstract-sentinel). Those rules do not see the moved sources until the readers command runs.", "write": ["Microsoft.SecurityInsights/alertRules/write"]}, {"anchor": "what-is-harder-by-hand", "api": "2020-08-01", "carriedBy": ["Microsoft Sentinel Contributor", "Log Analytics Contributor", "Monitoring Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "reader-saved-searches", "label": "Reader update: saved searches and the parser", "learn": "https://learn.microsoft.com/azure/role-based-access-control/permissions/monitor#microsoftoperationalinsights", "methods": ["put"], "note": "A reader is an Abstract rule, saved search, parser or workbook that reads a table for the routes it was installed with; after a route change its route list is widened so it sees the moved sources.", "other": {"auto": false, "command": "abstract-sentinel inplace readers --yes", "text": "The routes are applied without it. Someone who can read the rule and holds Microsoft Sentinel Contributor finishes this part later."}, "path": "/providers/microsoft\\.operationalinsights/workspaces/[^/]+/savedsearches/[^/]+$", "read": ["Microsoft.OperationalInsights/workspaces/savedSearches/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "", "type": "Microsoft.OperationalInsights/workspaces/savedSearches", "wiki": "microsoft-sentinel/firewall-logs-to-commonsecuritylog", "without": "Apply changes the routes, leaves these readers as they are, lists them and exits with the code for a part left (4 from the in-place tool, 7 from abstract-sentinel). The parser and saved searches do not see the moved sources until the readers command runs.", "write": ["Microsoft.OperationalInsights/workspaces/savedSearches/write"]}, {"api": "2022-04-01", "carriedBy": ["Workbook Contributor", "Microsoft Sentinel Contributor", "Monitoring Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "reader-workbooks", "label": "Reader update: Abstract workbooks", "learn": "https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/monitor#workbook-contributor", "methods": ["put"], "note": "Microsoft Sentinel Contributor carries the same action in Azure's role definition. A reader is an Abstract rule, saved search, parser or workbook that reads a table for the routes it was installed with; after a route change its route list is widened so it sees the moved sources.", "other": {"auto": false, "command": "abstract-sentinel inplace readers --yes", "text": "The routes are applied without it. Someone who can read the rule and holds Workbook Contributor on the workspace's resource group finishes this part later."}, "path": "/providers/microsoft\\.insights/workbooks/[^/]+$", "read": ["Microsoft.Insights/workbooks/read"], "role": "Workbook Contributor", "scope": "wsgroup", "side": "inplace", "step": "", "type": "Microsoft.Insights/workbooks", "wiki": "microsoft-sentinel/workbooks", "without": "Apply changes the routes, leaves these workbooks as they are, lists them and exits with the code for a part left (4 from the in-place tool, 7 from abstract-sentinel). The workbooks do not show the moved sources until the readers command runs.", "write": ["Microsoft.Insights/workbooks/write"]}, {"api": "2024-09-01", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "gallery-rule", "label": "A Microsoft gallery rule from its template", "learn": "https://learn.microsoft.com/azure/sentinel/roles", "methods": ["put"], "other": {"auto": false, "command": "", "text": "None in the tool. In the portal, Analytics, Rule templates, Create rule needs the same right."}, "path": "/providers/microsoft\\.securityinsights/alertrules/[^/]+$", "read": ["Microsoft.SecurityInsights/alertRuleTemplates/read", "Microsoft.SecurityInsights/alertRules/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "use-rules", "type": "Microsoft.SecurityInsights/alertRules", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "The rules step lists the templates and stops before it creates a rule.", "write": ["Microsoft.SecurityInsights/alertRules/write"]}, {"api": "2023-02-01-preview", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.SecurityInsights/alertRules/delete"], "id": "analytics-rule", "kinds": ["analyticsRule"], "label": "Abstract analytics rule", "learn": "https://learn.microsoft.com/azure/sentinel/roles", "methods": ["put", "delete"], "other": {"auto": false, "command": "", "text": "None in the tool: the walkthrough step creates the same rule in the portal, with the same right."}, "path": "/providers/microsoft\\.securityinsights/alertrules/[^/]+$", "read": ["Microsoft.SecurityInsights/alertRules/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "content-rules", "type": "Microsoft.SecurityInsights/alertRules", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.SecurityInsights/alertRules/write"]}, {"api": "2022-10-01", "carriedBy": ["Microsoft Sentinel Contributor", "Log Analytics Contributor", "Monitoring Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.OperationalInsights/workspaces/savedSearches/delete"], "id": "hunting-query", "kinds": ["huntingQuery"], "label": "Abstract hunting query", "learn": "https://learn.microsoft.com/azure/role-based-access-control/permissions/monitor#microsoftoperationalinsights", "methods": ["put", "delete"], "other": {"auto": false, "command": "", "text": "None in the tool: the walkthrough step saves the same query in the portal, with the same right."}, "path": "/providers/microsoft\\.operationalinsights/workspaces/[^/]+/savedsearches/[^/]+$", "read": ["Microsoft.OperationalInsights/workspaces/savedSearches/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "content-hunting", "type": "Microsoft.OperationalInsights/workspaces/savedSearches", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.OperationalInsights/workspaces/savedSearches/write"]}, {"api": "2022-10-01", "carriedBy": ["Microsoft Sentinel Contributor", "Log Analytics Contributor", "Monitoring Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.OperationalInsights/workspaces/savedSearches/delete"], "id": "parser", "kinds": ["parser"], "label": "The parser ASim_AbstractEvent", "learn": "https://learn.microsoft.com/azure/role-based-access-control/permissions/monitor#microsoftoperationalinsights", "methods": ["put", "delete"], "other": {"auto": false, "command": "", "text": "None in the tool: the walkthrough step saves the same function in the portal, with the same right."}, "path": "/providers/microsoft\\.operationalinsights/workspaces/[^/]+/savedsearches/[^/]+$", "read": ["Microsoft.OperationalInsights/workspaces/savedSearches/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "content-parser", "type": "Microsoft.OperationalInsights/workspaces/savedSearches", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.OperationalInsights/workspaces/savedSearches/write"]}, {"api": "2022-04-01", "carriedBy": ["Workbook Contributor", "Microsoft Sentinel Contributor", "Monitoring Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.Insights/workbooks/delete"], "id": "workbook", "kinds": ["workbook"], "label": "Abstract workbook", "learn": "https://learn.microsoft.com/azure/sentinel/roles", "methods": ["put", "delete"], "note": "Beside a Microsoft Sentinel role, which reads the data the workbook shows.", "other": {"auto": false, "command": "", "text": "None in the tool: the walkthrough step saves the same workbook in the portal, with the same right."}, "path": "/providers/microsoft\\.insights/workbooks/[^/]+$", "read": ["Microsoft.Insights/workbooks/read"], "role": "Workbook Contributor", "scope": "wsgroup", "side": "inplace", "step": "content-workbook", "type": "Microsoft.Insights/workbooks", "wiki": "microsoft-sentinel/workbooks", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.Insights/workbooks/write"]}, {"api": "2023-02-01-preview", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.SecurityInsights/automationRules/delete"], "id": "automation-rule", "kinds": ["automationRule"], "label": "Abstract automation rule", "learn": "https://learn.microsoft.com/azure/sentinel/automation/run-playbooks#prerequisites", "methods": ["put", "delete"], "note": "A rule that runs a playbook also needs Microsoft Sentinel's own account to hold Microsoft Sentinel Automation Contributor on the playbook's resource group, granted by an Owner or a User Access Administrator.", "other": {"auto": false, "command": "", "text": "None in the tool: the walkthrough step creates the label rule in the portal, with the same right."}, "path": "/providers/microsoft\\.securityinsights/automationrules/[^/]+$", "read": ["Microsoft.SecurityInsights/automationRules/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "content-automation", "type": "Microsoft.SecurityInsights/automationRules", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.SecurityInsights/automationRules/write"]}, {"api": "2024-09-01", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.SecurityInsights/contentPackages/delete"], "id": "package-record", "kinds": ["contentPackage"], "label": "The Abstract package record in Content hub", "learn": "https://learn.microsoft.com/azure/sentinel/sentinel-solutions-deploy", "methods": ["put", "delete"], "note": "Microsoft Learn asks for this role at the resource group for Content hub installs.", "other": {"auto": false, "command": "", "text": "None. The content works without the record: it is what Content hub lists."}, "path": "/providers/microsoft\\.securityinsights/contentpackages/[^/]+$", "read": ["Microsoft.SecurityInsights/contentPackages/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "", "type": "Microsoft.SecurityInsights/contentPackages", "wiki": "", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.SecurityInsights/contentPackages/write"]}, {"api": "2023-04-01-preview", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.SecurityInsights/contentTemplates/delete"], "id": "content-template", "kinds": ["contentTemplate"], "label": "The Content hub template of an item", "learn": "https://learn.microsoft.com/azure/sentinel/sentinel-solutions-deploy", "methods": ["put", "delete"], "other": {"auto": false, "command": "", "text": "None. The item works without it: the template is what Content hub lists for the item."}, "path": "/providers/microsoft\\.securityinsights/contenttemplates/[^/]+$", "read": ["Microsoft.SecurityInsights/contentTemplates/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "", "type": "Microsoft.SecurityInsights/contentTemplates", "wiki": "", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.SecurityInsights/contentTemplates/write"]}, {"api": "2023-04-01-preview", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.SecurityInsights/metadata/delete"], "id": "content-metadata", "kinds": ["metadata"], "label": "The metadata of an item", "learn": "https://learn.microsoft.com/azure/sentinel/sentinel-solutions-deploy", "methods": ["put", "delete"], "other": {"auto": false, "command": "", "text": "None. The item works without it: the metadata ties the item to the Abstract package in Content hub."}, "path": "/providers/microsoft\\.securityinsights/metadata/[^/]+$", "read": ["Microsoft.SecurityInsights/metadata/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "", "type": "Microsoft.SecurityInsights/metadata", "wiki": "", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.SecurityInsights/metadata/write"]}, {"api": "2022-09-01-preview", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.SecurityInsights/dataConnectorDefinitions/delete"], "id": "connector-page", "kinds": ["dataConnector"], "label": "The Abstract data connector page", "learn": "https://learn.microsoft.com/azure/sentinel/data-connector-ui-definitions-reference", "methods": ["put", "delete"], "other": {"auto": false, "command": "", "text": "None in the tool. Data arrives without the page: it is what Data connectors shows for Abstract."}, "path": "/providers/microsoft\\.securityinsights/dataconnectordefinitions/[^/]+$", "read": ["Microsoft.SecurityInsights/dataConnectorDefinitions/read"], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "inplace", "step": "content-connector", "type": "Microsoft.SecurityInsights/dataConnectorDefinitions", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "Content install stops before the write and names this row.", "write": ["Microsoft.SecurityInsights/dataConnectorDefinitions/write"]}, {"api": "the item's own", "carriedBy": [], "confirmed": true, "covers": ["analytics-rule", "hunting-query", "parser", "workbook", "automation-rule", "package-record", "content-template", "content-metadata", "connector-page"], "delete": [], "id": "content-remove", "label": "Removing a content item this tool created", "learn": "https://learn.microsoft.com/azure/sentinel/roles", "methods": [], "other": {"auto": false, "command": "", "text": "None in the tool. In the portal, deleting the item needs the same right."}, "path": "", "read": [], "role": "The role of the item's own row", "scope": "workspace", "side": "inplace", "step": "", "type": "the item's own type", "wiki": "", "without": "Content remove stops before any delete and names the item's row.", "write": []}, {"api": "2022-10-01", "carriedBy": ["Log Analytics Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "table-settings", "label": "A table's plan or retention", "learn": "https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure#permissions-required", "methods": ["patch"], "note": "Microsoft Learn also names Microsoft.OperationalInsights/workspaces/write for this change; whether Azure asks for it on a table update was not tested. Microsoft Sentinel Contributor does not carry the table action.", "other": {"auto": false, "command": "", "text": "None in the tool. In the portal, Tables, Manage table needs the same right."}, "path": "/providers/microsoft\\.operationalinsights/workspaces/[^/]+/tables/[^/]+$", "read": ["Microsoft.OperationalInsights/workspaces/tables/read"], "role": "Log Analytics Contributor", "scope": "workspace", "side": "inplace", "step": "", "type": "Microsoft.OperationalInsights/workspaces/tables", "wiki": "", "without": "Tables set stops before the change and names this row. Listing the tables still works with read access.", "write": ["Microsoft.OperationalInsights/workspaces/tables/write"]}, {"api": "2021-05-01-preview", "carriedBy": ["Log Analytics Contributor", "Monitoring Contributor", "Contributor"], "confirmed": false, "delete": [], "id": "sentinel-health", "label": "Microsoft Sentinel health and audit turned on", "learn": "https://learn.microsoft.com/azure/sentinel/enable-monitoring", "methods": ["put"], "note": "Microsoft's page for this setting names no role. The two roles carry the action in Azure's role definitions; Microsoft Sentinel Contributor does not.", "other": {"auto": false, "command": "", "text": "None in the tool. In the portal, Microsoft Sentinel, Settings, Auditing and health monitoring needs the same right."}, "path": "/providers/microsoft\\.securityinsights/settings/sentinelhealth/providers/microsoft\\.insights/diagnosticsettings/[^/]+$", "read": ["Microsoft.Insights/diagnosticSettings/read"], "role": "Log Analytics Contributor or Monitoring Contributor", "scope": "workspace", "side": "inplace", "step": "", "type": "Microsoft.Insights/diagnosticSettings", "wiki": "microsoft-sentinel/troubleshooting", "without": "Health on stops before the change and names this row. Health show still works with read access.", "write": ["Microsoft.Insights/diagnosticSettings/write"]}, {"api": "2021-05-01-preview", "carriedBy": ["Monitoring Contributor", "Log Analytics Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "rule-error-logging", "label": "Error logging of the rule (DCRLogErrors)", "learn": "https://learn.microsoft.com/azure/azure-monitor/fundamentals/roles-permissions-security#built-in-monitoring-roles", "linked": [{"actions": ["Microsoft.OperationalInsights/workspaces/sharedKeys/action"], "carriedBy": ["Monitoring Contributor", "Log Analytics Contributor", "Contributor"], "confirmed": true, "label": "Error logging: right on the linked workspace", "learn": "https://learn.microsoft.com/azure/azure-monitor/logs/manage-access#azure-rbac", "measured": true, "notCarriedBy": ["Log Analytics Reader", "Microsoft Sentinel Contributor"], "note": "Measured in the lab on 22 December 2026: with Monitoring Contributor on the rule alone and the setting absent, Azure refused the write with LinkedAuthorizationFailed naming Microsoft.OperationalInsights/workspaces/sharedKeys/action on the workspace; with Monitoring Contributor on the rule and the workspace the setting was created. No right on the endpoint is needed.", "on": "the workspace the setting sends to", "ops": ["write"], "role": "Monitoring Contributor", "scope": "workspace"}], "methods": ["put"], "note": "Microsoft Learn lists creating and editing diagnostic settings under Monitoring Contributor. The setting sends to the workspace by its id, so Azure may also ask for the linked right of this row; that is not measured.", "other": {"auto": false, "command": "", "text": "None in the tool: the walkthrough step adds the same diagnostic setting in the portal, with the same right."}, "path": "/providers/microsoft\\.insights/datacollectionrules/[^/]+/providers/microsoft\\.insights/diagnosticsettings/[^/]+$", "read": ["Microsoft.Insights/diagnosticSettings/read"], "role": "Monitoring Contributor", "scope": "rule", "side": "inplace", "smallest": {"measured": true, "note": "Measured in the lab on 22 December 2026: this combination created the setting, and a run again said it already sends to the workspace.", "text": "Monitoring Contributor on the Data Collection Rule and on the workspace the setting sends to."}, "step": "rule-errors", "type": "Microsoft.Insights/diagnosticSettings", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "Errors on stops before the change and names this row. Assess still says whether error logging is on.", "write": ["Microsoft.Insights/diagnosticSettings/write"]}, {"api": "2022-10-01", "carriedBy": ["Log Analytics Reader", "Reader", "Monitoring Contributor", "Log Analytics Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "workspace-read", "label": "Read the workspace (its id, retention and region)", "learn": "https://learn.microsoft.com/azure/azure-monitor/logs/manage-access#azure-rbac", "methods": [], "note": "Whether Microsoft Sentinel Reader or Contributor can read the workspace itself was not tested; their role definitions carry workspaces/*/read, which names what is below the workspace.", "other": {"auto": true, "command": "", "text": "The tool goes on with the rule alone: connect, assess the rule and plan. Each workspace step is listed as skipped. Apply and Roll back also need the linked rights of Routes on the rule."}, "path": "", "read": ["Microsoft.OperationalInsights/workspaces/read"], "role": "Log Analytics Reader", "scope": "workspace", "side": "read", "step": "", "type": "Microsoft.OperationalInsights/workspaces", "wiki": "", "without": "Connect, Assess (the rule) and Plan work with the rule alone. Apply and Roll back also need the linked rights on the workspace and on the data collection endpoint. Not checked: that a route's table exists, rows arriving, the readers, content, tables and Sentinel health.", "write": []}, {"api": "v1", "carriedBy": ["Log Analytics Reader", "Microsoft Sentinel Reader", "Reader", "Contributor"], "confirmed": true, "delete": [], "id": "workspace-query", "label": "Query the workspace (discover, verify, rows per table)", "learn": "https://learn.microsoft.com/azure/azure-monitor/logs/manage-access#azure-rbac", "methods": [], "other": {"auto": false, "command": "", "text": "None in the tool. The same queries run in Logs in the portal for someone who can read the workspace."}, "path": "", "read": ["Microsoft.OperationalInsights/workspaces/query/read"], "role": "Log Analytics Reader", "scope": "workspace", "side": "read", "step": "", "type": "Microsoft.OperationalInsights/workspaces/query", "wiki": "", "without": "Discover and Verify cannot run. Plan, Apply and Roll back do not need it.", "write": []}, {"api": "2022-04-01", "carriedBy": ["Reader", "Monitoring Contributor", "Microsoft Sentinel Reader", "Log Analytics Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "permissions-read", "label": "Read your own permissions at a scope (the check before each change)", "learn": "https://learn.microsoft.com/rest/api/authorization/permissions/list-for-resource", "methods": [], "other": {"auto": true, "command": "", "text": "The tool says it could not tell, goes on, and lets Azure answer at the change itself."}, "path": "", "read": ["Microsoft.Authorization/permissions/read"], "role": "Reader", "scope": "rule", "side": "read", "step": "", "type": "Microsoft.Authorization/permissions", "wiki": "", "without": "The check prints could not tell for that scope and the change is tried. A refusal is then explained from this file.", "write": []}, {"api": "2021-04-01", "carriedBy": ["Contributor"], "confirmed": true, "delete": [], "id": "template-deployment", "inPlace": {"abstract-destination": {"command": "abstract-sentinel abstract install --items destination", "note": "", "same": true}, "content": {"command": "abstract-sentinel inplace content install --items defaults", "note": "The items the template installs by default. The two automation rules that run a playbook are left out: they need the playbooks, which a deployment installs.", "same": true}, "data-connector": {"command": "abstract-sentinel inplace content install --items data-connector", "note": "", "same": true}, "hunt-daily-value-summary": {"command": "abstract-sentinel inplace content install --items hunt-daily-value", "note": "", "same": true}, "hunt-high-risk-identities": {"command": "abstract-sentinel inplace content install --items hunt-high-risk-identities", "note": "", "same": true}, "hunt-sources-only-in-abstract-table": {"command": "abstract-sentinel inplace content install --items hunt-sources-only-in-abstract-table", "note": "", "same": true}, "parser": {"command": "abstract-sentinel inplace content install --items parser", "note": "", "same": true}, "rule-data-stopped": {"command": "abstract-sentinel inplace content install --items data-stopped", "note": "", "same": true}, "rule-finding": {"command": "abstract-sentinel inplace content install --items finding", "note": "", "same": true}, "rule-high-or-critical": {"command": "abstract-sentinel inplace content install --items high-or-critical", "note": "", "same": true}, "rule-ingestion-errors": {"command": "abstract-sentinel inplace content install --items ingestion-errors", "note": "", "same": true}, "rule-new-source": {"command": "abstract-sentinel inplace content install --items new-source", "note": "", "same": true}, "vendor-asim-alert": {"command": "abstract-sentinel inplace apply --add-routes findings", "note": "Not the separate rule the template makes: this adds a route to the Abstract Data Collection Rule you already have, so the events reach the same table with no new rule, endpoint or Abstract destination. Name that rule with --rule when the settings do not.", "same": false}, "vendor-csl-acs": {"command": "abstract-sentinel inplace apply --add-routes fortigate,asa,f5-asm", "note": "Not the separate rule the template makes: this adds a route to the Abstract Data Collection Rule you already have, so the events reach the same table with no new rule, endpoint or Abstract destination. Name that rule with --rule when the settings do not.", "same": false}, "vendor-csl-cef": {"command": "abstract-sentinel inplace apply --add-routes cef", "note": "Not the separate rule the template makes: this adds a route to the Abstract Data Collection Rule you already have, so the events reach the same table with no new rule, endpoint or Abstract destination. Name that rule with --rule when the settings do not.", "same": false}, "workbook": {"command": "abstract-sentinel inplace content install --items workbook-operations,workbook-detection,workbook-cost,workbook-assessment", "note": "", "same": true}, "workbook-assessment": {"command": "abstract-sentinel inplace content install --items workbook-assessment", "note": "", "same": true}, "workbook-cost-value": {"command": "abstract-sentinel inplace content install --items workbook-cost", "note": "", "same": true}, "workbook-detection-response": {"command": "abstract-sentinel inplace content install --items workbook-detection", "note": "", "same": true}, "workbook-operations": {"command": "abstract-sentinel inplace content install --items workbook-operations", "note": "", "same": true}}, "label": "Install or update a template item (a deployment)", "learn": "https://learn.microsoft.com/azure/azure-monitor/data-collection/data-collection-rule-create-edit#permissions", "methods": [], "note": "Plus every action of the resources the template holds, and User Access Administrator where the template grants a role. A deployment stack also needs Microsoft.Resources/deploymentStacks/write.", "other": {"auto": false, "command": "", "text": "For 20 of the template items a command changes the same thing in place, one resource at a time, with no deployment; for the three vendor items it is a route on the existing rule, not the separate rule the template makes."}, "path": "", "read": [], "role": "Contributor", "scope": "wsgroup", "side": "powershell", "step": "", "type": "Microsoft.Resources/deployments", "wiki": "microsoft-sentinel/change-in-place", "without": "The preview is refused and the step stops. The message names the in-place command when the item has one.", "write": ["Microsoft.Resources/deployments/write", "Microsoft.Resources/deployments/validate/action", "Microsoft.Resources/deployments/whatIf/action"]}, {"api": "from the manifest", "carriedBy": [], "confirmed": true, "delete": [], "id": "template-remove", "label": "Remove a template item (each resource deleted on its own)", "learn": "https://learn.microsoft.com/azure/sentinel/roles", "methods": [], "other": {"auto": false, "command": "abstract-sentinel inplace content remove --items ITEM", "text": "Content this tool installed in place is removed with the in-place command."}, "path": "", "read": [], "role": "The role of each resource's own row", "scope": "wsgroup", "side": "powershell", "step": "", "type": "each resource's own type", "wiki": "microsoft-sentinel/installer", "without": "The delete is refused and the resource is named as kept.", "write": []}, {"api": "2024-09-01", "carriedBy": ["Microsoft Sentinel Contributor", "Contributor"], "confirmed": true, "delete": [], "id": "playbook-automation-rules", "label": "The playbook automation rules", "learn": "https://learn.microsoft.com/azure/sentinel/automation/run-playbooks#prerequisites", "methods": [], "other": {"auto": false, "command": "abstract-sentinel inplace content install --items automation-verdict,automation-tune", "text": "The same rules install in place once the playbooks exist."}, "path": "", "read": [], "role": "Microsoft Sentinel Contributor", "scope": "workspace", "side": "powershell", "step": "use-playbooks", "type": "Microsoft.SecurityInsights/automationRules", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "The step stops when Microsoft Sentinel's grant or a playbook is missing.", "write": ["Microsoft.SecurityInsights/automationRules/write"]}, {"api": "2022-04-01", "carriedBy": ["User Access Administrator", "Owner"], "confirmed": true, "delete": [], "id": "automation-grant", "label": "The one role grant (Microsoft Sentinel may run the playbooks)", "learn": "https://learn.microsoft.com/azure/sentinel/automation/run-playbooks#prerequisites", "methods": [], "other": {"auto": false, "command": "", "text": "The tool prints the exact command for an administrator to run."}, "path": "", "read": ["Microsoft.Authorization/roleAssignments/read"], "role": "User Access Administrator", "scope": "wsgroup", "side": "powershell", "step": "", "type": "Microsoft.Authorization/roleAssignments", "wiki": "microsoft-sentinel/troubleshooting", "without": "The tool checks this right before the change and stops with the command for an administrator.", "write": ["Microsoft.Authorization/roleAssignments/write"]}, {"api": "2022-10-01", "carriedBy": ["Log Analytics Contributor", "Contributor"], "confirmed": true, "delete": ["Microsoft.OperationalInsights/workspaces/tables/delete"], "id": "table-drop", "label": "Drop a table (uninstall --tables)", "learn": "https://learn.microsoft.com/azure/azure-monitor/logs/manage-access#azure-rbac", "methods": [], "other": {"auto": false, "command": "", "text": "None in the tool. In the portal, Tables, Delete needs the same right."}, "path": "", "read": [], "role": "Log Analytics Contributor", "scope": "workspace", "side": "powershell", "step": "", "type": "Microsoft.OperationalInsights/workspaces/tables", "wiki": "reference/tables", "without": "The delete is refused and the table is kept.", "write": []}, {"api": "each its own", "carriedBy": ["Contributor"], "confirmed": true, "delete": [], "id": "workspace-setup", "label": "Workspace, Microsoft Sentinel, resource group, Key Vault, managed identity, Entra app", "learn": "https://learn.microsoft.com/azure/sentinel/prerequisites", "methods": [], "note": "Owner, or Contributor with User Access Administrator, where a role is granted; app registration rights in Microsoft Entra for the two apps.", "other": {"auto": false, "command": "", "text": "None in the tool. The setup walkthrough has a by-hand step for each."}, "path": "", "read": [], "role": "Contributor", "scope": "subscription", "side": "powershell", "step": "", "type": "each resource's own type", "wiki": "get-started/permissions", "without": "Setup status prints the roles you hold against the ones the setup needs.", "write": []}, {"api": "each its own", "carriedBy": ["Key Vault Secrets User", "Key Vault Secrets Officer"], "confirmed": true, "delete": [], "id": "abstract-destination", "label": "The Abstract destination and the API key in Key Vault", "learn": "https://learn.microsoft.com/azure/key-vault/general/rbac-guide", "methods": [], "note": "Key Vault Secrets User reads the key; Key Vault Secrets Officer writes or deletes it. The destination itself is made with the Abstract API key, not an Azure role.", "other": {"auto": false, "command": "", "text": "None in the tool. The walkthrough step makes the destination in the Abstract console."}, "path": "", "read": [], "role": "Key Vault Secrets User", "scope": "wsgroup", "side": "powershell", "step": "abstract-destination", "type": "the Abstract API; Microsoft.KeyVault/vaults/secrets", "wiki": "microsoft-sentinel/installer", "without": "A refused Key Vault read names the role and the step goes on without the key.", "write": []}, {"api": "the portal's own", "carriedBy": ["Microsoft Sentinel Contributor"], "confirmed": true, "delete": [], "id": "microsoft-solution", "label": "A Microsoft Content hub solution for a vendor", "learn": "https://learn.microsoft.com/azure/sentinel/sentinel-solutions-deploy", "methods": [], "note": "Microsoft's documented way to install one outside the portal is a deployment of the solution's own template.", "other": {"auto": false, "command": "", "text": "None in the tool: install it in the portal, in Microsoft Sentinel, Content hub."}, "path": "", "read": [], "role": "Microsoft Sentinel Contributor", "scope": "wsgroup", "side": "portal", "step": "content-hub", "type": "installed by the portal's Content hub", "wiki": "microsoft-sentinel/walkthrough-steps", "without": "This tool installs no Microsoft solution: Microsoft's documented way is a deployment of the solution's own template, or Content hub in the portal. It names the solution and where to install it.", "write": []}], "exitCodes": [{"alone": "0", "code": 0, "from": [["*", 0]], "means": "Done."}, {"alone": "1, and 2 from apply or rollback when the rule changed since it was read", "code": 1, "from": [["*", 1], ["apply", 2], ["rollback", 2]], "means": "A step failed, a refusal by Azure included. Nothing more was written."}, {"alone": "2", "code": 2, "from": [["content", 2], ["tables", 2], ["health", 2], ["errors", 2]], "means": "Bad arguments."}, {"alone": "3", "code": 3, "from": [["*", 3]], "means": "assess found a high issue and wrote its report, check or updates found something new, or Azure is still applying a table change."}, {"alone": "never", "code": 4, "from": [], "means": "Not signed in, or a prerequisite is not installed. Nothing was applied."}, {"alone": "5", "code": 5, "from": [["*", 5]], "means": "Stopped before a change: you declined, --non-interactive ran without --yes, or the check of your permissions answered no."}, {"alone": "2 from verify", "code": 6, "from": [["verify", 2]], "means": "inplace verify could not judge: too early, or a route it could not prove, named with the reason."}, {"alone": "4 from apply", "code": 7, "from": [["apply", 4]], "means": "inplace apply changed the routes and left Abstract's readers, or could not check them. inplace readers finishes that part."}], "grantedBy": "an Owner or a User Access Administrator of that scope", "page": "microsoft-sentinel/change-permissions", "readRole": "Reader", "schema": 1, "scopes": {"endpoint": "the data collection endpoint", "group": "the rule's resource group", "rule": "the Data Collection Rule", "subscription": "the subscription", "workspace": "the workspace", "wsgroup": "the workspace's resource group"}, "site": "https://iamabs3c.github.io/absec-destinations"}''')
CATALOG = {"source": "built in", "version": VERSION, "dir": "", "notes": []}


def read_catalog(d):
    """The catalog in folder d: {"routes": {...} or None, "vendors": {...} or None, "content": folder or "",
    "version": str, "notes": [..]}. A file with another schema is set aside with a note, never half-read."""
    out = {"routes": None, "vendors": None, "permissions": None, "content": "", "version": "", "notes": [], "dir": d}
    if not d or not os.path.isdir(d):
        return out
    for name in ("routes", "vendors", "permissions"):
        f = os.path.join(d, name + ".json")
        if not os.path.exists(f):
            continue
        try:
            j = json.load(open(f))
        except ValueError as e:
            out["notes"].append("%s.json could not be read (%s); the built-in copy is used." % (name, e))
            continue
        if j.get("schema") != CATALOG_SCHEMA:
            out["notes"].append("%s.json has schema %s; this tool reads schema %s. Update the tool: abstract-sentinel "
                                "update" % (name, j.get("schema"), CATALOG_SCHEMA))
            continue
        out[name] = j
        out["version"] = out["version"] or str(j.get("version") or "")
    if os.path.exists(os.path.join(d, "content", "index.json")):
        out["content"] = os.path.join(d, "content")
    return out


def data_entries(data=None):
    """{route id: entry} for the routes that are data. A route id this file builds in code keeps its code."""
    data = DATA if data is None else data
    out = {}
    # templateLanes: the template's shared-dataflow entries (csl-vendors since 1.6.0), still routes this tool adds.
    for e in (data.get("lanes") or []) + (data.get("templateLanes") or []):
        rid = e.get("option") or e.get("name")
        if rid and rid not in BUILTIN:
            out[rid] = e
    return out


def entry_match(e):
    """(vendors, products) a data route takes, lower case, from its "match" field or read from its predicate."""
    m = e.get("match") or {}
    if m:
        return [x.lower() for x in m.get("vendor") or []], [x.lower() for x in m.get("product") or []]
    k = e.get("switchKql") or e.get("selectKql") or ""
    def grab(col):
        got = re.findall(r"tolower\(%s\) == '([^']+)'" % col, k)
        for grp in re.findall(r"tolower\(%s\) in \(([^)]*)\)" % col, k):
            got += re.findall(r"'([^']+)'", grp)
        return sorted(set(got))
    return grab("vendor"), grab("product")


# The vendors (and products) each route in code takes, lower case, as Abstract writes them. Empty products: any.
BUILTIN_MATCH = {"fortigate": (["fortinet"], ["fortigate"]), "asa": (["cisco"], ["asa"]),
                 "palo-syslog": (["paloaltonetworks", "palo alto networks"], []),
                 "ftd": (["cisco"], ["firepower", "ftd"]), "sonicwall": (["sonicwall"], [])}


def route_match(rid):
    if rid in BUILTIN_MATCH:
        return BUILTIN_MATCH[rid]
    e = data_entries().get(rid)
    return entry_match(e) if e else ([], [])


def overlaps(ids):
    """Pairs of routes in ids that take the same vendor's events (cef and findings take by format, not vendor)."""
    ids = sorted(set(ids) - {"cef", "findings"})
    out = []
    for i, a in enumerate(ids):
        va, pa = route_match(a)
        for b in ids[i + 1:]:
            vb, pb = route_match(b)
            if set(va) & set(vb) and (not pa or not pb or set(pa) & set(pb)):
                out.append((a, b))
    return out


# The status words: the built-in routes use the first two, the catalog uses the last four.
STATUS_TEXT = {
    "tested": ("tested in the lab", "tested end to end in the Abstract lab with captured events (verify PASS)"),
    "built": ("built, test on yours", "built and checked by Azure; run Verify on your workspace after Apply"),
    "tested (lab)": ("tested in the lab", "tested end to end in the Abstract lab with captured events (verify PASS)"),
    "tested (public samples)": ("tested on public samples, test on yours",
                                "its selection takes the vendor's published sample events; run Verify on your workspace after Apply"),
    "built from docs": ("built from vendor docs, test on yours",
                        "built from the vendor's documented format and checked by Azure; run Verify on your workspace after Apply"),
    "catalogued": ("listed, no route yet", "listed in the vendor catalog; no route is built for it yet"),
}


def status_text(status, long=False):
    return STATUS_TEXT.get(status, (status or "unknown", status or "unknown"))[1 if long else 0]


def status_tested(status):
    return status in ("tested", "tested (lab)")


def register_data_routes():
    for rid, e in data_entries().items():
        LANES[rid] = {"title": e.get("label") or rid, "table": (e.get("outputStream") or CSL).split("-", 1)[-1],
                      "out": e.get("outputStream") or CSL, "default": False, "status": e.get("status") or "catalogued",
                      "family": e.get("family") or "data", "data": True,
                      "what": e.get("what") or "A route from the catalog (%s)." % (e.get("name") or rid),
                      "ms": e.get("ms") or "", "terms": e.get("terms") or [(e.get("outputStream") or CSL).split("-", 1)[-1]]}
        if rid not in ORDER:
            ORDER.insert(ORDER.index("findings"), rid)


def use_catalog(d):
    """Switch this run to the catalog in folder d. Returns the notes to show."""
    global KIT, TEMPLATE_RULES, DATA, VENDOR_CATALOG, PERMS
    c = read_catalog(d)
    if c["permissions"]:
        PERMS = c["permissions"]
    if c["routes"]:
        r = c["routes"]
        KIT = r.get("kit") or KIT
        TEMPLATE_RULES = r.get("templateRules") or TEMPLATE_RULES
        DATA = r.get("inplace") or DATA
        CATALOG.update({"source": "release catalog files", "version": c["version"] or CATALOG["version"], "dir": d})
    if c["vendors"]:
        VENDOR_CATALOG = c["vendors"]
    if c["content"]:
        CATALOG["content"] = c["content"]
    CATALOG["notes"] = c["notes"]
    return c["notes"]


use_catalog(os.environ.get("ABSTRACT_SENTINEL_CATALOG", ""))
register_data_routes()

# Sources that stay where they are, and why. Matched on vendor (and product) as Abstract writes them.
STAYS = [
    (("microsoft", "office 365"), "OfficeActivity is not writable through a DCR. Microsoft's own Microsoft 365 "
     "connector fills it free of charge and carries Microsoft's 15 rules; if it is on, consider not sending this "
     "source to Sentinel from Abstract at all."),
    (("microsoft", "graph api"), "SigninLogs and AuditLogs are not writable through a DCR; Microsoft's Entra ID "
     "connector fills them. Sign-in and directory events stay in the ASIM tables and AbstractEventLogs_CL."),
    (("microsoft", "*"), "Microsoft's native tables (SecurityAlert, Device*, OfficeActivity, SigninLogs) are not "
     "writable through a DCR; Microsoft's own connectors fill them."),
    (("cisco", "meraki"), "Abstract's ASIM routes are the normalized path for Meraki (Lands shows which ASIM tables "
     "it reaches). Microsoft's Meraki syslog parser reads Syslog just for the devices you list in the parser or the ASIM "
     "source watchlist, and the Meraki solutions ship no rules."),
    (("f5", "*"), "No Microsoft content reads F5 LTM or system syslog: the F5 BIG-IP solution uses its own "
     "Telemetry tables and has no rules. ASM (WAF) events would go to CommonSecurityLog."),
    (("lookout", "*"), "Microsoft's Lookout table (LookoutMtdV2_CL) exists once Microsoft's Lookout connector "
     "has been deployed; Abstract keeps these events in AbstractEventLogs_CL."),
    (("abnormal security", "*"), "Abnormal's Microsoft tables are filled by Abnormal's own push connector and exist "
     "once it is deployed; Abstract keeps these events in AbstractEventLogs_CL."),
    (("thinkst", "*"), "ThinkstCanaryIncidents_CL exists once Microsoft's Canary connector is deployed."),
    (("proofpoint", "*"), "Microsoft content covers Proofpoint TAP, not Email Fraud Defense; no table to map to."),
    (("abstract security", "*"), "Abstract platform and analytics events; findings can go to ASimAlertEventLogs "
     "(route 'findings'), the rest stays in AbstractEventLogs_CL."),
    (("*", "*"), "No Microsoft table that a DCR can write fits this source; it stays in AbstractEventLogs_CL and the "
     "ASIM tables Abstract already writes."),
]
# Analytics tables, read with /query. A lake table (Auxiliary plan) answers only /search and is read apart.
READ_TABLES = ["AbstractEventLogs_CL", "ASimNetworkSessionLogs", "ASimAuditEventLogs",
               "ASimWebSessionLogs", "ASimAuthenticationEventLogs", "ASimDnsActivityLogs", "ASimFileEventLogs",
               "ASimProcessEventLogs", "ASimRegistryEventLogs", "ASimDhcpEventLogs",
               "ASimUserManagementActivityLogs"]

FORTI_SCOPE_TEXT = {"all": "every FortiGate event",
                    "traffic": "FortiGate traffic events (type traffic, action not dns)"}
FORTI_SCOPE_NOTE = ("Microsoft's ASIM parsers read FortiGate rows in CommonSecurityLog for traffic (network "
                    "session parser, tested in the lab) and DNS filter events (log id ...54000, DNS parser). In the "
                    "lab no ASIM parser read web filter, application control, user (FSSO) or dns-action traffic "
                    "rows from CommonSecurityLog. Today the template sends FortiGate system, VPN and user events "
                    "(category configuration) to ASimAuditEventLogs, dns-action traffic to ASimNetworkSessionLogs, "
                    "and UTM events (category threat) to AbstractEventLogs_CL alone. 'Traffic', the default, "
                    "keeps all of those where they are, so ASIM audit and network session rules keep seeing them. "
                    "'Every event' matches Microsoft's own FortiGate connector: all of them go to "
                    "CommonSecurityLog, UTM included, and the ASIM audit and network session tables stop "
                    "receiving those events.")

# ======================================================================= transformations
FORTI_TRAFFIC = ("extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, tostring(event.original)) == 'traffic' "
                 "and tolower(tostring(action)) != 'dns'")
ACS_VEND = {
    "fortigate": "(tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate')",
    "fortigate-traffic": "(tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate' and %s)" % FORTI_TRAFFIC,
    "asa": "(tolower(vendor) == 'cisco' and tolower(product) == 'asa')",
}
KIT_ACS_ALL = ("((tolower(vendor) == 'cisco' and tolower(product) == 'asa') or "
               "(tolower(vendor) == 'fortinet' and tolower(product) == 'fortigate') or "
               "(tolower(vendor) == 'f5 networks' and tolower(product) == 'big-ip' and tolower(tostring(event.module)) == 'asm'))")
PALO_SPEC = ("tolower(vendor) in ('paloaltonetworks', 'palo alto networks') and "
             "tolower(product) in ('firewall', 'pan-os', 'panos') and not(%s)" % CEF_RX)
SYSLOG_VEND = {
    "ftd": "(tolower(vendor) == 'cisco' and tolower(product) in ('firepower', 'ftd') and tostring(event.original) contains '%FTD-')",
    "sonicwall": "(tolower(vendor) == 'sonicwall')",
}

PALO_KQL = r"""source
| where %s
| extend _time = %s
| extend _type = toupper(tostring(event.dataset)), _sub = tostring(message), _tid = tostring(threat.group_id)
| extend _sev = tolower(tostring(event.severity)), _action = tolower(tostring(action))
| extend _csv = extract(@'(?:^|\s)(\d+,\d{4}/\d\d/\d\d \d\d:\d\d:\d\d,[^,]*,(?:TRAFFIC|THREAT),.*)$', 1, tostring(event.original))
| extend _c = split(_csv, ',')
| extend _rep = toint(case(isnotempty(tostring(ext.repeat_count)), tostring(ext.repeat_count), tostring(_c[23])))
| project
    TimeGenerated = _time,
    DeviceVendor = 'Palo Alto Networks',
    DeviceProduct = 'PAN-OS',
    Activity = _type,
    DeviceEventClassID = case(_type == 'THREAT' and isnotempty(_tid), _tid, _sub),
    LogSeverity = case(_sev == 'informational', '1', _sev == 'low', '2', _sev == 'medium', '3', _sev == 'high', '4', _sev == 'critical', '5', ''),
    DeviceAction = tostring(action),
    SimplifiedDeviceAction = case(_action in ('deny', 'drop', 'drop-icmp', 'block', 'block-url', 'block-continue', 'block-override', 'sinkhole') or _action startswith 'reset', 'Deny', _action in ('allow', 'alert', 'continue', 'override'), 'Allow', tostring(action)),
    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),
    SourcePort = toint(source_port),
    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),
    DestinationPort = toint(dest_port),
    SourceTranslatedAddress = case(isnotempty(tostring(source.nat.ipv4)), tostring(source.nat.ipv4), tostring(source.nat.ipv6)),
    SourceTranslatedPort = toint(source.nat.port),
    DestinationTranslatedAddress = case(isnotempty(tostring(destination.nat.ipv4)), tostring(destination.nat.ipv4), tostring(destination.nat.ipv6)),
    DestinationTranslatedPort = toint(destination.nat.port),
    Protocol = tostring(network.transport),
    ApplicationProtocol = tostring(network.application),
    SourceUserName = user_name,
    DestinationUserName = tostring(user.target.name),
    DeviceName = host_name,
    Computer = case(isnotempty(tostring(log.syslog.hostname)), tostring(log.syslog.hostname), host_name),
    DeviceExternalID = tostring(device.id),
    DeviceInboundInterface = case(isnotempty(tostring(ext.ingress_interface)), tostring(ext.ingress_interface), tostring(_c[18])),
    DeviceOutboundInterface = case(isnotempty(tostring(ext.egress_interface)), tostring(ext.egress_interface), tostring(_c[19])),
    DeviceCustomString1Label = 'Rule',
    DeviceCustomString1 = tostring(rule.name),
    DeviceCustomString2Label = 'URL Category',
    DeviceCustomString2 = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), ''),
    DeviceCustomString3Label = 'Virtual System',
    DeviceCustomString3 = case(isnotempty(tostring(ext.virtual_system)), tostring(ext.virtual_system), tostring(_c[15])),
    DeviceCustomString4Label = 'Source Zone',
    DeviceCustomString4 = case(isnotempty(tostring(ext.source_zone)), tostring(ext.source_zone), tostring(_c[16])),
    DeviceCustomString5Label = 'Destination Zone',
    DeviceCustomString5 = case(isnotempty(tostring(ext.destination_zone)), tostring(ext.destination_zone), tostring(_c[17])),
    DeviceCustomString6Label = 'LogProfile',
    DeviceCustomString6 = case(isnotempty(tostring(ext.log_forwarding_profile)), tostring(ext.log_forwarding_profile), tostring(_c[20])),
    DeviceCustomNumber1Label = 'SessionID',
    DeviceCustomNumber1 = toint(case(isnotempty(tostring(ext.session_id)), tostring(ext.session_id), tostring(_c[22]))),
    EventCount = iif(isnull(_rep), toint(1), _rep),
    SentBytes = tolong(network.egress_bytes),
    ReceivedBytes = tolong(network.ingress_bytes),
    DeviceEventCategory = case(isnotempty(tostring(ext.url_category)), tostring(ext.url_category), _type == 'TRAFFIC', tostring(_c[37]), ''),
    RequestURL = tostring(url.original),
    RequestMethod = tostring(http.request.method),
    RequestClientApplication = tostring(user_agent),
    FileName = tostring(file.name),
    FileHash = tostring(file.hash.sha256),
    Reason = tostring(event.reason),
    ExtID = tostring(event.id),
    CollectorHostName = 'Abstract'
"""

# Cisco FTD and SonicWall syslog -> CommonSecurityLog. One dataflow; _lane
# picks the vendor. FTD: Message keeps the "%FTD-<sev>-<id>: k: v, ..." text,
# which Microsoft's ASIM FTD parser reads with parse-kv. SonicWall: every
# key=value pair goes to AdditionalExtensions separated by ';', which is how
# Microsoft's SonicWall parser splits it.
SYSLOG_KQL = r"""source
| where %s
| extend _raw = tostring(event.original), _v = tolower(vendor)
| extend _lane = case(_v == 'cisco', 'ftd', _v == 'sonicwall', 'sonicwall', '')
| where _lane != ''
| extend _time = %s
| extend _action = tolower(tostring(action))
| extend _ftd = extract(@'(%%FTD-\d-\d+:.*)$', 1, _raw), _ftdSev = extract(@'%%FTD-(\d)-\d+', 1, _raw), _ftdId = extract(@'%%FTD-\d-(\d+)', 1, _raw)
| extend _ftdHost = extract(@'(\S+)\s*:?\s+%%FTD-', 1, _raw)
| extend _sw = extract(@'(?:^|\s)(id=.*)$', 1, _raw)
| extend _swKv = replace(@'^;', '', replace(@' ([A-Za-z_][A-Za-z0-9_]*)=', @';\1=', strcat(' ', _sw)))
| extend _swAct = trim(@'"', extract(@'(?:^|\s)fw_action=("[^"]*"|\S+)', 1, _sw)), _swMsg = trim(@'"', extract(@'(?:^|\s)msg=("[^"]*"|\S+)', 1, _sw))
| extend _swProto = extract(@'(?:^|\s)proto=(\S+)', 1, _sw), _swNote = trim(@'"', extract(@'(?:^|\s)note=("[^"]*"|\S+)', 1, _sw))
| extend _swId = extract(@'(?:^|\s)id=(\S+)', 1, _sw), _swSn = extract(@'(?:^|\s)sn=(\S+)', 1, _sw), _swFw = extract(@'(?:^|\s)fw=(\S+)', 1, _sw)
| extend _swM = extract(@'(?:^|\s)m=(\d+)', 1, _sw), _swPri = extract(@'(?:^|\s)pri=(\d+)', 1, _sw)
| extend _swPolicy = trim(@'"', extract(@'(?:^|\s)rule=("[^"]*"|\S+)', 1, _sw)), _swApp = trim(@'"', extract(@'(?:^|\s)app=("[^"]*"|\S+)', 1, _sw))
| extend _swUser = trim(@'"', extract(@'(?:^|\s)usr=("[^"]*"|\S+)', 1, _sw)), _swSent = tolong(extract(@'(?:^|\s)sent=(\d+)', 1, _sw)), _swRcvd = tolong(extract(@'(?:^|\s)rcvd=(\d+)', 1, _sw))
| extend _act = case(_lane == 'ftd', tostring(action), _swAct)
| extend _actl = tolower(_act)
| project
    TimeGenerated = _time,
    DeviceVendor = case(_lane == 'ftd', 'Cisco', 'SonicWall'),
    DeviceProduct = case(_lane == 'ftd', 'FTD', 'Firewall'),
    DeviceEventClassID = case(_lane == 'ftd', _ftdId, isnotempty(_swM), _swM, tostring(event.code)),
    Activity = case(_lane == 'ftd', case(isnotempty(message), tostring(message), _ftdId), _swMsg),
    LogSeverity = case(_lane == 'ftd', _ftdSev, _swPri),
    Message = case(_lane == 'ftd', _ftd, _swMsg),
    DeviceAction = _act,
    SimplifiedDeviceAction = case(_actl in ('deny', 'denied', 'drop', 'dropped', 'block', 'blocked', 'reject', 'rejected', 'drop icmp') or _actl startswith 'reset', 'Deny', _actl in ('allow', 'allowed', 'accept', 'accepted', 'permit', 'permitted', 'trust', 'forward'), 'Allow', _act),
    SourceIP = case(isnotempty(source_ipv4), source_ipv4, isnotempty(source_ipv6), source_ipv6, source_address),
    SourcePort = toint(source_port),
    DestinationIP = case(isnotempty(dest_ipv4), dest_ipv4, isnotempty(dest_ipv6), dest_ipv6, dest_address),
    DestinationPort = toint(dest_port),
    Protocol = case(_lane == 'ftd', tostring(network.protocol), isnotempty(_swProto), _swProto, tostring(network.transport)),
    ApplicationProtocol = case(_lane == 'ftd', extract(@'ApplicationProtocol: ([^,]*)', 1, _raw), _swApp),
    SourceUserName = case(isnotempty(user_name), user_name, _swUser),
    Computer = case(_lane == 'ftd', case(isnotempty(_ftdHost), _ftdHost, host_name), _swSn),
    DeviceName = case(_lane == 'ftd', case(isnotempty(_ftdHost), _ftdHost, host_name), isnotempty(_swId), _swId, host_name),
    DeviceAddress = case(_lane == 'sonicwall', _swFw, ''),
    DeviceExternalID = case(_lane == 'ftd', extract(@'DeviceUUID: ([^,]*)', 1, _raw), _swSn),
    DeviceInboundInterface = case(_lane == 'ftd', extract(@'IngressInterface: ([^,]*)', 1, _raw), ''),
    DeviceOutboundInterface = case(_lane == 'ftd', extract(@'EgressInterface: ([^,]*)', 1, _raw), ''),
    DeviceCustomString1Label = case(_lane == 'ftd', 'Rule', ''),
    DeviceCustomString1 = case(_lane == 'ftd', tostring(rule.name), _swPolicy),
    DeviceCustomString6 = case(_lane == 'sonicwall', _swNote, ''),
    SentBytes = case(_lane == 'ftd', tolong(network.egress_bytes), _swSent),
    ReceivedBytes = case(_lane == 'ftd', tolong(network.ingress_bytes), _swRcvd),
    AdditionalExtensions = case(_lane == 'sonicwall', _swKv, ''),
    Reason = case(_lane == 'sonicwall', _swNote, tostring(event.reason)),
    ExtID = case(_lane == 'ftd', extract(@'ConnectionID: ([^,]*)', 1, _raw), extract(@'(?:^|\s)n=(\d+)', 1, _sw)),
    CollectorHostName = 'Abstract'
"""


def _strip(sel, prefix, suffix, what):
    if not (sel.startswith(prefix) and sel.endswith(suffix)):
        raise SystemExit("internal: the template's %s selection has an unexpected shape" % what)
    return sel[len(prefix):len(sel) - len(suffix)]


def kit_flow(name, select):
    lane = KIT[name]
    flow = json.loads(json.dumps(lane["laneDataFlows"][0]))
    first = "source\n| where " + lane["selectKql"][0] + "\n"
    if not flow["transformKql"].startswith(first):
        raise SystemExit("internal: template route %s has an unexpected shape" % name)
    flow["transformKql"] = "source\n| where " + select + "\n" + flow["transformKql"][len(first):]
    return flow


def cef_spec(vendors):
    spec = CEF_RX
    if vendors.lower() != "all":
        vs = [v.strip().replace("'", "") for v in vendors.split(",") if v.strip()]
        spec = "%s and (%s)" % (CEF_RX, " or ".join("tostring(event.original) contains '|%s|'" % v for v in vs))
    return spec


def plan_lanes(selected, cef_vendors, forti_scope="traffic"):
    """Return [(route ids, spec, flow)]. Each flow selects COMMON and (its spec), where a key=value or syslog
    spec also carries and not(<cef spec>) so a CEF event goes to the cef route and no other. The spec returned is
    without that negation: the exclusion added to every other dataflow is COMMON and (spec1 or spec2 ...),
    and A or (B and not A) is A or B, so the union is the same and shorter."""
    out = []
    has_cef = "cef" in selected
    cspec = cef_spec(cef_vendors) if has_cef else None
    if has_cef:
        _strip(KIT["csl-cef"]["selectKql"][0], NOT_FINDING + " and ", " and " + RECENT, "CEF")
        sel = "%s and (%s)" % (COMMON, cspec)
        out.append((["cef"], cspec, kit_flow("csl-cef", sel)))
    picks = [x for x in ("fortigate", "asa") if x in selected]
    if picks:
        kit_spec = _strip(KIT["csl-acs"]["selectKql"][0], NOT_FINDING + " and ", " and " + RECENT, "key=value")
        if KIT_ACS_ALL not in kit_spec:
            raise SystemExit("internal: the template's key=value selection has an unexpected shape")
        vend = [ACS_VEND["fortigate-traffic" if p == "fortigate" and forti_scope == "traffic" else p] for p in picks]
        spec = kit_spec.replace(KIT_ACS_ALL, "(" + " or ".join(vend) + ")")
        xspec = spec
        if cspec:
            spec = "(%s) and not(%s)" % (spec, cspec)
        flow = kit_flow("csl-acs", "%s and (%s)" % (COMMON, spec))
        k = flow["transformKql"]
        # FortiGate: host_name is often empty; fall back to devname in the raw line (plain key=value or the
        # escaped form inside a FortiAnalyzer HEC envelope). DeviceEventCategory takes the FortiGate log type,
        # which Microsoft's ASIM FortiGate parser requires. ASA: the message id falls back to event.code when
        # there is no raw line. The regexes avoid quotes and backslashes: those failed inside a DCR.
        dev = "case(isnotempty(host_name), host_name, extract('devname=[^A-Za-z0-9]*([A-Za-z0-9._-]+)', 1, _raw))"
        swaps = [
            ("Computer = host_name,", "Computer = %s," % dev),
            ("DeviceName = host_name,", "DeviceName = %s," % dev),
            ("DeviceEventClassID = case(_lane == 'asa', _asaId,",
             "DeviceEventClassID = case(_lane == 'asa', iif(isnotempty(_asaId), _asaId, tostring(event.code)),"),
            ("Activity = case(isnotempty(message) and _lane != 'asa', message, _lane == 'asa', _asaId,",
             "Activity = case(isnotempty(message) and _lane != 'asa', message, _lane == 'asa', iif(isnotempty(_asaId), _asaId, tostring(event.code)),"),
            ("    CollectorHostName = 'Abstract'",
             "    DeviceEventCategory = case(_lane == 'fortinet', extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, _raw), ''),\n"
             "    CollectorHostName = 'Abstract'"),
        ]
        for old, new in swaps:
            if k.count(old) != 1:
                raise SystemExit("internal: the template's key=value columns have an unexpected shape (%s)" % old)
            k = k.replace(old, new)
        flow["transformKql"] = k
        out.append((picks, xspec, flow))
    if "palo-syslog" in selected:
        sel = "%s and (%s)" % (COMMON, PALO_SPEC)
        out.append((["palo-syslog"], PALO_SPEC, {"streams": [IN_STREAM], "outputStream": CSL,
                                                  "transformKql": PALO_KQL % (sel, T_EXPR)}))
    sp = [x for x in ("ftd", "sonicwall") if x in selected]
    if sp:
        spec = xspec = "(%s) and %s" % (" or ".join(SYSLOG_VEND[x] for x in sp), NOT_CEF)
        if cspec:
            spec = "(%s) and not(%s)" % (spec, cspec)
        out.append((sp, xspec, {"streams": [IN_STREAM], "outputStream": CSL,
                               "transformKql": SYSLOG_KQL % ("%s and (%s)" % (COMMON, spec), T_EXPR)}))
    out += data_lanes(selected)
    if "findings" in selected:
        out.append((["findings"], None, kit_flow("asim-alert", FINDING_SEL)))
    return out


def data_lanes(selected):
    """[(route ids, spec, flow)] for the selected routes that are data. Routes that share a dataflow in the catalog
    fold into it: their predicates joined with or, in place of its token."""
    data = data_entries()
    groups = {}
    for x in selected:
        if x in data:
            groups.setdefault(data[x].get("name") or x, []).append(x)
    sw = DATA.get("switchLanes") or {}
    out = []
    for name, ids in groups.items():
        es = [data[x] for x in ids]
        stream = es[0].get("outputStream") or CSL
        if name in sw and all(e.get("switchKql") for e in es):
            terms = " or ".join("(%s)" % e["switchKql"] for e in es)
            tok = sw[name]["token"]
            sel, k = sw[name]["selectKql"].replace(tok, terms), sw[name]["transformKql"].replace(tok, terms)
            out.append((ids, _strip(sel, NOT_FINDING + " and ", " and " + RECENT, name),
                        {"streams": [IN_STREAM], "outputStream": stream, "transformKql": k}))
            continue
        for x, e in zip(ids, es):
            out.append(([x], _strip(e["selectKql"], NOT_FINDING + " and ", " and " + RECENT, x),
                        {"streams": [IN_STREAM], "outputStream": e.get("outputStream") or CSL,
                         "transformKql": e["transformKql"]}))
    return out


def exclusion_terms(lanes):
    """Each part of the exclusion in full: the routes' events, and the findings when that route is selected."""
    specs = [s for _, s, _ in lanes if s]
    parts = []
    if specs:
        parts.append("(%s and (%s))" % (COMMON, " or ".join("(%s)" % s for s in specs)))
    if any("findings" in ids for ids, _, _ in lanes):
        parts.append("(%s)" % FINDING_SEL)
    return parts


def exclusion_specs(lanes):
    """The routes' selections as exclusion() writes them: beside the route that takes every CEF line, without 'not a CEF line'."""
    specs = [s for _, s, _ in lanes if s]
    if CEF_RX in specs:
        specs = [s if s == CEF_RX else s.replace(NOT_CEF + " and ", "").replace(" and " + NOT_CEF, "") for s in specs]
    return specs


def exclusion(lanes):
    """The line that keeps the routes' events out of another dataflow. It says what exclusion_terms says in fewer
    characters, because it goes on top of a flow that is itself close to MAX_KQL: beside a route that takes every CEF line,
    the others need no 'not a CEF line', and beside the findings route, the rest needs no 'not a finding'."""
    specs = exclusion_specs(lanes)
    findings = any("findings" in ids for ids, _, _ in lanes)
    terms = " or ".join("(%s)" % s for s in specs)
    if specs and findings:
        return "| where not((%s and (%s or %s)))\n" % (RECENT, terms, FINDING)
    parts = ["(%s and (%s))" % (COMMON, terms)] if specs else ["(%s)" % FINDING_SEL] if findings else []
    return "| where not(" + " or ".join(parts) + ")\n" if parts else ""


# ======================================================================= Azure
AZ = shutil.which("az") or shutil.which("az.cmd") or "az"   # az.cmd on Windows


class AzError(Exception):
    pass


class PreviewStop(Exception):
    """Raised instead of a write when the run is a preview (--what-if): nothing reaches Azure."""


# Exit codes: 0 done; 1 failed (a refusal included: nothing more was written); 2 the rule changed since it was read
# (Apply, Roll back), or Verify could not judge (too early, or a route it could not prove); 3 Assess found a high issue, Check found updates, or a table change
# is still being applied; 4 Apply changed the routes and left the readers for someone with other rights (EXIT_LEFT);
# 5 stopped before a change (declined, no --yes, or the check of your permissions answered no); 130 stopped.
EXIT_HIGH = 3
WRITE_METHODS = ("put", "patch", "delete")


def preview_mode():
    return os.environ.get("ABSTRACT_SENTINEL_WHATIF", "") not in ("", "0", "false")


def protected_groups():
    """Groups this tool must never change: the same list abstract-sentinel reads (ABSTRACT_SENTINEL_PROTECTED_GROUPS)."""
    return {g.lower() for g in re.split(r"[,;\s]+", os.environ.get("ABSTRACT_SENTINEL_PROTECTED_GROUPS", "")) if g}


def write_guard(method, url):
    """Every write passes here: a protected group refuses it, and a preview stops before it."""
    if method.lower() not in WRITE_METHODS:
        return
    m = re.search(r"(?i)/resourceGroups/([^/?]+)", url)
    if m and urllib.parse.unquote(m.group(1)).lower() in protected_groups():
        raise AzError("%s is read-only for this tool (ABSTRACT_SENTINEL_PROTECTED_GROUPS): %s refused."
                      % (urllib.parse.unquote(m.group(1)), method.upper()))
    if preview_mode():
        raise PreviewStop("%s %s" % (method.upper(), url.split("?")[0].replace("https://management.azure.com", "")))


def run_az(args, body=None, headers=None):
    cmd = [AZ] + list(args) + ["--only-show-errors"]
    path = None
    extra = ["%s=%s" % (k, v) for k, v in (headers or {}).items()]
    if body is not None:
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(body, f)
        cmd += ["--body", "@" + path, "--headers", "Content-Type=application/json"] + extra
    elif extra:
        cmd += ["--headers"] + extra
    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        raise AzError("The Azure CLI (az) is not installed here. Use Azure Cloud Shell, or install az and run az login.")
    finally:
        if path:
            os.remove(path)
    if r.returncode != 0:
        raise AzError(r.stderr.strip() or "az exited %d" % r.returncode)
    out = r.stdout.strip()
    return json.loads(out) if out else {}


def rest(method, url, body=None, resource=None, headers=None):
    write_guard(method, url)
    args = ["rest", "--method", method, "--url", url]
    if resource:
        args += ["--resource", resource]
    return run_az(args, body, headers) if headers else run_az(args, body)


def precondition_failed(e):
    """Azure's answer to an If-Match whose etag is no longer the resource's: HTTP 412 Precondition Failed."""
    return bool(re.search(r"(?i)\b412\b|precondition ?failed", str(e)))


def answered_no(e):
    """True when an Azure error is an answer that the request was not carried out: a refusal, or another answer of the
    4xx kind (a transformation Azure does not accept, a conflict). A lost connection, a timeout or a server error is
    no such answer: Azure may have taken the write all the same."""
    t = str(e)
    return refusal(e) is not None or bool(re.search(
        r"ERROR: (Bad Request|Conflict|Not Found|Method Not Allowed|Unprocessable Entity|Too Many Requests|"
        r"Request Entity Too Large)\(|\((BadRequest|InvalidPayload|Invalid[A-Za-z]+|Conflict)\)", t))


def put_rule(ctx, body):
    """PUT the Data Collection Rule on condition it is still the one read with it (If-Match: the etag of that read), so a
    change made since (a template rerun, the portal) is never overwritten. Azure answers 412 when it changed."""
    etag = (ctx.live or {}).get("etag")
    if etag:
        return rest("put", mgmt(ctx.rule_id, API), body, headers={"If-Match": etag})
    return rest("put", mgmt(ctx.rule_id, API), body)


STALE_RULE = "The rule changed since you planned; plan again. Nothing was written to it."


# Azure Cloud Shell without a storage account deletes every file when the session ends
# (learn.microsoft.com/azure/cloud-shell/get-started/ephemeral); with one, ~/clouddrive is the file share that persists.
_EPHEMERAL_WARNED = []


def ephemeral_cloud_shell():
    cs = bool(os.environ.get("ACC_CLOUD")) or os.environ.get("AZUREPS_HOST_ENVIRONMENT", "").lower().startswith("cloud-shell")
    return cs and not os.path.isdir(os.path.expanduser("~/clouddrive"))


def save_backup(path, obj, indent=1):
    """Write a backup. In Cloud Shell without storage, say before it that it will not outlive the session, and after it how
    to keep it (Cloud Shell's download command, on one line so it can be copied)."""
    eph = ephemeral_cloud_shell()
    if eph and not _EPHEMERAL_WARNED:
        _EPHEMERAL_WARNED.append(1)
        warn("Cloud Shell without storage: files here, the backups Roll back needs included, are deleted when this session "
             "ends. Download each backup to keep it, or mount storage (clouddrive) and run from there.")
    json.dump(obj, open(path, "w"), indent=indent)
    if eph:
        print("    Keep it: download %s" % os.path.abspath(path))
    return path


def mgmt(path, api):
    return "https://management.azure.com%s%sapi-version=%s" % (path, "&" if "?" in path else "?", api)


def get_all(path, api):
    out, url = [], mgmt(path, api)
    while url:
        r = rest("get", url)
        out += r.get("value", [])
        url = r.get("nextLink")
    return out


def last_line(e):
    lines = [l for l in str(e).splitlines() if l.strip()]
    return lines[-1] if lines else str(e)


class Ctx:
    def __init__(self, rule_id=None):
        self.rule_id = rule_id
        self.rule_from_cli = bool(rule_id)
        self.live = None
        self.ws_path = self.ws_name = self.cid = None
        self.selected = None
        self.cef_vendors = "Palo Alto Networks,Fortinet"
        self.forti_scope = "traffic"
        self.forti_from = "default"
        self.has_record = False          # this folder holds a record of the rule (else the scope is read from the rule)
        self.cef_from_flag = False
        self.applied_at = None
        self.base_file = None
        self.discovery = None
        self.state_rule = None
        self.ws_blocked = None          # Azure's refusal when the workspace could not be read: the run goes on with the rule alone
        self.readers_left = []          # what Apply left for someone with other rights: [(kind, name, why)]
        self.delta = None               # --add-routes / --remove-routes: (add, remove), applied to each fresh read of the rule
        self.load_state()

    # ---- state kept in the folder, so a later run (verify) knows what was done. Each rule keeps its own record under
    # "rules", so working on a second rule in the same folder never loses the first rule's Apply.
    REC = ("selected", "cef_vendors", "forti_scope", "forti_from", "applied_at", "base_file")

    def _state(self):
        if not os.path.exists(STATE_FILE):
            return {}
        try:
            s = json.load(open(STATE_FILE))
        except ValueError:
            return {}
        return s if isinstance(s, dict) else {}

    def use_record(self, rule_id):
        """Load the saved record of rule_id, if this folder has one. Returns True when it did."""
        s = self._state()
        rec = (s.get("rules") or {}).get(str(rule_id or "").lower())
        if rec is None and s.get("rule_id") and str(s["rule_id"]).lower() == str(rule_id or "").lower():
            rec = s                                   # a state file from before records were kept per rule
        if rec is None:
            self.has_record = False
            return False
        self.has_record = True
        self.selected = rec.get("selected")
        self.cef_vendors = rec.get("cef_vendors", self.cef_vendors)
        if rec.get("forti_scope"):
            # "Kept from an earlier run" is said for a scope someone chose, never for the default a first run wrote down.
            src = rec.get("forti_from")
            chosen = src in ("flag", "record") or (src is None and rec["forti_scope"] != "traffic")
            self.forti_scope, self.forti_from = rec["forti_scope"], ("record" if chosen else (src or "default"))
        self.applied_at = rec.get("applied_at")
        self.base_file = rec.get("base_file")
        return True

    def load_state(self):
        s = self._state()
        rid = self.rule_id or s.get("rule_id")
        if rid and self.use_record(rid):
            self.rule_id = rid
            self.state_rule = rid

    def save_state(self):
        s = self._state()
        keep = {k: s[k] for k in ("content_installed",) if k in s}
        rules = dict(s.get("rules") or {})
        if s.get("rule_id") and str(s["rule_id"]).lower() not in rules:
            rules[str(s["rule_id"]).lower()] = {k: s.get(k) for k in self.REC}
        if self.rule_id:
            rules[self.rule_id.lower()] = {k: getattr(self, k) for k in self.REC}
        json.dump(dict(keep, **{"rule_id": self.rule_id, "selected": self.selected, "cef_vendors": self.cef_vendors,
                   "forti_scope": self.forti_scope,
                   "applied_at": self.applied_at, "base_file": self.base_file, "tool": VERSION, "rules": rules}),
                  open(STATE_FILE, "w"), indent=2)

    def refresh(self):
        self.live = rest("get", mgmt(self.rule_id, API))
        self._lakes = None
        self.__dict__.pop("_perms", None)       # permissions are read again with the rule: a role granted since counts
        dests = self.live["properties"].get("destinations", {}).get("logAnalytics", [])
        if not dests:
            raise AzError("This rule has no Log Analytics destination.")
        self.ws_path = dests[0]["workspaceResourceId"]
        if not self.cid:
            # Rights on the rule alone are enough to start (connect, assess the rule, plan): a refused workspace read
            # is kept, and the run goes on with the rule (the workspace's id is on the rule; its customer id, which
            # queries need, is not). Saving the rule needs a right on the workspace too: see linked_of().
            try:
                w = rest("get", mgmt(self.ws_path, "2022-10-01"))
                self.cid, self.ws_name, self.ws_blocked = w["properties"]["customerId"], w["name"], None
            except AzError as e:
                if refusal(e) is None:
                    raise
                self.ws_name, self.ws_blocked = self.ws_path.rstrip("/").split("/")[-1], e
        return self.live

    def la(self, query, span="P2D"):
        if not self.cid:
            return None, "the workspace could not be read, so it was not queried"
        try:
            r = rest("post", "https://api.loganalytics.io/v1/workspaces/%s/query" % self.cid,
                     {"query": query, "timespan": span}, resource="https://api.loganalytics.io")
        except AzError as e:
            return None, last_line(e)
        t = r["tables"][0]
        cols = [x["name"] for x in t["columns"]]
        return [dict(zip(cols, row)) for row in t["rows"]], None

    def search(self, query, span="P2D"):
        """Query an Auxiliary (lake) table: /query silently returns 0 rows for them, /search answers."""
        if not self.cid:
            return None, "the workspace could not be read, so it was not queried"
        try:
            r = rest("post", "https://api.loganalytics.io/v1/workspaces/%s/search?timespan=%s" % (self.cid, span),
                     {"query": query}, resource="https://api.loganalytics.io")
        except AzError as e:
            return None, last_line(e)
        t = r["tables"][0]
        cols = [x["name"] for x in t["columns"]]
        return [dict(zip(cols, row)) for row in t["rows"]], None

    def lake_tables(self):
        """Custom tables this rule writes on the Auxiliary plan (the template's lakeTableName)."""
        if getattr(self, "_lakes", None) is None:
            self._lakes = []
            outs = {f["outputStream"].split("-", 1)[1] for f in self.live["properties"]["dataFlows"]
                    if f["outputStream"].startswith("Custom-")}
            for t in sorted(outs - {"AbstractEventLogs_CL"}):
                try:
                    tb = rest("get", mgmt("%s/tables/%s" % (self.ws_path, t), "2022-10-01"))
                    if tb.get("properties", {}).get("plan") == "Auxiliary":
                        self._lakes.append(t)
                except AzError:
                    pass
        return self._lakes

    def lake_counts(self, where, by="V = tostring(vendor), P = tostring(product)"):
        """Rows per vendor/product in each lake table, by event time (ingestion_time() is not served by /search)."""
        out, errs = [], []
        for t in self.lake_tables():
            rows, err = self.search("%s | where %s | summarize n = count() by %s" % (t, where, by), "P3D")
            if err:
                errs.append("%s: %s" % (t, err))
            for r in rows or []:
                out.append(dict(r, SrcTable=t))
        return out, errs


# ======================================================================= permissions: check before, explain after
SKIP_CHECK = []         # set by --skip-permission-check: a change is tried without the check before it
EXIT_LEFT = 4           # Apply changed the routes and a part was left for someone with other rights (the readers)
EXIT_STOP = 5           # stopped before a change: declined, no --yes, or the check of your permissions answered no
POLICY_LEARN = "https://learn.microsoft.com/azure/governance/policy/concepts/exemption-structure"
DENY_LEARN = "https://learn.microsoft.com/azure/role-based-access-control/deny-assignments"
CAN_TEXT = {True: "yes", False: "no", None: "could not tell"}


def change_entries():
    return PERMS.get("changes") or []


def change_entry(cid):
    return next((e for e in change_entries() if e.get("id") == cid), None)


def change_of(method, url):
    """The permissions entry a write call belongs to, by its method and resource path; None when the file has none."""
    path = str(url).split("?")[0].replace("https://management.azure.com", "").lower()
    for e in change_entries():
        if e.get("path") and str(method).lower() in (e.get("methods") or []) and re.search(e["path"], path):
            return e
    return None


def kind_entry(kind):
    return next((e for e in change_entries() if kind in (e.get("kinds") or [])), None)


def action_entry(action):
    a = str(action).lower()
    return next((e for e in change_entries() for op in ("write", "delete", "read")
                 if a in [x.lower() for x in e.get(op) or []]), None)


def scope_ids(ctx):
    r = getattr(ctx, "rule_id", None) or ""
    w = getattr(ctx, "ws_path", None) or ""
    # The data collection endpoint the rule names, when it names one: Azure checks a right there when the rule is saved.
    dce = ((getattr(ctx, "live", None) or {}).get("properties") or {}).get("dataCollectionEndpointId") or ""
    return {"rule": r, "group": "/".join(r.split("/")[:5]), "workspace": w, "wsgroup": "/".join(w.split("/")[:5]),
            "subscription": "/".join((r or w).split("/")[:3]), "endpoint": dce}


def scope_words(ctx, scope):
    """A scope in words, with the resource's own name when it is known (never the full id)."""
    words = (PERMS.get("scopes") or {}).get(scope, scope)
    sid = scope_ids(ctx).get(scope) or ""
    return "%s (%s)" % (words, sid.rstrip("/").split("/")[-1]) if sid and scope != "subscription" else words


def effective(ctx, scope):
    """(permissions, error) of the signed-in account at a scope, read once per run from Microsoft.Authorization/
    permissions. Permissions None: could not tell (the read was refused, or the answer was not a permissions list).
    scope is one of the named scopes, or the full id of one resource (a table)."""
    cache = ctx.__dict__.setdefault("_perms", {})
    if scope not in cache:
        sid = scope if str(scope).startswith("/") else scope_ids(ctx).get(scope)
        if not sid:
            cache[scope] = (None, "that scope is not known")
        else:
            try:
                got = rest("get", mgmt(sid + "/providers/Microsoft.Authorization/permissions", "2022-04-01"))
                ok_ = isinstance(got, dict) and isinstance(got.get("value"), list)
                cache[scope] = (got["value"], None) if ok_ else (None, "Azure gave no permissions list")
            except AzError as e:
                cache[scope] = (None, last_line(e))
    return cache[scope]


def can(ctx, actions, scope):
    """(True, False or None for could not tell, the actions that are missing) for these actions at one scope."""
    perms, _ = effective(ctx, scope)
    if perms is None:
        return None, []
    missing = [a for a in actions if not allowed(perms, a)]
    return not missing, missing


def linked_of(e, ops=("write",), ctx=None):
    """The rights a change also needs on a resource it links to, for these operations: the row's linked list in the
    permissions file. Azure checks them when the change is saved (a rule links to the workspace it sends to and to the
    data collection endpoint it names), and refuses with LinkedAuthorizationFailed when one is missing, whatever the
    account holds on the resource itself. With ctx, a right on a resource this rule does not link to is left out (a
    rule that names no endpoint)."""
    out = [l for l in (e or {}).get("linked") or [] if set(l.get("ops") or ["write"]) & set(ops)]
    if ctx is not None and getattr(ctx, "live", None):
        out = [l for l in out if scope_ids(ctx).get(l.get("scope") or "workspace")]
    return out


def links_of(body):
    """{scope: resource id} of what a rule body links to: the workspace of its Log Analytics destination and the data
    collection endpoint it names ('' when it names none). Azure checks the linked rights on the resources of the body
    being saved, which for Roll back is the backup's and for Apply the plan's base, not always the live rule's."""
    p = (body or {}).get("properties") or {}
    la = (p.get("destinations") or {}).get("logAnalytics") or []
    return {"workspace": (la[0].get("workspaceResourceId") if la else "") or "", "endpoint": p.get("dataCollectionEndpointId") or ""}


def linked_at(ctx, l, links=None):
    """Where one linked right is asked about: the named scope when it is the live rule's own resource, else the full id
    of the resource the body to be written names. '' when that body links to no such resource."""
    scope = l.get("scope") or "workspace"
    if links is None or scope not in links:
        return scope if scope_ids(ctx).get(scope) else ""
    sid = links[scope]
    return scope if sid and sid.lower() == (scope_ids(ctx).get(scope) or "").lower() else sid


def linked_where(ctx, l, at):
    """A linked resource in words, with its own name (never the full id)."""
    scope = l.get("scope") or "workspace"
    if at == scope:
        return scope_words(ctx, scope)
    return "%s (%s)" % ((PERMS.get("scopes") or {}).get(scope, scope), str(at).rstrip("/").split("/")[-1])


def linked_can(ctx, l, at=None):
    """(True, False or None for could not tell, the actions that are missing, why it could not tell) for one linked
    right. A right the lab has not seen Azure ask for is never a no: when the account lacks it the answer is could not
    tell, and the change is tried."""
    at = at or l.get("scope") or "workspace"
    ok_, missing = can(ctx, l.get("actions") or [], at)
    if ok_ is None:
        return None, [], "your permissions there could not be read (%s)" % (effective(ctx, at)[1] or "no answer")
    if ok_ is False and not l.get("measured", True):
        return None, missing, "your account does not hold %s there, and whether Azure asks for it for this change is not measured" % ", ".join(missing)
    return ok_, missing, None


def listed(xs, last="or"):
    """Names in a sentence: a, b or c."""
    xs = [str(x) for x in xs if x]
    return xs[0] if len(xs) == 1 else "%s %s %s" % (", ".join(xs[:-1]), last, xs[-1]) if xs else ""


def linked_lines(ctx, l, e=None, where=None):
    """What to ask for, for a right on a linked resource: the role and where, the built-in roles that carry the action
    and the ones that do not, who grants it, the action for a custom role, the smallest combination for the whole
    change (the row's), what was measured and Microsoft's page. Every line comes from the permissions file."""
    where = where or scope_words(ctx, l.get("scope") or "workspace")
    grant = (lambda g: g[:1].upper() + g[1:])(str(PERMS.get("grantedBy") or "an administrator of that scope"))
    out = ["Needs: %s on %s, %s. %s can grant it." % (l.get("role") or "a role that carries the action", where,
                                                     l.get("on") or "a resource this change links to", grant)]
    if l.get("carriedBy"):
        out.append("Built-in roles that carry the action: %s.%s" % (
            ", ".join(l["carriedBy"]),
            " %s %s not." % (listed(l["notCarriedBy"], "and"), "does" if len(l["notCarriedBy"]) == 1 else "do")
            if l.get("notCarriedBy") else ""))
    if l.get("actions"):
        out.append("A custom role needs: " + ", ".join(l["actions"]))
    if l.get("note"):
        out.append(l["note"])
    out += smallest_lines(e)
    if l.get("learn"):
        out.append("Microsoft: " + l["learn"])
    return out


def smallest_lines(e):
    """The smallest built-in role combination for the whole of a change that has linked rights, with what the lab
    measured of it, or that it is not measured."""
    sm = (e or {}).get("smallest") or {}
    if not sm.get("text"):
        return []
    return ["For the whole change: %s %s" % (sm["text"], sm.get("note") or ("Measured in the lab." if sm.get("measured") else "Not measured."))]


def also_needs(ctx, e, acts):
    """One line per linked right of a change, for the message that names the change's own role: the right on the
    resource itself is not the whole of what Azure asks."""
    ops = [op for op in ("write", "delete", "read") if set(e.get(op) or []) & set(acts)]
    out = []
    for l in linked_of(e, ops, ctx):
        out.append("%s %s on %s, %s: %s there carries it." % (
            "Also needs" if l.get("measured", True) else "Azure may also ask for (not measured)",
            ", ".join(l.get("actions") or []), scope_words(ctx, l.get("scope") or "workspace"),
            l.get("on") or "a resource this change links to", listed(l.get("carriedBy") or [l.get("role")])))
    return out + (smallest_lines(e) if out else [])


def site_url(path):
    return "%s/%s/" % (str(PERMS.get("site") or "").rstrip("/"), str(path).strip("/"))


def by_hand_url(e):
    """The by-hand page of a change: its walkthrough step when it has one, else its wiki page, else ''."""
    if e.get("step"):
        return "%s/sentinel-walkthrough/#s-%s" % (str(PERMS.get("site") or "").rstrip("/"), e["step"])
    if not e.get("wiki"):
        return ""
    return site_url(e["wiki"]) + ("#" + e["anchor"] if e.get("anchor") else "")


def cli(ctx, command):
    """A command of the permissions file as this run types it: abstract-sentinel's when it started this tool, else
    this script's own."""
    pre = "abstract-sentinel inplace "
    if not str(command).startswith(pre):
        return command
    rule = getattr(ctx, "rule_id", "") or "<DCR id>"
    if os.environ.get("ABSTRACT_SENTINEL_CLI"):
        # abstract-sentinel takes the rule from its settings unless it is named, and the settings can name another rule
        # (or none): the command names the rule this run worked on.
        return command if " --rule " in command else "%s --rule '%s'" % (command, rule)
    return "python3 %s --rule '%s' %s" % (os.path.basename(sys.argv[0]), rule, command[len(pre):])


def need_lines(ctx, e, actions=None, scope=None):
    """What to ask for, for one kind of change: the role and where, who grants it, the actions for a custom role,
    Microsoft's page, the by-hand page and the other approach. Every line comes from the permissions file."""
    scope = scope or e.get("scope") or "workspace"
    out = ["Needs: %s%s on %s. %s can grant it." % (
        e.get("role", "a role that carries the action"),
        "" if e.get("confirmed", True) else " (not confirmed on Microsoft Learn)", scope_words(ctx, scope),
        (lambda g: g[:1].upper() + g[1:])(str(PERMS.get("grantedBy") or "an administrator of that scope")))]
    acts = list(actions or []) or [a for op in ("write", "delete") for a in e.get(op) or []] or list(e.get("read") or [])
    if acts:
        out.append("A custom role needs: " + ", ".join(acts))
    out += also_needs(ctx, e, acts)
    if e.get("note"):
        out.append(e["note"])
    if e.get("learn"):
        out.append("Microsoft: " + e["learn"])
    if by_hand_url(e):
        out.append("By hand: " + by_hand_url(e))
    o = e.get("other") or {}
    if o.get("text"):
        out.append("Other approach: %s%s" % (o["text"], "  " + cli(ctx, o["command"]) if o.get("command") else ""))
    return out


def need_text(ctx, e, actions=None, scope=None):
    return " ".join(need_lines(ctx, e, actions, scope))


def read_need_lines(ctx, e, actions=None, scope=None):
    """What to ask for when a read was refused on the way to a change: the role that reads (readRole in the permissions
    file carries every read action of its rows), then the role the change itself needs."""
    scope = scope or e.get("scope") or "workspace"
    acts = list(actions or []) or list(e.get("read") or [])
    grant = (lambda g: g[:1].upper() + g[1:])(str(PERMS.get("grantedBy") or "an administrator of that scope"))
    out = ["Needs, to read: %s on %s, or any role that carries the action. %s can grant it."
           % (PERMS.get("readRole") or "a role that carries the action", scope_words(ctx, scope), grant),
           "The change itself needs: %s%s on %s." % (e.get("role", "a role that carries its action"),
                                                    "" if e.get("confirmed", True) else " (not confirmed on Microsoft Learn)",
                                                    scope_words(ctx, scope))]
    if acts:
        out.append("A custom role needs: " + ", ".join(acts))
    if e.get("learn"):
        out.append("Microsoft: " + e["learn"])
    return out


def check_before(ctx, wanted, title="Your permissions for this change", links=None):
    """The check before a change. wanted: [(change id, operations, optional)] with operations from read, write, delete.
    Prints one row per change (yes, no, could not tell), and one more row for each right the change also needs on a
    resource it links to (the row's linked list: a rule save is checked on the workspace the rule sends to). Returns
    {"rows", "no", "left", "unknown"}: no holds the changes the command must make and cannot, left the optional ones
    it cannot. Nothing is written here. links: what the rule body about to be written links to (links_of), when that
    can differ from the live rule; the linked rights are then asked about there."""
    out = {"rows": [], "no": [], "left": [], "unknown": []}
    if SKIP_CHECK:
        info("Permissions were not checked before this change (--skip-permission-check); Azure answers at the change.")
        return out
    seen = set()
    for cid, ops, optional, *at in wanted:
        e = change_entry(cid)
        if e is None or (cid, tuple(ops)) in seen:
            continue
        seen.add((cid, tuple(ops)))
        acts = [a for op in ops for a in e.get(op) or []]
        scope = e.get("scope") or "workspace"
        where = scope_words(ctx, scope)
        ok_, missing = None, []
        if at and at[0]:
            # The resource itself answers before its scope does: a role can be granted on one table and not on its
            # workspace. When its answer cannot be read, the row's own scope answers.
            ok_, missing = can(ctx, acts, at[0])
            if ok_ is not None:
                where = "%s, in %s" % (str(at[0]).rstrip("/").split("/")[-1], where)
        if ok_ is None:
            ok_, missing = can(ctx, acts, scope)
        row = {"id": cid, "change": e.get("label", cid), "scope": scope, "where": where, "allowed": ok_,
               "missing": missing, "optional": bool(optional), "entry": e, "can": CAN_TEXT[ok_]}
        out["rows"].append(row)
        if ok_ is None:
            out["unknown"].append(row)
        elif not ok_:
            out["left" if optional else "no"].append(row)
        # The same change, asked again where Azure also checks it: on the resource it links to. Its own row, because
        # its answer comes from another scope and the role to ask for is another one.
        for l in linked_of(e, ops):
            at = linked_at(ctx, l, links)
            if not at:
                continue                         # the rule to be written links to no such resource (no endpoint)
            lok, lmissing, why = linked_can(ctx, l, at)
            lrow = {"id": cid, "change": l.get("label") or "%s: linked right" % e.get("label", cid),
                    "scope": l.get("scope") or "workspace", "where": linked_where(ctx, l, at),
                    "allowed": lok, "missing": lmissing, "optional": bool(optional), "entry": e, "linked": l,
                    "can": CAN_TEXT[lok], "why": why}
            out["rows"].append(lrow)
            if lok is None:
                out["unknown"].append(lrow)
            elif not lok:
                out["left" if optional else "no"].append(lrow)
    if not out["rows"]:
        return out
    h2(title)
    table(out["rows"], ["can", "change", "where"], ["Allowed", "Change", "Where"],
          colors={"can": lambda r: "teal" if r["can"] == "yes" else ("pink" if r["can"] == "no" else "grey")})
    for scope in sorted({r["scope"] for r in out["unknown"] if not r.get("linked")}):
        info("Could not tell at %s: your permissions there could not be read (%s). The change is tried and Azure "
             "answers." % (scope_words(ctx, scope), effective(ctx, scope)[1] or "no answer"))
    for r in out["unknown"]:
        if r.get("linked"):
            info("Could not tell for %s, at %s: %s. The change is tried and Azure answers."
                 % (r["change"], r["where"], r["why"]))
    for r in out["no"] + out["left"]:
        if r["optional"]:
            warn("%s: not allowed; this part is left." % r["change"])
        else:
            bad("%s: not allowed." % r["change"])
        for line in (linked_lines(ctx, r["linked"], where=r["where"]) if r.get("linked") else need_lines(ctx, r["entry"], r["missing"], r["scope"])):
            info(line, indent=6)
    # The smallest combination for the whole of a change is said once, after its linked rights, not under each of them.
    for e in {r["id"]: r["entry"] for r in out["no"] + out["left"] if r.get("linked")}.values():
        for line in smallest_lines(e):
            info(line, indent=6)
    if out["no"] or out["left"]:
        for line in after_grant_lines():
            info(line, indent=6)
        info("Every change and what it needs: " + site_url(PERMS.get("page") or ""), indent=6)
    info("Deny assignments and Azure Policy are not in this answer; either can still refuse a change a role allows.")
    return out


REFUSED_RX = re.compile(r"(?i)AuthorizationFailed|LinkedAuthorizationFailed|RequestDisallowedByPolicy|DenyAssignment|"
                        r"\bForbidden\b|\bUnauthorized\b|\b40[13]\b|does not have authorization|InsufficientPrivileges|"
                        r"AuthenticationFailed|ExpiredAuthenticationToken|InvalidAuthenticationToken")


def refusal(e):
    """None when an Azure error is not a refusal. Otherwise what Azure said it refused: {"kind": role, policy, deny or
    signin, "action", "scope"}, the action and scope read from Azure's own message when it names them."""
    t = str(e)
    if not REFUSED_RX.search(t):
        return None
    kind = "role"
    if re.search(r"(?i)RequestDisallowedByPolicy|disallowed by policy", t):
        kind = "policy"
    elif re.search(r"(?i)deny ?assignment", t):
        kind = "deny"
    elif "AuthorizationFailed" not in t and re.search(r"(?i)\b401\b|Unauthorized|AuthenticationFailed|AuthenticationToken", t):
        kind = "signin"
    # A linked refusal names two actions: the one the account holds for the change itself, and the one it lacks on a
    # resource the change links to (a diagnostic setting links to the workspace it sends to). The second is the refusal.
    linked = re.search(r"does not have permission to perform action\(s\) '([^']+)' on the linked scope\(s\) '([^']+)'", t)
    if linked:
        return {"kind": "linked", "action": linked.group(1), "scope": linked.group(2)}
    m = re.search(r"perform action '([^']+)' (?:over|on) scope '([^']+)'", t)
    return {"kind": kind, "action": m.group(1) if m else "", "scope": m.group(2) if m else ""}


SAID_RX = re.compile(r"(?i)does not have authorization|does not have permission|disallowed by policy|deny assignment|access is denied|"
                     r"AuthorizationFailed|RequestDisallowedByPolicy")


def refusal_line(e):
    """The line of an Azure error that says what was refused. az prints an error over several lines (the message, then
    Code:, Message:, Target: and more), and the last of them can be a bare code; the line kept is the last one that
    holds Azure's own sentence, else the last line."""
    lines = [l for l in str(e).splitlines() if l.strip()]
    said = [l for l in lines if SAID_RX.search(l) and not re.match(r"(?i)\s*code:", l)]
    return (said or lines or [str(e)])[-1]


def is_read(action):
    return str(action).lower().endswith("/read")


def explain(ctx, e, cid=None, method=None, url=None, what=None):
    """Print an Azure error. A refusal keeps Azure's own line, then says from the permissions file what was being
    read or changed, the action and scope refused, the role that carries it and who grants it, Microsoft's page, the
    by-hand page and the other approach. A refusal by Azure Policy or a deny assignment names no role: no role lifts
    it. Returns the refusal, or None when the error was something else."""
    r = refusal(e)
    bad("%s%s" % (what + ": " if what else "", refusal_line(e) if r is not None else last_line(e)))
    if r is None:
        return None
    ent = change_entry(cid) if cid else None
    if ent is None and method and url:
        ent = change_of(method, url)
    if ent is None and r["action"]:
        ent = action_entry(r["action"])
    if r["kind"] == "signin":
        info("Azure did not accept the sign-in. Sign in again with az login, then run this step again.", indent=6)
        return r
    # A read that was refused is called a read, and names the role that reads: the change's own role is said after it.
    reading = ent is not None and ent.get("side") != "read" and (is_read(r["action"]) or str(method or "").lower() == "get")
    if ent is not None:
        info(ent.get("label", "") if ent.get("side") == "read"
             else ("Reading, for: " if reading else "Changing: ") + ent.get("label", ""), indent=6)
    acts = [r["action"]] if r["action"] else None
    scope = (ent or {}).get("scope") or "workspace"
    if r["kind"] == "linked":
        # The right for the change itself is in place; the role to ask for is one on the linked resource. The roles
        # that carry the action come from the row's linked list; for a change whose row holds none, Azure's own action
        # and resource are what is named.
        info("Refused: %s on %s, a resource this change links to" % (r["action"], r["scope"].rstrip("/").split("/")[-1]), indent=6)
        want = {a.strip().lower() for a in r["action"].split(",")}
        l = next((x for x in linked_of(ent, ("read", "write", "delete"))
                  if want & {a.lower() for a in x.get("actions") or []}), None)
        if l is None:
            info("Your right for the change itself is in place. Azure also asks for the action above on the linked "
                 "resource: ask %s for a role there that carries it."
                 % str(PERMS.get("grantedBy") or "an administrator of that scope"), indent=6)
            info("A custom role needs: " + r["action"], indent=6)
        else:
            info("Your right for the change itself is in place. Azure also asks for the action above on the linked "
                 "resource.", indent=6)
            for line in linked_lines(ctx, l, ent):
                info(line, indent=6)
        for line in after_grant_lines():
            info(line, indent=6)
        if ent is not None and by_hand_url(ent):
            info("By hand: " + by_hand_url(ent), indent=6)
        info("Every change and what it needs: " + site_url(PERMS.get("page") or ""), indent=6)
        return r
    if r["action"]:
        info("Refused: %s at %s" % (r["action"], scope_words(ctx, scope) if ent is not None else "the scope Azure names above"), indent=6)
    if r["kind"] in ("policy", "deny"):
        if r["kind"] == "policy":
            info("Azure Policy refused this, not your role. Ask the policy's owner for an exemption for this resource. "
                 "Microsoft: " + POLICY_LEARN, indent=6)
        else:
            info("A deny assignment refused this, and it overrides every role. Ask whoever manages it (a managed "
                 "application or a deployment stack often sets one). Microsoft: " + DENY_LEARN, indent=6)
        # No role lifts either, so none is named: the by-hand page and the other approach are all that is left to say.
        if ent is not None:
            for l in need_lines(ctx, ent, acts, scope):
                if l.startswith(("By hand: ", "Other approach: ")):
                    info(l, indent=6)
    elif ent is not None and reading:
        for l in read_need_lines(ctx, ent, acts, scope):
            info(l, indent=6)
    elif ent is not None:
        for l in need_lines(ctx, ent, acts, scope):
            info(l, indent=6)
    else:
        info("This kind of change is not in the tool's permissions file; Azure's line above names the action and the "
             "scope to ask for.", indent=6)
    if r["kind"] == "role":
        for line in after_grant_lines():
            info(line, indent=6)
    info("Every change and what it needs: " + site_url(PERMS.get("page") or ""), indent=6)
    return r


def after_grant_lines():
    """What to do when the role was granted a short while ago, from the permissions file: Azure can go on refusing, and
    the check can go on answering from before the grant, until the sign-in is renewed."""
    g = PERMS.get("afterGrant") or {}
    return [x for x in (g.get("text"), g.get("measured")) if x]


def stopped(what="Nothing changed."):
    """The check before a change answered no for a part the command must make: say so and give the exit code of a stop
    before a change. Nothing was saved or written; what is needed is in the lines the check printed."""
    bad("Stopped before the change: the check of your permissions answered no. " + what)
    info("What is needed is named in the check above. If you know the answer is wrong, --skip-permission-check tries "
         "the change and Azure answers.", indent=6)
    return EXIT_STOP


def explain_once(ctx, refused):
    """After a run of writes: one explanation per kind of change that Azure refused ({change id: the error})."""
    for cid, (e, method, url) in refused.items():
        explain(ctx, e, cid=cid if change_entry(cid) else None, method=method, url=url, what="Refused")


# ======================================================================= base rule and plan
def is_ours(flow):
    k = flow.get("transformKql") or ""
    return flow.get("outputStream") in (CSL, SYSLOG) and MARK in k


def flow_body(k):
    """A dataflow's transformation without the store-once line this tool puts in front of it (source, then one line
    '| where not(...)'), so a route is read from the flow's own clauses and never from that exclusion."""
    if k.startswith("source\n| where not("):
        _, _, rest_ = k[len("source\n"):].partition("\n")
        return "source\n" + rest_
    return k


# Selections a released catalog gave a route with its own dataflow, as sha256 of the selection line. A rule an earlier
# release set up still reads as that route after a later release changes the selection, so the route is neither added
# a second time beside it (each event stored twice) nor missed by Verify. Each hash is the selection the 1.3.0 catalog
# ships, and a test finds it in the captured 1.3.0 lab rule; a release that changes a selection adds the hash it shipped.
EARLIER_SELECTIONS = {
    "syslog-vendors": ("8aaa63b30f1e15c584001062d8c604f9288828fdb1d0cf794ca3ff32577af55e",
                       "49dd2fcc98888cb844f50192ef9abc5b84d826a09bdc759846df921ea8ebba58"),
}


def earlier_selection(k, rid):
    """True when the flow body k selects with a selection an earlier release gave route rid."""
    head = "source\n| where "
    if not k.startswith(head):
        return False
    line = k[len(head):].split("\n", 1)[0]
    return hashlib.sha256(line.encode()).hexdigest() in EARLIER_SELECTIONS.get(rid, ())


def switch_term_in(term, terms):
    """True when term is one of the terms of a shared dataflow: this tool joins them as (t1) or (t2), the template as
    t1 or t2. A term must be a whole one, bounded by ' or ' or the ends, never a piece of a longer term (fortigate-all's
    term is part of fortigate's)."""
    if "(%s)" % term in terms or terms == term:
        return True
    return (terms.startswith(term + " or ") or terms.endswith(" or " + term) or (" or %s or " % term) in terms)


def data_routes_of(flow):
    """The catalog routes a dataflow is (None when it is no catalog flow), by its identity: a flow of a shared catalog dataflow (switchLanes) starts with
    that dataflow's selection up to its token, and holds a route when the route's own predicate is one of the terms put
    in place of the token; a route with its own dataflow starts with that route's selection. A predicate that merely
    appears somewhere in a flow (the template's key=value flow, or another flow's exclusion) is not the route."""
    k = flow_body(flow.get("transformKql") or "")
    out, catalog_flow = set(), False
    data = data_entries()
    # A template-built shared dataflow (csl-vendors) also names the routes this tool builds in code: palo-syslog from a
    # template run is the palo-syslog route.
    built = [(e.get("option"), e) for e in DATA.get("templateLanes") or [] if e.get("option") in BUILTIN]
    shared = [(n, sw, [(rid, e) for rid, e in list(data.items()) + built if (e.get("name") or rid) == n])
              for n, sw in (DATA.get("switchLanes") or {}).items()]
    head = "source\n| where "
    # With an earlier route on the rule, the template puts the selection in parentheses and adds "and not(...)" after it.
    kk = head + k[len(head) + 1:] if k.startswith(head + "(") else k
    for name, sw, entries in shared:
        tok = sw.get("token") or ""
        t = sw.get("transformKql") or ""
        if not tok or tok not in t:
            continue
        pre, post = t.split(tok, 1)
        tail, rest = (post.split("\n", 1) + [""])[:2]
        body = k if k.startswith(pre) else kk
        # The selection's shape alone is shared with the template's key=value flow (csl-acs); the columns after it
        # are the shared dataflow's own, so the flow must end with them (an exclusion this tool adds goes above them).
        if not body.startswith(pre) or tail not in body[len(pre):] or (rest and not body.endswith(rest)):
            continue
        terms, catalog_flow = body[len(pre):body.index(tail, len(pre))], True
        for rid, e in entries:
            if e.get("switchKql") and switch_term_in(e["switchKql"], terms):
                out.add(rid)
    for rid, e in data.items():
        sel = e.get("selectKql")
        if (e.get("name") or rid) in (DATA.get("switchLanes") or {}) or not sel:
            continue
        if flow.get("outputStream") == (e.get("outputStream") or CSL) and (
                k.startswith("source\n| where " + sel + "\n") or earlier_selection(k, rid)):
            out.add(rid)
    # A shared catalog dataflow whose terms this catalog does not know is still a catalog flow: it is none of the
    # routes built in code (its columns name every vendor it can take).
    return out if (out or catalog_flow) else None


def lanes_in(flows):
    """Which of this tool's routes a rule already has (from this tool, add_csl_lanes.py or the template). Each flow is
    read once: a catalog flow names its catalog routes, and the routes built in code are read from the other flows."""
    have = set()
    for f in flows:
        if f.get("outputStream") == ALERT:
            have.add("findings")
        if not is_ours(f):
            continue
        data = data_routes_of(f)
        if data is not None:
            have |= data
            continue
        k = flow_body(f.get("transformKql") or "")
        if "parse_cef_dictionary" in k:
            have.add("cef")
        if "_lane == 'fortinet'" in k and "tolower(product) == 'fortigate'" in k:
            have.add("fortigate")
        if "tolower(product) == 'asa')" in k and "_lane == 'asa'" in k:
            have.add("asa")
        if "DeviceProduct = 'PAN-OS'" in k:
            have.add("palo-syslog")
        # ftd and sonicwall share one dataflow whose columns name both; the route is on the rule when the dataflow
        # selects its events (the product test is in the ftd selection and nowhere else in that dataflow).
        if "'FTD'" in k and "%FTD-" in k and "'firepower'" in k:
            have.add("ftd")
        if "'SonicWall'" in k and "tolower(vendor) == 'sonicwall'" in k:
            have.add("sonicwall")
    return have


def starting_lanes(have):
    """Routes to switch on for a rule. The Abstract template can route findings on its own, so findings alone
    does not mean this tool has been used: the defaults apply until one of the firewall routes is in the rule."""
    if have - {"findings"}:
        return [x for x in ORDER if x in have]
    return [x for x in ORDER if LANES[x]["default"]]


def backups(ctx):
    name = ctx.live["name"]
    out = []
    for p in sorted(glob.glob("dcr-backup-%s-*.json" % name)):
        try:
            d = json.load(open(p))
        except ValueError:
            continue
        if d.get("properties", {}).get("immutableId") == ctx.live["properties"].get("immutableId"):
            out.append((p, d))
    return out


# What this tool added is recorded on the rule itself, in one tag: a short hash of each dataflow it added and of the
# exclusion line it put in front of the other dataflows. The record travels with the rule (no local file needed), and a
# template rerun that replaces the dataflows leaves hashes that no longer match anything, so nothing is mistaken for ours.
OWN_TAG = "abstract-sentinel-inplace"


def flow_hash(f):
    return hashlib.sha256(("%s\n%s" % (f.get("outputStream", ""), f.get("transformKql") or "")).encode()).hexdigest()[:10]


def line_hash(line):
    return hashlib.sha256(("exclusion\n" + line.rstrip("\n")).encode()).hexdigest()[:10]


def owned_marks(rule):
    v = str((rule.get("tags") or {}).get(OWN_TAG, ""))
    return {x for x in v.split(",") if re.fullmatch(r"[0-9a-f]{10}", x)}


def live_marks(rule):
    """The marks the rule's dataflows give now: each flow's hash and each exclusion line's hash."""
    out = set()
    for f in rule["properties"]["dataFlows"]:
        out.add(flow_hash(f))
        head, _, rest_ = (f.get("transformKql") or "").partition("\n")
        line = rest_.partition("\n")[0]
        if head.strip() == "source" and line:
            out.add(line_hash(line))
    return out


def added_routes(rule):
    """The routes this tool added to a rule, by its record on the rule (the tag): the routes of the dataflows whose hash
    the tag holds. A route the template installed, or one saved by hand without the tag, is not among them."""
    marks = owned_marks(rule)
    return lanes_in([f for f in rule["properties"]["dataFlows"] if flow_hash(f) in marks]) if marks else set()


def strip_owned(rule):
    """The rule's dataflows without what this tool added (by the hashes in its tag), and how many flows that removed."""
    marks = owned_marks(rule)
    out, n = [], 0
    for f in rule["properties"]["dataFlows"]:
        if flow_hash(f) in marks:
            n += 1
            continue
        f = json.loads(json.dumps(f))
        head, _, rest_ = (f.get("transformKql") or "").partition("\n")
        line, _, after = rest_.partition("\n")
        if head.strip() == "source" and line and line_hash(line) in marks:
            f["transformKql"] = "source\n" + after
        out.append(f)
    return out, n


def owned_lines(rule):
    """The exclusion lines this tool put on the rule, as text: what strip_owned takes off the dataflows it did not add."""
    marks = owned_marks(rule)
    out = set()
    for f in rule["properties"]["dataFlows"]:
        head, _, rest_ = (f.get("transformKql") or "").partition("\n")
        line = rest_.partition("\n")[0]
        if head.strip() == "source" and line and flow_hash(f) not in marks and line_hash(line) in marks:
            out.add(line)
    return out


def exclusion_parts(line):
    """(the selections exclusion() joined into a line, whether the line leaves out Abstract findings), or ([], False)
    when the line is not one exclusion() writes. The parentheses are counted outside string literals, so a regular
    expression in a selection is not read as one."""
    line = line.strip()
    head, tail = "| where not(", ")"
    if not (line.startswith(head) and line.endswith(tail)):
        return [], False
    body = line[len(head):-len(tail)]
    if body == "(%s)" % FINDING_SEL:
        return [], True
    # exclusion() writes routes with findings as (RECENT and (routes or FINDING)), and routes alone as (COMMON and (routes)). A line
    # written before 2026-12-28 has the findings as a part of their own: (COMMON and (routes)) or (FINDING_SEL).
    older = " or (%s)" % FINDING_SEL
    for pre, post, has_findings in (("(%s and (" % COMMON, "))" + older, True), ("(%s and (" % COMMON, "))", False),
                                    ("(%s and (" % RECENT, " or %s))" % FINDING, True)):
        if body.startswith(pre) and body.endswith(post):
            body = body[len(pre):-len(post)]
            break
    else:
        return [], False
    specs, depth, start, i = [], 0, 0, 0
    while i < len(body):
        ch = body[i]
        if ch == "'":
            verbatim = body[i - 1:i] == "@"
            i += 1
            while i < len(body) and body[i] != "'":
                i += 2 if body[i] == "\\" and not verbatim else 1
        elif ch == "(":
            depth += 1
            start = i + 1 if depth == 1 else start
        elif ch == ")":
            depth -= 1
            if depth == 0:
                specs.append(body[start:i])
        i += 1
    return specs, has_findings


def selects(flow, spec):
    """Whether a dataflow's own selection line takes spec. A spec inside not(...) is one it leaves out."""
    line = (flow_body(flow.get("transformKql") or "").split("\n") + [""])[1]
    at = line.find(spec)
    while at >= 0:
        if not re.search(r"not\(+$", line[:at]):
            return True
        at = line.find(spec, at + 1)
    return False


def whole_spec(flow, spec):
    """A selection read from an exclusion line, as the dataflow itself holds it. The line leaves 'not a CEF line' out beside the
    CEF route; without that route the shorter text would keep CEF lines out of the other dataflows with nothing taking them."""
    line = (flow_body(flow.get("transformKql") or "").split("\n") + [""])[1]
    if spec == CEF_RX or NOT_CEF in spec or NOT_CEF not in line:
        return spec
    return next((s for s in (NOT_CEF + " and " + spec, spec + " and " + NOT_CEF) if s in line), "%s and (%s)" % (NOT_CEF, spec))


def edited_routes(ctx, flows):
    """What the other dataflows must go on leaving to the dataflows this tool added and someone changed by hand since:
    [(route ids, selection, dataflow)] as plan_lanes gives them, with the selection as the exclusion on the live rule holds it. Such a dataflow no longer has
    the hash the tag records, so it stays on the rule as it is while the exclusion for it is taken off with the rest of
    this tool's; without it each of its events is stored twice. A dataflow deleted by hand is not on the rule, so its
    events go back to the others. The template's own routes are never here: its other dataflows leave them out already."""
    out, seen = [], set()
    for line in sorted(owned_lines(ctx.live)):
        specs, has_findings = exclusion_parts(line)
        for spec in specs:
            f = next((f for f in flows if is_ours(f) and selects(f, spec)), None)
            if f is not None and spec not in seen:
                seen.add(spec)
                out.append(([], whole_spec(f, spec), f))
        if has_findings and "findings" not in seen:
            f = next((f for f in flows if f.get("outputStream") == ALERT), None)
            if f is not None:
                seen.add("findings")
                out.append((["findings"], None, f))
    return out


def base_rule(ctx):
    """The rule to build from, with this tool's own changes taken out so routes never pile up:
    1. the rule carries this tool's tag: the live rule minus the flows and exclusion it records;
    2. no tag and no route of this kind: the live rule;
    3. routes with no tag (the template's own, or an earlier version of this tool): the newest backup here taken
       without them, if there is one (an older version rebuilt from it); otherwise the live rule, and those routes are
       kept as they are."""
    flows = ctx.live["properties"]["dataFlows"]
    if owned_marks(ctx.live):
        base = json.loads(json.dumps(ctx.live))
        base["properties"]["dataFlows"], _ = strip_owned(ctx.live)
        return base, None
    if not any(is_ours(f) for f in flows):
        return ctx.live, None
    for p, d in reversed(backups(ctx)):
        if not owned_marks(d) and not any(is_ours(f) for f in d["properties"]["dataFlows"]):
            return d, p
    return ctx.live, None


def put_body(rule, data_flows):
    p = {k: v for k, v in rule["properties"].items()
         if k not in ("immutableId", "provisioningState", "endpoints", "metadata")}
    p["dataFlows"] = data_flows
    b = {"location": rule["location"], "properties": p}
    for k in ("tags", "kind", "identity"):
        if rule.get(k):
            b[k] = rule[k]
    return b


# Why a route the template installed is refused: the template writes a route into its own dataflow and into the
# selections of the other dataflows (each event lands in one table), and this tool rewrites what it added itself.
TEMPLATE_ROUTE = ("Route %s is in the rule from the template or an earlier change, and there is no backup here from "
                  "before it, so this tool cannot take it out: the template writes a route into its own dataflow and into "
                  "the selections of the others, and this tool takes out what it added itself. Keep it selected "
                  "(--routes none keeps it too), or roll back to a backup taken without it.")


def apply_delta(ctx):
    """--add-routes and --remove-routes (and add or remove in the menu): the selection is the routes read from the rule
    itself, plus and minus what was named. It is worked out again from each fresh read of the rule, so a route someone
    else put on the rule between Connect and Plan stays, and each route keeps the scope the rule holds unless a flag
    set another."""
    if not getattr(ctx, "delta", None) or not ctx.live:
        return
    add, remove = ctx.delta
    flows = ctx.live["properties"]["dataFlows"]
    have = lanes_in(flows)
    ctx.selected = [x for x in ORDER if (x in have or x in add) and x not in remove]
    cef, forti = scope_from_rule(flows)
    if cef and not ctx.cef_from_flag:
        ctx.cef_vendors = cef
    if forti and ctx.forti_from != "flag":
        ctx.forti_scope, ctx.forti_from = forti, "rule"


def build(ctx, selected):
    """Return dict with flows, routes, touched streams, problems and warnings."""
    res = {"flows": [], "lanes": [], "touched": [], "problems": [], "warnings": [], "base": None, "base_file": None,
           "marks": [], "kept": []}
    base, bfile = base_rule(ctx)
    res["base"], res["base_file"] = base, bfile
    flows = base["properties"]["dataFlows"]
    cols = {x["name"] for x in base["properties"].get("streamDeclarations", {}).get(IN_STREAM, {}).get("columns", [])}
    if not cols:
        res["problems"].append("The rule has no %s stream; this is not the Abstract rule." % IN_STREAM)
        return res
    need = {"vendor", "product", "event", "acs_type", "type", "timestamp", "ingested_time", "source_ipv4",
            "dest_ipv4", "source_port", "dest_port", "action", "host_name", "user_name", "message", "network",
            "rule", "ext"}
    if need - cols:
        res["problems"].append("The stream lacks columns the dataflows read: %s" % ", ".join(sorted(need - cols)))
        return res
    dest = next((f["destinations"] for f in flows if f.get("streams") == [IN_STREAM]), None)
    sel = [x for x in ORDER if x in selected]
    # Routes already in the base that this tool did not add (the template's own, or an earlier version's) stay as they
    # are: a selected one is not added twice, and one left out cannot be taken away here.
    kept = lanes_in(flows) - {"findings"}
    res["kept"] = sorted(kept)
    asked_out = set((getattr(ctx, "delta", None) or ((), ()))[1])
    for x in sorted(kept):
        if x in sel:
            sel.remove(x)
            res["warnings"].append("Route %s is in the rule already (the template's, or an earlier change with no record "
                                   "here); it is kept as it is." % x)
        elif not selected and x not in asked_out:
            # No route asked for (--routes none): what this tool added goes, and the rule is the template's again.
            res["warnings"].append("Route %s was not added by this tool (the template's, or an earlier change with no "
                                   "record here); it stays as it is." % x)
        else:
            res["problems"].append(TEMPLATE_ROUTE % x)
    if "findings" in sel and any(f.get("outputStream") == ALERT for f in flows):
        sel.remove("findings")
        res["warnings"].append("Findings already go to ASimAlertEventLogs in this rule; nothing to add for them.")
    for a, b in overlaps(sel + sorted(kept)):
        res["problems"].append("Routes %s and %s both take %s events, so each event would be stored twice. Keep one "
                               "of them." % (a, b, " ".join(route_match(a)[0][:1]) or "the same"))
    lanes = plan_lanes(sel, ctx.cef_vendors, ctx.forti_scope)
    for _, _, f in lanes:
        f["destinations"] = dest
    # A dataflow this tool added and someone changed by hand stays as it is, and the others go on leaving its events to it.
    edited = edited_routes(ctx, flows) if owned_marks(ctx.live) else []
    own = [f for _, _, f in edited]
    excl, excl_all = exclusion(lanes), exclusion(lanes + edited)
    used = set()
    out = []
    for f in flows:
        line = excl if any(f is x for x in own) else excl_all
        f = json.loads(json.dumps(f))
        if line and f.get("streams") == [IN_STREAM] and f.get("outputStream") != ALERT:
            k = f.get("transformKql") or "source"
            head, _, rest_ = k.partition("\n")
            if head.strip() != "source":
                res["problems"].append("The dataflow to %s does not start with a 'source' line; this tool will not "
                                       "edit it." % f.get("outputStream"))
                out.append(f)
                continue
            f["transformKql"] = "source\n" + line + rest_
            used.add(line_hash(line))
            res["touched"].append(f["outputStream"])
        out.append(f)
    out += [f for _, _, f in lanes]
    res["flows"], res["lanes"] = out, lanes
    res["marks"] = sorted({flow_hash(f) for _, _, f in lanes} | used)
    if len(out) > MAX_FLOWS:
        res["problems"].append("The rule would have %d dataflows; Azure allows %d. Turn a route off." % (len(out), MAX_FLOWS))
    for f in out:
        n = len(f.get("transformKql") or "")
        if n > MAX_KQL:
            res["problems"].append("The dataflow to %s would be %s characters; Azure allows %s. Turn a route off."
                                   % (f["outputStream"], num(n), num(MAX_KQL)))
    return res


# ======================================================================= Abstract's own readers
# The template bakes its list of vendor routes into Abstract's health rules, its parser ASim_AbstractEvent and its
# workbooks (let _nv = dynamic([...]) / let nativeVendors = dynamic([...])), and each reads CommonSecurityLog or
# ASimAlertEventLogs only when its route id is in that list. Rows a route here moves out of AbstractEventLogs_CL would
# drop out of those readers, so Apply widens the list in each one (backed up first) to the routes the rule now has.
READER_IDS = {"cef": "csl-cef", "findings": "asim-alert"}   # every other route of this tool is a csl-acs route
NV_RE = re.compile(r"(let\s+(?:_nv|nativeVendors)\s*=\s*dynamic\()\s*(\[[^\]]*\])\s*(\))")
WB_API = "2022-04-01"
SS_API = "2020-08-01"


def reader_ids(routes):
    """The ids Abstract's readers already know for these routes. A catalog route is known by the table it writes: the
    parser and health rules read Syslog rows under 'syslog' and CommonSecurityLog rows under 'csl-acs'."""
    out = set()
    for r in routes:
        if r in READER_IDS:
            out.add(READER_IDS[r])
        elif LANES.get(r, {}).get("data") and LANES[r]["out"] == "Microsoft-Syslog":
            out.add("syslog")
        else:
            out.add("csl-acs")
    return sorted(out)


def widen_nv(kql, add):
    """Add route ids to each baked list in one query. Returns (query, the ids it added)."""
    added = set()

    def sub(m):
        cur = re.findall(r"[\"']([^\"']+)[\"']", m.group(2))
        new = [a for a in add if a not in cur]
        if not new:
            return m.group(0)
        added.update(new)
        return m.group(1) + json.dumps(cur + new) + m.group(3)
    return NV_RE.sub(sub, kql), added


def _widen_all(obj, add):
    if isinstance(obj, str):
        return widen_nv(obj, add)
    if isinstance(obj, list):
        out, got = [], set()
        for v in obj:
            v, g = _widen_all(v, add)
            out.append(v)
            got |= g
        return out, got
    if isinstance(obj, dict):
        out, got = {}, set()
        for k, v in obj.items():
            v, g = _widen_all(v, add)
            out[k] = v
            got |= g
        return out, got
    return obj, set()


def widen_item(body, add):
    """A content item's body with the routes added to its baked route lists, as Apply does to a reader already installed.
    A workbook keeps its queries inside serializedData (JSON in a string), which is read, widened and written back."""
    if not add:
        return body, set()
    sd = ((body.get("properties") or {}) if isinstance(body, dict) else {}).get("serializedData")
    rest_of = dict(body, properties={k: v for k, v in body["properties"].items() if k != "serializedData"}) \
        if isinstance(sd, str) else body
    out, got = _widen_all(rest_of, add)
    if isinstance(sd, str):
        try:
            data, g = _widen_all(json.loads(sd), add)
        except ValueError:
            data, g = None, set()
        out["properties"]["serializedData"] = json.dumps(data) if g else sd
        got |= g
    return (out, got) if got else (body, set())


def kql_code(query):
    """A query without its // comments, so a table a comment names is not taken for a table the query reads."""
    return "\n".join(line.split("//", 1)[0] for line in (query or "").splitlines())


def earlier_template_rules(rules):
    """The template's analytics rules in this workspace whose query does not read a table this release's query reads:
    [(rule, its TEMPLATE_RULES entry, the tables it does not read)]. TEMPLATE_RULES gives tables for the rules the release
    catalog does not carry, which nothing in this tool rewrites: Apply widens a rule's route list and leaves the rest of
    its query as it is, and content install has no item for them."""
    out = []
    for r in rules or []:
        t = TEMPLATE_RULES.get(r.get("name")) or {}
        if not t.get("tables"):
            continue
        code = kql_code((r.get("properties") or {}).get("query"))
        missing = [x for x in t["tables"] if not re.search(r"\b%s\b" % re.escape(x), code)]
        if missing:
            out.append((r, t, missing))
    return out


def earlier_rule_issue(rule, entry, missing, written):
    """(severity, finding, fix) for one rule earlier_template_rules found. written: the tables the Data Collection Rule
    under assessment writes."""
    name = (rule.get("properties") or {}).get("displayName") or entry.get("name") or rule.get("name")
    blind = sorted(set(missing) & set(written))
    finding = "The analytics rule %s has the query of an earlier release: it does not read %s." % (name, ", ".join(missing))
    if blind:
        finding += (" This Data Collection Rule writes %s, so the rule does not count the rows stored there."
                    % ", ".join(blind))
    item = entry.get("item") or ""
    fix = ("The release catalog does not carry this rule, so Apply and content install leave its query as it is. Replace "
           "it with this release's: abstract-sentinel content install --items %s (a deployment of that one rule, "
           "whichever way the rule was installed; it is written back as off unless --param %s.enableRule=true is "
           "given). Then run Assess again." % (item, item))
    if entry.get("leftTo"):
        fix += " Where a deployment is not allowed, the catalog leaves this detection to %s." % entry["leftTo"]
    return ("medium" if blind else "low"), finding, fix


def assess_earlier_rules(rules, written, issue):
    """Raise one issue for each rule earlier_template_rules finds. Returns what the assessment record keeps."""
    out = []
    for r, t, missing in earlier_template_rules(rules):
        sev, finding, fix = earlier_rule_issue(r, t, missing, written)
        issue(sev, "content", finding, fix)
        out.append({"id": t.get("id"), "missing": missing, "severity": sev})
    return out


def find_readers(ctx, routes):
    """Abstract's readers whose baked route list lacks one of these routes: [(kind, name, url, current, new body)]."""
    add = reader_ids(routes)
    out, errs = [], []
    si = ctx.ws_path + "/providers/Microsoft.SecurityInsights"
    try:
        for r in get_all(si + "/alertRules", SI_API):
            q = r.get("properties", {}).get("query") or ""
            new, got = widen_nv(q, add)
            if got:
                p = {k: v for k, v in r["properties"].items() if k not in ("lastModifiedUtc",)}
                p["query"] = new
                out.append(("analytics rule", p.get("displayName", r["name"]), mgmt(r["id"], SI_API), r,
                            {"kind": r["kind"], "etag": r.get("etag"), "properties": p}, sorted(got)))
    except AzError as e:
        errs.append("analytics rules: " + last_line(e))
    try:
        for s in get_all(ctx.ws_path + "/savedSearches", SS_API):
            q = s.get("properties", {}).get("query") or ""
            new, got = widen_nv(q, add)
            if got:
                p = dict(s["properties"], query=new)
                out.append(("function" if p.get("functionAlias") else "saved search", p.get("functionAlias") or p.get("displayName"),
                            mgmt(s["id"], SS_API), s, {"etag": s.get("etag"), "properties": p}, sorted(got)))
    except AzError as e:
        errs.append("saved searches: " + last_line(e))
    rg = "/".join(ctx.ws_path.split("/")[:5])
    try:
        for w in get_all(rg + "/providers/Microsoft.Insights/workbooks?category=sentinel&canFetchContent=true", WB_API):
            p = w.get("properties", {})
            # The group can hold more than one workspace; leave the workbooks of the others alone.
            if (p.get("sourceId") or "").lower() != ctx.ws_path.lower():
                continue
            try:
                data = json.loads(p.get("serializedData") or "{}")
            except ValueError:
                continue
            data, got = _widen_all(data, add)
            if got:
                np = {k: v for k, v in p.items() if k in ("displayName", "category", "sourceId", "version", "description")}
                np["serializedData"] = json.dumps(data)
                body = {"location": w["location"], "kind": w.get("kind", "shared"), "properties": np}
                if w.get("tags"):
                    body["tags"] = w["tags"]
                out.append(("workbook", p.get("displayName", w["name"]), mgmt(w["id"], WB_API), w, body, sorted(got)))
    except AzError as e:
        errs.append("workbooks: " + last_line(e))
    return out, errs


READER_CHANGE = {"analytics rule": "reader-analytics-rules", "function": "reader-saved-searches",
                 "saved search": "reader-saved-searches", "workbook": "reader-workbooks"}
READER_READ = {"analytics rules": "reader-analytics-rules", "saved searches": "reader-saved-searches",
               "workbooks": "reader-workbooks"}
READERS_COMMAND = "abstract-sentinel inplace readers --yes"
WS_SKIPPED = ("that each route's table exists", "rows arriving (Discover, Verify)",
              "Abstract's readers (analytics rules, saved searches, parser, workbooks)",
              "content, tables and Sentinel health")


def workspace_blocked_note(ctx):
    """Said once at Connect when the workspace cannot be read: Azure's line, the other approach taken, what to ask for."""
    e = change_entry("workspace-read") or {}
    warn("Azure refused the read of the workspace: " + refusal_line(ctx.ws_blocked))
    dce = bool(scope_ids(ctx).get("endpoint"))
    info("Tried the other approach: the rule alone. Connect, Assess (the rule) and Plan work with rights on the rule. "
         "Apply and Roll back save the rule, and for that Azure also asks for a right on this workspace%s: Plan checks "
         "%s and names the role. Skipped, and not checked: %s."
         % (" and on the data collection endpoint the rule names" if dce else "", "both" if dce else "it",
            "; ".join(WS_SKIPPED)), indent=6)
    for l in need_lines(ctx, e, e.get("read"), "workspace"):
        info(l, indent=6)


def update_readers(ctx, routes, backup_dir):
    """Widen the baked route list of every Abstract reader that lacks one of these routes. Returns what was left as it
    is: [(kind, name, why)]. A kind the signed-in account may not change is not tried, and a refusal is explained once
    per kind from the permissions file."""
    # The readers are read even when the workspace itself could not be: a Microsoft Sentinel role reads what is below
    # the workspace. With rights on the rule alone each read is refused, and each kind is named as left.
    found, errs = find_readers(ctx, routes)
    left, refused = [], {}
    for e in errs:
        kind, _, why = e.partition(": ")
        left.append(("Abstract's", kind, "could not be read, so they were not checked"))
        if refusal(AzError(why)) is not None:
            refused.setdefault(READER_READ.get(kind, kind), (AzError(why), "get", ""))
        else:
            warn("Could not read " + e)
    if not found:
        if not errs:
            ok("Abstract's health rules, parser and workbooks already read the tables these routes write")
        explain_once(ctx, refused)
        return left
    blocked = set()
    for kind in sorted({x[0] for x in found}):
        e = change_entry(READER_CHANGE.get(kind)) or {}
        if e and not SKIP_CHECK and can(ctx, e.get("write") or [], e.get("scope") or "workspace")[0] is False:
            blocked.add(kind)
    wrote = 0
    for kind, name, url, cur, body, got in found:
        if kind in blocked:
            left.append((kind, name, "your account may not change it"))
            continue
        os.makedirs(backup_dir, exist_ok=True)
        save_backup(os.path.join(backup_dir, re.sub(r"[^A-Za-z0-9_.-]+", "_", "%s-%s" % (kind, name))[:120] + ".json"), cur)
        try:
            rest("put", url, body)
            wrote += 1
            ok("%s %s now reads %s" % (kind.capitalize(), name, ", ".join(got)))
        except AzError as e:
            if refusal(e) is None:
                bad("%s %s: %s" % (kind.capitalize(), name, last_line(e)))
                left.append((kind, name, "the change failed"))
            else:
                warn("%s %s: Azure refused the change" % (kind.capitalize(), name))
                left.append((kind, name, "Azure refused the change"))
                refused.setdefault(READER_CHANGE.get(kind, kind), (e, "put", url))
    explain_once(ctx, refused)
    if wrote:
        info("What they held before is saved in " + backup_dir)
    return left


def left_code():
    """The exit code a person sees for 'applied, with a part left': this tool's 4, which abstract-sentinel reports as 7
    (its own 4 means not signed in)."""
    return 7 if os.environ.get("ABSTRACT_SENTINEL_CLI") else EXIT_LEFT


READER_WORDS = (("analytics rule", "analytics rule", "analytics rules"), ("saved search", "saved search", "saved searches"),
                ("function", "parser", "parsers"), ("workbook", "workbook", "workbooks"))


def readers_left_note(ctx, left):
    """After a route change whose readers were not all updated: which, what that means, and the one command that
    finishes that part. It names the readers that were left and no other: a reader the same run updated is not said to
    miss anything (the lab re-run of 21 December 2026 read the sentence it printed against a parser it had updated)."""
    stale = [x for x in left if x[0] != "Abstract's"]          # known to lack the routes
    unread = [x for x in left if x[0] == "Abstract's"]         # could not be read: whether they lack them is not known
    warn("These readers were not updated, so they do not see the sources the routes moved:" if stale and not unread
         else "These readers were not updated:")
    for kind, name, why in left:
        print("    " + c("- ", "amber", bold=True) + "%s %s: %s" % (kind, name, why))
    if stale:
        n = {k: sum(1 for x in stale if x[0] == k) for k, _, _ in READER_WORDS}
        parts = ["the " + (many if n[k] > 1 else one) for k, one, many in READER_WORDS if n[k]]
        parts += ["the " + k for k in dict.fromkeys(x[0] for x in stale) if k not in n]
        names = parts[0] if len(parts) == 1 else "%s and %s" % (", ".join(parts[:-1]), parts[-1])
        try:
            tables = sorted({LANES[l]["table"] for l in lanes_in(ctx.live["properties"]["dataFlows"]) if l in LANES})
        except (AttributeError, KeyError, TypeError):
            tables = []
        where = (tables[0] if len(tables) == 1 else "%s and %s" % (", ".join(tables[:-1]), tables[-1])) if tables \
            else "the tables they write"
        info("Until they are, %s above %s the rows these routes write to %s."
             % (names, "misses" if len(stale) == 1 else "miss", where), indent=6)
    if unread:
        info("Whether the readers that could not be read see those rows is not known until someone who can read them "
             "runs the command below.", indent=6)
    books = any(x[0] == "workbook" or (x[0] == "Abstract's" and x[1] == "workbooks") for x in left)
    info("Someone who can read this rule and holds Microsoft Sentinel Contributor on the workspace%s finishes this "
         "part with:" % (" (and Workbook Contributor on its resource group, for the workbooks)" if books else ""), indent=6)
    print("        " + cli(ctx, READERS_COMMAND))          # on a line of its own, never wrapped: it is copied
    info("That command changes the readers and nothing else, and is safe to run again.", indent=6)


def step_readers(ctx, yes=False):
    """Widen Abstract's readers to the routes the rule holds, and nothing else: the part of Apply that needs Microsoft
    Sentinel rights. Safe to run again: a reader that already reads a route is left as it is."""
    h1("R  Readers of the tables the routes write")
    ctx.refresh()
    routes = sorted(lanes_in(ctx.live["properties"]["dataFlows"]))
    kv("Routes on rule", ", ".join(routes) or "none")
    if not routes:
        ok("This rule holds none of this tool's routes, so no reader needs a change.")
        return 0
    found, errs = find_readers(ctx, routes)
    if not found and not errs:
        ok("Abstract's analytics rules, saved searches, parser and workbooks already read the tables these routes write. "
           "Nothing to change.")
        return 0
    if found:
        h2("Plan")
        for k, n, _, _, _, g in found:
            print("    " + c("~ ", "amber", bold=True) + "%s %s: reads %s too" % (k, n, ", ".join(g)))
        check_before(ctx, [(READER_CHANGE[k], ("write",), True) for k in sorted({x[0] for x in found})])
        if not (yes or confirm("Change these %d readers?" % len(found))):
            warn("Nothing changed.")
            return 5
    left = update_readers(ctx, routes, "readers-backup-%s" % utc_stamp())
    if left:
        readers_left_note(ctx, left)
        return 1
    ok("Every reader now reads the tables these routes write.")
    return 0


# ======================================================================= steps
def step_connect(ctx, interactive=True, pick=False):
    h1("1  Connect")
    try:
        acct = run_az(["account", "show"])
    except AzError as e:
        bad(last_line(e))
        info("Sign in with: az login   (Cloud Shell is signed in already)")
        return False
    kv("Signed in as", acct.get("user", {}).get("name", "?"))
    kv("Subscription", "%s  (%s)" % (acct.get("name"), acct.get("id")))
    # pick: a step typed in a terminal without --rule lists the rules that take Abstract events and takes the only one,
    # or asks which, instead of stopping with "No rule chosen".
    if ctx.rule_id and not interactive:
        pass
    elif interactive or pick:
        if interactive and ctx.rule_id and not ctx.rule_from_cli and ask("Use the rule from last time (%s)? (Y/n)" % ctx.rule_id.split("/")[-1],
                                                         "y").lower() in ("n", "no"):
            ctx.rule_id = None
        ctx.rule_from_cli = False   # choosing Connect again from the menu asks
        if not ctx.rule_id:
            if interactive and confirm("Switch subscription now?"):
                subs = run_az(["account", "list"])
                rows = [{"#": i + 1, "name": s["name"], "id": s["id"]} for i, s in enumerate(subs)]
                table(rows, ["#", "name", "id"])
                v = ask("Subscription number")
                if v.isdigit() and 1 <= int(v) <= len(subs):
                    run_az(["account", "set", "--subscription", subs[int(v) - 1]["id"]])
                    acct = run_az(["account", "show"])
            print(c("    Looking for rules that take Abstract events…", "grey"))
            try:
                dcrs = get_all("/subscriptions/%s/providers/Microsoft.Insights/dataCollectionRules" % acct["id"], API)
            except AzError as e:
                explain(ctx, e, cid="routes", what="The rules in this subscription could not be listed")
                info("With rights on one rule alone, name it: --rule <DCR resource id>", indent=6)
                return False
            ours = [d for d in dcrs if IN_STREAM in (d.get("properties", {}).get("streamDeclarations") or {})]
            if not ours:
                bad("No data collection rule in this subscription declares %s." % IN_STREAM)
                v = ask("Paste the rule's resource id instead (or Enter to stop)")
                if not v:
                    return False
                ctx.rule_id = v
            else:
                if pick and len(ours) == 1:
                    ctx.rule_id = ours[0]["id"]
                    kv("Rule", "%s  (%s, the one rule here that takes Abstract events)" % (ours[0]["name"], ours[0]["id"].split("/")[4]))
                else:
                    rows = [{"#": i + 1, "name": d["name"], "group": d["id"].split("/")[4], "region": d["location"],
                             "flows": len(d["properties"].get("dataFlows", []))} for i, d in enumerate(ours)]
                    table(rows, ["#", "name", "group", "region", "flows"])
                    v = ask("Rule number", "1")
                    if not (v.isdigit() and 1 <= int(v) <= len(ours)):
                        return False
                    ctx.rule_id = ours[int(v) - 1]["id"]
    if not ctx.rule_id:
        bad("No rule chosen. Pass --rule <DCR resource id>.")
        return False
    if ctx.live is not None and ctx.live.get("id", "").lower() != ctx.rule_id.lower():
        ctx.cid = ctx.ws_name = None
    if ctx.state_rule and ctx.state_rule.lower() != ctx.rule_id.lower():
        ctx.selected, ctx.applied_at, ctx.base_file, ctx.discovery = None, None, None, None
        ctx.use_record(ctx.rule_id)                  # this rule's own record, when this folder has one
    ctx.state_rule = ctx.rule_id
    try:
        ctx.refresh()
    except AzError as e:
        explain(ctx, e, cid="routes", what="The rule could not be read")
        return False
    flows = ctx.live["properties"]["dataFlows"]
    have = lanes_in(flows)
    if not ctx.has_record:
        # No record of this rule in this folder: the CEF vendors and the FortiGate scope are read from the rule itself.
        cef, forti = scope_from_rule(flows)
        if cef and not ctx.cef_from_flag:
            ctx.cef_vendors = cef
        if forti and ctx.forti_from != "flag":
            ctx.forti_scope, ctx.forti_from = forti, "rule"
    kv("Rule", ctx.live["name"])
    kv("Resource group", ctx.rule_id.split("/")[4])
    if ctx.ws_blocked:
        kv("Workspace", "%s  (could not be read)" % ctx.ws_name)
        workspace_blocked_note(ctx)
    else:
        kv("Workspace", "%s  (%s)" % (ctx.ws_name, ctx.cid))
    kv("Dataflows", "%d of %d allowed" % (len(flows), MAX_FLOWS))
    longest = max(flows, key=lambda f: len(f.get("transformKql") or ""))
    kv("Longest", "%s characters (%s); Azure allows %s per dataflow"
       % (num(len(longest.get("transformKql") or "")), longest["outputStream"], num(MAX_KQL)))
    kv("Routes in place", ", ".join(sorted(have)) if have else "none from this tool")
    tables = {}
    for f in flows:
        tables[f["outputStream"]] = tables.get(f["outputStream"], 0) + 1
    kv("Writes to", ", ".join(t.replace("Custom-", "").replace("Microsoft-", "") for t in sorted(tables)))
    bs = backups(ctx)
    if bs:
        kv("Backups here", ", ".join(os.path.basename(p) for p, _ in bs[-3:]))
    if ctx.selected is None:
        ctx.selected = starting_lanes(have)
    ctx.save_state()
    return True


def stay_reason(vendor, product):
    v, p = (vendor or "").lower(), (product or "").lower()
    for (sv, sp), why in STAYS:
        if sv in ("*", v) and sp in ("*", p):
            return why
    return STAYS[-1][1]


def lane_for(vendor, product, cef_share, raw_share, cef_vendors="all"):
    v, p = (vendor or "").lower(), (product or "").lower()
    out = []
    squash = lambda x: re.sub(r"[^a-z0-9]", "", x.lower())
    if cef_share and (cef_vendors.lower() == "all" or any(squash(x) and squash(x) in squash(v) or squash(v) in squash(x)
                                                          for x in cef_vendors.split(",") if x.strip())):
        out.append("cef")
    if cef_share >= 1:
        # Every event of the source arrives as CEF. The cef route takes CEF and no other route does (each selection
        # says not a CEF line), so no other route is named for it.
        return out
    if v == "fortinet" and p == "fortigate":
        out.append("fortigate")
    if v == "cisco" and p == "asa":
        out.append("asa")
    if v in ("paloaltonetworks", "palo alto networks"):
        out.append("palo-syslog")
    if v == "cisco" and p in ("firepower", "ftd"):
        out.append("ftd")
    if v == "sonicwall":
        out.append("sonicwall")
    for rid, e in data_entries().items():
        vs, ps = entry_match(e)
        if vs and v in vs and (not ps or p in ps) and rid not in out:
            out.append(rid)
    return out


DISCOVER_Q = r"""union isfuzzy=true
  (AbstractEventLogs_CL | where TimeGenerated > ago(1d) | extend _t = 'AbstractEventLogs_CL'),
  (AbstractLake_CL | where TimeGenerated > ago(1d) | extend _t = 'AbstractLake_CL')
| extend _raw = tostring(event.original), _kind = tolower(case(isnotempty(acs_type), acs_type, tostring(column_ifexists('type', ''))))
| summarize events = count(), cef = countif(_raw matches regex @'CEF:\s?\d+\|'), raw = countif(isnotempty(_raw)),
    findings = countif(_kind == 'finding'), tables = make_set(_t)
  by vendor, product
| order by events desc"""

def asim_rows(where):
    """A source's rows in the ASIM tables the rule writes (not findings, which are not the source's events).
    CommonSecurityLog is not counted: its rows carry no vendor column the landing query reads."""
    return sum(int(n) for t, n in (where or {}).items() if t.startswith("ASim") and t != "ASimAlertEventLogs")


def abstract_n(l):
    """Rows of one landing answer that Abstract wrote: in an ASIM table, another collector can write the same vendor and
    product, and Abstract's own rows carry AdditionalFields.AbstractEventId (every ASIM dataflow of the template writes
    it). An answer without that count (no ab column) is taken whole."""
    return int(l["ab"]) if l.get("ab") is not None else int(l["n"])


def total_of(d):
    """Events/24h as printed: a source's rows in the Abstract tables and in the ASIM tables. d["events"] (the Abstract
    tables alone) stays the base of its CEF and raw-line shares and of every decision made on them."""
    return d.get("total", d["events"])


LANDING_Q = r"""union withsource = SrcTable isfuzzy=true %s
| where TimeGenerated > ago(1d)
| extend V = coalesce(tostring(column_ifexists('vendor', '')), tostring(column_ifexists('EventVendor', ''))), P = coalesce(tostring(column_ifexists('product', '')), tostring(column_ifexists('EventProduct', '')))
| summarize n = count() by SrcTable, V, P"""
# Discover's form of it: also the rows Abstract wrote, by the marker its ASIM dataflows set (Verify keeps LANDING_Q).
DISCOVER_LANDING_Q = LANDING_Q.replace(
    "| summarize n = count() by SrcTable, V, P",
    "| summarize n = count(), ab = countif(isnotempty(tostring(column_ifexists('AdditionalFields', dynamic({})).AbstractEventId))) "
    "by SrcTable, V, P")

CSL_OTHERS_Q = r"""CommonSecurityLog
| where TimeGenerated > ago(1d)
| summarize n = count() by DeviceVendor, DeviceProduct, Collector = iif(CollectorHostName == 'Abstract', 'Abstract', 'other collectors')
| order by n desc"""


def step_discover(ctx):
    h1("2  Discover what Abstract sends (last 24 hours)")
    if getattr(ctx, "ws_blocked", None):
        explain(ctx, ctx.ws_blocked, cid="workspace-read", what="Skipped: Discover queries the workspace, which could not be read")
        return False
    print(c("    Reading the workspace. Large workspaces take up to a minute…", "grey"))
    rows, err = ctx.la(DISCOVER_Q)
    if err:
        bad("Could not query the workspace: " + err)
        e = change_entry("workspace-query") or {}
        for l in need_lines(ctx, e, e.get("read"), "workspace"):
            info(l, indent=6)
        info("The query, to run in Logs instead:")
        print(DISCOVER_Q)
        return False
    land, lerr = ctx.la(DISCOVER_LANDING_Q % ", ".join(READ_TABLES + ["CommonSecurityLog", "ASimAlertEventLogs"]))
    if lerr:
        warn("Could not read where events land: " + lerr)
        land = []
    lake, lake_err = ctx.lake_counts("TimeGenerated > ago(1d)")
    land = (land or []) + lake
    for e in lake_err:
        warn("Could not read the lake table through /search: " + e)
    if not rows:
        ctl, _ = ctx.la("union isfuzzy=true AbstractEventLogs_CL, AbstractLake_CL, ASimNetworkSessionLogs | where TimeGenerated > ago(1d) | count")
        warn("No rows in AbstractEventLogs_CL or AbstractLake_CL in the last 24 hours (control across three tables: %s)."
             % (ctl[0]["Count"] if ctl else "?"))
        info("If the control is above zero, Abstract is sending but every source is stored in ASIM tables alone; "
             "the table below shows those.")
    disc = []
    for r in rows or []:
        n = int(r["events"])
        lanes = lane_for(r["vendor"], r["product"], int(r["cef"]) / n if n else 0, int(r["raw"]) / n if n else 0,
                         ctx.cef_vendors)
        if int(r["findings"]) and "findings" not in lanes:
            lanes.append("findings")
        where, mine = {}, {}
        for l in land or []:
            if str(l["V"]).lower() == str(r["vendor"]).lower() and str(l["P"]).lower() == str(r["product"]).lower():
                where[l["SrcTable"]] = where.get(l["SrcTable"], 0) + int(l["n"])
                mine[l["SrcTable"]] = mine.get(l["SrcTable"], 0) + abstract_n(l)
        disc.append({"vendor": r["vendor"], "product": r["product"], "events": n, "total": n + asim_rows(mine),
                     "cef": int(r["cef"]), "raw": int(r["raw"]), "findings": int(r["findings"]), "lanes": lanes,
                     "where": where, "stays": "" if lanes else stay_reason(r["vendor"], r["product"])})
    # Sources stored only in ASIM tables (the template's fallback table setting) never reach the Abstract tables.
    known = {(str(d["vendor"]).lower(), str(d["product"]).lower()) for d in disc}
    extra = {}
    for l in land or []:
        key = (str(l["V"]).lower(), str(l["P"]).lower())
        if key in known or not l["V"] or l["SrcTable"].startswith("Abstract") or l["SrcTable"] == "CommonSecurityLog":
            continue
        e = extra.setdefault(key, {"vendor": l["V"], "product": l["P"], "events": 0, "cef": None, "raw": None,
                                   "findings": 0, "where": {}})
        e["where"][l["SrcTable"]] = e["where"].get(l["SrcTable"], 0) + int(l["n"])
        # Its rows that Abstract wrote, in every table it lands in (all of them ASIM tables).
        e["events"] = e["total"] = e["events"] + abstract_n(l)
    for e in extra.values():
        if not e["total"]:
            continue                                   # another collector's rows alone: not a source Abstract sends
        e["lanes"] = lane_for(e["vendor"], e["product"], 0, 0, ctx.cef_vendors)
        e["stays"] = "" if e["lanes"] else stay_reason(e["vendor"], e["product"])
        disc.append(e)
    ctx.discovery = disc
    shown = [{"vendor": d["vendor"], "product": d["product"], "events": num(total_of(d)),
              "cef": "?" if d["cef"] is None else pct(d["cef"], d["events"]),
              "raw": "?" if d["raw"] is None else pct(d["raw"], d["events"]),
              "lands": ", ".join("%s %s" % (t.replace("Logs", "").replace("_CL", ""), num(n))
                                 for t, n in sorted(d["where"].items(), key=lambda x: -x[1])[:3]),
              "lane": ", ".join(d["lanes"]) or "stays"} for d in disc]
    table(shown, ["vendor", "product", "events", "cef", "raw", "lands", "lane"],
          ["Vendor", "Product", "Events/24h", "CEF", "Raw line", "Lands today (top 3)", "Route"],
          colors={"lane": lambda r: "grey" if r["lane"] == "stays" else "teal"})
    info("Events/24h = its rows in AbstractEventLogs_CL and the lake table, and the rows Abstract wrote to the ASIM "
         "tables (Lands also counts other collectors' rows there). CEF = share arriving as "
         "CEF, and Raw line = share whose original text Abstract kept (some routes read it), both of its rows in the "
         "Abstract tables, the ones that keep the original text. Lands = rows in each table over the same 24 hours. "
         "? = the source is stored in ASIM tables alone, which do not keep the raw line; its format shows once a route "
         "takes it.")
    others, _ = ctx.la(CSL_OTHERS_Q)
    if others:
        h2("CommonSecurityLog today, by collector")
        table([dict(o, n=num(o["n"])) for o in others[:15]], ["DeviceVendor", "DeviceProduct", "Collector", "n"])
        dup = [o for o in others if o["Collector"] != "Abstract"]
        if dup:
            warn("Another collector already writes CommonSecurityLog (rows above). If it covers the same devices as "
                 "a route you turn on, those events would be stored twice.")
    asa = [d for d in disc if "asa" in d["lanes"]]
    for d in asa:
        if d["raw"] is not None and d["raw"] < d["events"]:
            warn("Cisco ASA: %s of %s events have no raw line. Leave the asa route off (see its caution)."
                 % (num(d["events"] - d["raw"]), num(d["events"])))
    return True


def step_catalog(ctx):
    while True:
        h1("3  Sources and routes")
        rows = []
        for i, lid in enumerate(ORDER):
            L = LANES[lid]
            seen = [d for d in (ctx.discovery or []) if lid in d["lanes"]]
            rows.append({"#": i + 1, "lane": lid, "title": L["title"], "table": L["table"],
                         "on": "on" if lid in (ctx.selected or []) else "off",
                         "status": status_text(L["status"]), "lab": status_tested(L["status"]),
                         "seen": num(sum(total_of(d) for d in seen)) if ctx.discovery is not None else "run Discover"})
        table(rows, ["#", "lane", "title", "table", "status", "seen", "on"],
              ["#", "Route", "Takes", "Writes to", "Status", "Events/24h", "Now"],
              colors={"on": lambda r: "teal" if r["on"] == "on" else "grey",
                      "status": lambda r: "teal" if r["lab"] else "amber"})
        if ctx.discovery:
            stays = [d for d in ctx.discovery if not d["lanes"]]
            if stays:
                h2("Sources that stay where they are")
                for d in stays:
                    print("    " + c("%s · %s" % (d["vendor"], d["product"]), "white", bold=True)
                          + c("  %s/24h" % num(total_of(d)), "grey"))
                    info(d["stays"], 6)
        print()
        v = ask("Route number for full details, t <numbers> to turn routes on or off, add <routes> or remove <routes> "
                "by name, f to switch the FortiGate scope (now: %s), Enter to go back" % ctx.forti_scope)
        if not v:
            return
        if v.lower().startswith(("add ", "remove ")):
            verb, _, names = v.partition(" ")
            picks = [x.strip() for x in names.split(",") if x.strip()]
            unknown = [x for x in picks if x not in LANES]
            if unknown:
                bad("Unknown routes %s; choose from %s" % (", ".join(unknown), ",".join(ORDER)))
                continue
            # As --add-routes and --remove-routes: the routes the rule holds, plus and minus what was named.
            add0, rem0 = (set(x) for x in (ctx.delta or ((), ())))
            if verb.lower() == "add":
                add0, rem0 = add0 | set(picks), rem0 - set(picks)
            else:
                add0, rem0 = add0 - set(picks), rem0 | set(picks)
            ctx.delta = (sorted(add0), sorted(rem0))
            apply_delta(ctx)
            ctx.save_state()
            continue
        if v.lower() == "f":
            ctx.forti_scope, ctx.forti_from = ("traffic" if ctx.forti_scope == "all" else "all"), "flag"
            ctx.save_state()
            ok("FortiGate route now takes %s." % FORTI_SCOPE_TEXT[ctx.forti_scope])
            continue
        if v.lower().startswith("t"):
            for x in re.findall(r"\d+", v):
                if 1 <= int(x) <= len(ORDER):
                    lid = ORDER[int(x) - 1]
                    sel = set(ctx.selected or [])
                    sel.symmetric_difference_update({lid})
                    ctx.selected = [y for y in ORDER if y in sel]
            ctx.delta = None                    # the list as shown is now the whole list asked for
            ctx.save_state()
            continue
        if v.isdigit() and 1 <= int(v) <= len(ORDER):
            lane_detail(ctx, ORDER[int(v) - 1])


def columns_of(flow):
    k = flow["transformKql"]
    i = k.rfind("| project")
    out = []
    for line in k[i:].splitlines()[1:]:
        m = re.match(r"\s+([A-Za-z0-9_]+) = (.*?),?$", line)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def lane_detail(ctx, lid):
    L = LANES[lid]
    h1("Route %s · %s" % (lid, L["title"]))
    kv("Writes to", L["table"])
    kv("Status", status_text(L["status"], long=True))
    kv("Now", "on" if lid in (ctx.selected or []) else "off")
    kv("What it does", L["what"])
    if lid == "fortigate":
        kv("Scope", "%s (f on the routes screen, or --fortigate, switches it). %s" % (FORTI_SCOPE_TEXT[ctx.forti_scope],
                                                                                FORTI_SCOPE_NOTE))
    if L.get("caution"):
        print("  " + c("Caution".ljust(16), "amber", bold=True) + textwrap.fill(L["caution"], width() - 20,
                                                                                subsequent_indent=" " * 18))
    if L["ms"]:
        kv("Microsoft", L["ms"])
    seen = [d for d in (ctx.discovery or []) if lid in d["lanes"]]
    for d in seen:
        kv("In your data", "%s · %s: %s events/24h; of the %s in the Abstract tables %s CEF, %s with a raw line"
           % (d["vendor"], d["product"], num(total_of(d)), num(d["events"]),
              "?" if d["cef"] is None else pct(d["cef"], d["events"]),
              "?" if d["raw"] is None else pct(d["raw"], d["events"])))
    lanes = plan_lanes([lid], ctx.cef_vendors, ctx.forti_scope)
    if lanes:
        cols = columns_of(lanes[0][2])
        h2("Column map (%d columns)" % len(cols))
        for col, expr in cols:
            e = re.sub(r"\s+", " ", expr)
            print("    " + c(col.ljust(30), "teal") + c(e if len(e) < width() - 40 else e[:width() - 41] + "…", "grey"))
    pause()


def plan_adds(before, lanes):
    """([(route ids, flow)] the plan adds, [...] the rule already holds exactly as built here)."""
    live = {flow_hash(f) for f in before}
    return ([(ids, f) for ids, _, f in lanes if flow_hash(f) not in live],
            [(ids, f) for ids, _, f in lanes if flow_hash(f) in live])


def forti_scope_line(ctx):
    """The FortiGate scope, and where it came from: a scope set by an earlier run in this folder is kept until
    --fortigate changes it, so the plan says so rather than look like the default."""
    text = FORTI_SCOPE_TEXT[ctx.forti_scope]
    src = getattr(ctx, "forti_from", "default")
    if src == "record":
        return "%s (kept from an earlier run in this folder; --fortigate traffic or all changes it)" % text
    if src == "rule":
        return "%s (read from the rule; --fortigate traffic or all changes it)" % text
    if src == "default":
        return "%s (the default; --fortigate all takes every FortiGate event)" % text
    return text


def step_plan(ctx, write=True):
    h1("4  Review the plan")
    ctx.refresh()
    apply_delta(ctx)
    sel = ctx.selected
    if sel is None:
        warn("No routes chosen yet. Choose them in step 3, or pass --routes (--routes none takes this tool's routes out).")
        return None
    if not sel:
        info("No route selected: the plan takes out every route this tool added and keeps the rest of the rule.")
    res = build(ctx, sel)
    if res["base_file"]:
        kv("Builds from", "%s (the rule as it was before its current routes went in)" % res["base_file"])
        warn("Any edit made to the rule by hand since that backup is lost when you apply. Note it now and redo it after.")
    for w in res["warnings"]:
        warn(w)
    if res["problems"]:
        for p in res["problems"]:
            bad(p)
        return res
    before = ctx.live["properties"]["dataFlows"]
    kv("Routes", ", ".join(sel) or "none")
    # The whole list the rule holds after the change: what was asked for and what stays from the template.
    kv("Rule after", "holds %s" % (", ".join(sorted(lanes_in(res["flows"]))) or "none of this tool's routes"))
    if "fortigate" in sel:
        kv("FortiGate", forti_scope_line(ctx))
    kv("Dataflows", "%d now → %d after (Azure allows %d)" % (len(before), len(res["flows"]), MAX_FLOWS))
    longest = max(res["flows"], key=lambda f: len(f.get("transformKql") or ""))
    kv("Longest", "%s characters (%s); Azure allows %s" % (num(len(longest["transformKql"])), longest["outputStream"],
                                                             num(MAX_KQL)))
    # A route whose dataflow the rule already holds as built here is not an addition: a plan run again after Apply
    # lists it as unchanged.
    adds, same = plan_adds(before, res["lanes"])
    # A dataflow that changes for routes the rule already holds is not an addition: the routes stay, and their dataflow
    # is written again (a route that shared it goes, a scope changes, or the routes beside it changed its selection).
    # Two routes can share one dataflow (ftd and sonicwall): the one already on the rule stays and the other is added.
    had = lanes_in(before)
    again = [([i for i in ids if i in had], f) for ids, f in adds if set(ids) & had]
    adds = [([i for i in ids if i not in had], f) for ids, f in adds if set(ids) - had]
    if adds:
        h2("Adds")
    for ids, f in adds:
        print("    " + c("+ ", "teal", bold=True) + "%-28s → %s" % (", ".join(ids), f["outputStream"].split("-", 1)[1]))
    if again:
        h2("Stays, with its dataflow written again")
        for ids, f in again:
            print("    " + c("~ ", "amber", bold=True) + "%-28s → %s" % (", ".join(ids), f["outputStream"].split("-", 1)[1]))
        info("These routes stay. Their dataflow changes because a route beside them, or their own scope, changed.")
    if same:
        h2("Already in the rule, unchanged")
    for ids, f in same:
        print("    " + c("= ", "grey", bold=True) + "%-28s → %s" % (", ".join(ids), f["outputStream"].split("-", 1)[1]))
    gone = sorted(lanes_in(before) - lanes_in(res["flows"]))
    if gone:
        h2("Takes out")
        for x in gone:
            print("    " + c("- ", "pink", bold=True) + x)
    rs = sorted(lanes_in(res["flows"]))
    res["skipped"], res["stale"], res["unread"] = [], [], []
    if rs:
        stale, rerrs = find_readers(ctx, rs)
        res["stale"] = stale
        res["unread"] = [e.split(":", 1)[0] for e in rerrs]
        res["skipped"] += ["Abstract's %s: could not be read. Apply changes the routes and leaves them as they are."
                           % e.split(":", 1)[0] for e in rerrs]
        if stale:
            h2("Also updates")
            for k, n, _, _, _, g in stale:
                print("    " + c("~ ", "amber", bold=True) + "%s %s: reads %s too" % (k, n, ", ".join(g)))
            info("Abstract's health rules, parser and workbooks read a table just for the routes they were installed with. "
                 "Apply adds these routes to each, after saving a backup, so moved rows stay in their counts.")
    if res["touched"]:
        h2("Stores each event once")
        info("An exclusion line goes in front of each other dataflow that reads the Abstract stream (to %s), so an "
             "event a route takes goes through its route alone and is stored once, in the route's table. Events "
             "older than two days skip the routes and go where they go today."
             % ", ".join(sorted(set(t.split("-", 1)[1] for t in res["touched"]))))
    lake = [t for t in ctx.lake_tables() if "Custom-" + t in set(res["touched"])]
    if lake:
        warn("%s (data lake plan) is on the rule. Events of these sources that it holds today move to "
             "CommonSecurityLog, billed at the Analytics rate and kept for the workspace's retention. Discover's "
             "Lands column shows how many; events an ASIM table takes today never reach the lake." % ", ".join(lake))
    h2("Checks")
    tables = sorted({f["outputStream"].split("-", 1)[1] for _, _, f in res["lanes"]})
    for t in tables:
        try:
            tb = rest("get", mgmt("%s/tables/%s" % (ctx.ws_path, t), "2022-10-01"))
            plan_ = tb.get("properties", {}).get("plan", "Analytics")
            ok("%s exists in the workspace (%s plan)" % (t, plan_))
            if plan_ != "Analytics":
                warn("%s is on the %s plan: analytics rules cannot read it." % (t, plan_))
        except AzError as e:
            if refusal(e) is not None and not not_found(e):
                # Rights on the rule alone: the table cannot be read, which is not the same as the table missing.
                warn("%s: not checked, Azure refused the read of the table" % t)
                res["skipped"].append("that %s exists in the workspace (a route into a missing table drops its rows; "
                                      "Verify or DCRLogErrors shows it after Apply)" % t)
                continue
            bad("%s: %s" % (t, last_line(e)))
            res["problems"].append("Table %s is not readable or does not exist." % t)
    pol = policy_check(ctx)
    if pol is True:
        ok("No Azure Policy denies a change to this rule (checkPolicyRestrictions)")
    elif pol:
        for p in pol:
            bad("Azure Policy: " + p)
        res["problems"].append("An Azure Policy denies changing this rule.")
    else:
        warn("Could not ask Azure Policy (needs Microsoft.PolicyInsights read); a deny would show at Apply.")
    # The check before the change: the rule must be writable; the readers are a part Apply can leave for someone else.
    res["check"] = check_before(ctx, [("routes", ("read", "write"), False)] + [
        (READER_CHANGE[k], ("write",), True) for k in sorted({x[0] for x in res["stale"]}) if k in READER_CHANGE],
        links=None if res["problems"] else links_of(rule_body(ctx, res)))
    res["stops"] = [r["change"] for r in res["check"]["no"]]
    if res["check"]["left"]:
        info("Apply changes the routes and leaves those readers as they are; it then exits %d and names the command "
             "that finishes that part." % left_code())
    if res["skipped"]:
        h2("Not checked")
        for x in res["skipped"]:
            info(x)
    if write and not res["problems"]:
        path = "dcr-new-%s.json" % ctx.live["name"]
        json.dump(rule_body(ctx, res), open(path, "w"), indent=2)
        ok("Wrote the new rule to %s for review" % path)
    if res["stops"] and not res["problems"] and not plan_is_in_place(ctx, res):
        # Plan is a read, so it ends as a plan. Its last lines say where Apply would end, and why.
        warn("Apply would stop here, before the backup and the write (exit code %d): the check answered no for %s. "
             "Roll back stops the same way. What is needed is named in the check above."
             % (EXIT_STOP, listed(res["stops"], "and")))
    return res


def plan_is_in_place(ctx, res):
    """True when the rule already holds exactly what the plan would write: its dataflows and its record of what this
    tool added. Apply then has nothing to save."""
    return (json.dumps(res["flows"], sort_keys=True) == json.dumps(ctx.live["properties"]["dataFlows"], sort_keys=True)
            and set(res["marks"]) == owned_marks(ctx.live))


def rule_body(ctx, res):
    """The rule as Apply writes it: the planned dataflows, and the tag that records what this tool added. The review file
    Plan writes is this same body, so a rule saved by hand from that file is still this tool's to change later."""
    body = put_body(res["base"], res["flows"])
    tags = dict(ctx.live.get("tags") or {})
    tags.pop(OWN_TAG, None)
    if res["marks"]:
        tags[OWN_TAG] = ",".join(res["marks"])
    if tags:
        body["tags"] = tags
    else:
        body.pop("tags", None)
    return body


def scope_from_rule(flows):
    """(CEF vendors or None, FortiGate scope or None) as the rule's own dataflows hold them. Read back when this folder
    has no record of the rule (a new Cloud Shell session, another machine), so Plan and Assess compare with what is
    applied and not with the defaults."""
    cef = forti = None
    for f in flows:
        if not is_ours(f):
            continue
        k = flow_body(f.get("transformKql") or "")
        if "parse_cef_dictionary" in k:
            line = k.split("\n")[1] if "\n" in k else ""
            vs = re.findall(r"contains '\|([^|']+)\|'", line)
            cef = ",".join(vs) if vs else "all"
        elif "_lane == 'fortinet'" in k and "tolower(product) == 'fortigate'" in k and data_routes_of(f) is None:
            forti = "traffic" if FORTI_TRAFFIC in k else "all"
    return cef, forti


def policy_check(ctx):
    rg = "/".join(ctx.rule_id.split("/")[:5])
    body = {"resourceDetails": {"apiVersion": API, "resourceContent": {
        "type": "Microsoft.Insights/dataCollectionRules", "location": ctx.live["location"],
        "properties": {"dataFlows": [], "streamDeclarations": {}}}}}
    try:
        r = rest("post", mgmt(rg + "/providers/Microsoft.PolicyInsights/checkPolicyRestrictions", "2022-03-01"), body)
    except AzError:
        return None
    denies = []
    for fr in r.get("fieldRestrictions", []):
        for x in fr.get("restrictions", []):
            if x.get("result") == "Deny":
                denies.append("%s: %s" % (fr.get("field"), x.get("policy", {}).get("policyDefinitionId", "")))
    for e in r.get("contentEvaluationResult", {}).get("policyEvaluations", []):
        if e.get("evaluationResult") == "NonCompliant":
            denies.append(e.get("policyInfo", {}).get("policyDefinitionId", "a policy"))
    return denies or True


def step_apply(ctx, yes=False):
    res = step_plan(ctx)
    if not res or res["problems"]:
        bad("Nothing changed.")
        return False
    if plan_is_in_place(ctx, res):
        ok("The rule already matches this plan; nothing to change.")
        if res.get("stale"):
            # The routes are in place from an earlier Apply whose readers were left: this Apply finishes them when the
            # account may, and otherwise names them again with the command that does.
            h2("Abstract's health rules, parser and workbooks")
            if yes or confirm("Update the %d readers listed above?" % len(res["stale"])):
                ctx.readers_left = update_readers(ctx, lanes_in(ctx.live["properties"]["dataFlows"]), "readers-backup-%s" % utc_stamp())
            else:
                ctx.readers_left = [(k, n, "not updated yet") for k, n, _, _, _, _ in res["stale"]]
            if ctx.readers_left:
                readers_left_note(ctx, ctx.readers_left)
        elif res.get("unread") and res["marks"]:
            # Routes this tool added are on the rule and the readers could not be read: whether they see those routes is
            # not known, exactly as after the Apply that added them, so the run ends the same way.
            ctx.readers_left = [("Abstract's", k, "could not be read, so they were not checked") for k in res["unread"]]
            readers_left_note(ctx, ctx.readers_left)
        return True
    if res.get("stops"):
        h1("5  Apply")
        stopped("The rule is as it was: no backup was saved and nothing was sent to Azure.")
        ctx.stopped = True
        return False
    h1("5  Apply")
    if not yes and not confirm("Change rule %s now?" % ctx.live["name"], typed=ctx.live["name"]):
        warn("Nothing changed.")
        ctx.declined = True
        return False
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = "dcr-backup-%s-%s.json" % (ctx.live["name"], stamp)
    save_backup(backup, ctx.live, indent=2)
    ok("Saved the live rule to " + backup)
    try:
        put_rule(ctx, rule_body(ctx, res))
    except AzError as e:
        if precondition_failed(e):
            bad(STALE_RULE)
            ctx.stale = True
            return False
        if not answered_no(e):
            # No answer from Azure (a lost connection, a timeout, a server error): the write may have been taken.
            bad("The save did not complete, and this error does not say whether Azure took it.")
            explain(ctx, e, cid="routes")
            info("Keep %s: it is the rule as it was before this save. Read the rule again (connect) to see whether "
                 "it changed, and plan again from what it holds." % backup, indent=6)
            return False
        bad("Azure refused the change; the rule is as it was.")
        explain(ctx, e, cid="routes")
        info("%s, saved a moment ago, is a copy of the rule as it still is. Nothing was changed, so there is "
             "nothing to roll back to it; it can be deleted." % backup, indent=6)
        return False
    after = ctx.refresh()
    got = after["properties"]["dataFlows"]
    same = json.dumps(got, sort_keys=True) == json.dumps(res["flows"], sort_keys=True)
    ok("Azure accepted the rule: %d dataflows, state %s" % (len(got), after["properties"].get("provisioningState")))
    (ok if same else warn)("Read back %s the plan" % ("matches" if same else "differs from"))
    ctx.applied_at = stamp
    ctx.base_file = res["base_file"] or backup
    ctx.delta = None                    # done: a later plan in this run starts from the rule as it is now
    ctx.save_state()
    routes = lanes_in(got)
    ctx.readers_left = []
    if routes:
        h2("Abstract's health rules, parser and workbooks")
        ctx.readers_left = update_readers(ctx, routes, "readers-backup-%s" % stamp)
        if ctx.readers_left:
            warn("The routes are applied, with a part left (exit %d)." % left_code())
            readers_left_note(ctx, ctx.readers_left)
    when = datetime.datetime.strptime(stamp, "%Y%m%dT%H%M%SZ") + datetime.timedelta(minutes=VERIFY_FROM + VERIFY_SETTLE)
    # Started by abstract-sentinel (PowerShell), the hint names its command; run on its own, this script's.
    how = ("abstract-sentinel inplace rollback %s --rule '%s'" if os.environ.get("ABSTRACT_SENTINEL_CLI")
           else "python3 " + os.path.basename(sys.argv[0]) + " --rule '%s' rollback %s")
    args = (backup, ctx.rule_id) if os.environ.get("ABSTRACT_SENTINEL_CLI") else (ctx.rule_id, backup)
    # With no route of this tool left there is nothing for Verify to prove (after --routes none, say).
    info("%sRoll back any time from the menu (step 8) or with: %s"
         % ("Run Verify after %s UTC. " % when.strftime("%H:%M") if routes else "", how % args))
    return True


def csl_split(csl, want):
    # Returns the CEF row count and the vendor text of rows a firewall route wrote. The cef route alone fills
    # DeviceVersion (from the CEF header), so a Fortinet or Palo Alto row with it came in as CEF, not through that
    # vendor's firewall route. Rows of any other vendor came through the cef route.
    def fw(r):
        return any(w in ("%s %s" % (r["DeviceVendor"], r["DeviceProduct"])).lower() for w in want.values())
    cef = sum(int(r.get("cefv") or 0) if fw(r) else int(r["rows"]) for r in (csl or []))
    seen = " ".join(("%s %s" % (r["DeviceVendor"], r["DeviceProduct"])).lower() for r in (csl or [])
                    if fw(r) and int(r["rows"]) > int(r.get("cefv") or 0))
    return cef, seen


def squash(x):
    return re.sub(r"[^a-z0-9]", "", str(x or "").lower())


def catalog_rows(csl, lid):
    """CommonSecurityLog rows (from Verify's per-vendor count) a catalog route wrote: DeviceVendor names its vendor
    (Fortinet for fortinet, F5 for f5 networks), and a row that came in as CEF (DeviceVersion set) is the cef route's."""
    vs = [squash(v) for v in route_match(lid)[0]]
    return [r for r in csl or [] if int(r.get("rows") or 0) > int(r.get("cefv") or 0)
            and squash(r.get("DeviceVendor")) and any(v.startswith(squash(r.get("DeviceVendor"))) or
                                                     squash(r.get("DeviceVendor")).startswith(v) for v in vs)]


def route_tags(lid):
    """The syslog tags a catalog route takes (its match in the catalog), or []. The route writes the tag it matched as
    the row's ProcessName, so a row carrying one of them in the route's table is a row this route wrote."""
    m = (data_entries().get(lid) or {}).get("match")
    return [str(x) for x in (m.get("syslogTags") or [])] if isinstance(m, dict) else []


# The tags sit in the route's selection as one alternation between these two pieces of its regex.
TAGS_BEFORE = r"(?:[^\s\[\]]*[^\s\[\]:]\s+)?(?:"
TAGS_AFTER = r")(?:\[\d+\])?(?::|\s)'"


def tag_pattern(lid):
    """The process names a catalog route writes, as a pattern: the alternation of tags in the route's own selection
    (which lets a suffix follow CISE and no other tag), checked against the tags the catalog lists. When the selection
    cannot be read that way, the listed tags as they are, with no suffix."""
    tags = route_tags(lid)
    if not tags:
        return None
    k = (data_entries().get(lid) or {}).get("selectKql") or ""
    a = k.find(TAGS_BEFORE)
    b = k.find(TAGS_AFTER, a) if a >= 0 else -1
    if a >= 0 and b > a:
        try:
            rx = re.compile("(?i)(?:%s)" % k[a + len(TAGS_BEFORE):b])
            if all(rx.fullmatch(t) for t in tags):
                return rx
        except re.error:
            pass
    return re.compile("(?i)(?:%s)" % "|".join(re.escape(t) for t in tags))


def route_takes(lid, process):
    """True when a ProcessName is one this catalog route writes."""
    rx = tag_pattern(lid)
    return bool(rx and process and rx.fullmatch(str(process)))


def catalog_table_rows(ctx, lid, since):
    """(arrived, why) for a catalog route that writes a table other than CommonSecurityLog. arrived is True when rows of
    this route are in its table since the change, False when no row from Abstract is there, and None when that cannot
    be told, with why: the query failed, or another dataflow writes Abstract rows to the same table and none of the
    rows there can be told to be this route's."""
    t, out = LANES[lid]["table"], LANES[lid]["out"]
    others = [f for f in ctx.live["properties"]["dataFlows"] if f.get("outputStream") == out and is_ours(f)
              and lid not in (data_routes_of(f) or set())]
    tags = route_tags(lid) if out == SYSLOG else []
    if tags:
        # Its own rows are told apart by the process name the route writes, whatever else writes the table.
        rows, err = ctx.la("%s | where ingestion_time() > datetime(%s) and CollectorHostName == 'Abstract' "
                           "| summarize n = count() by ProcessName" % (t, since), "P3D")
        if err or rows is None:
            return None, "%s could not be read (%s)" % (t, err or "no answer")
        mine = {}
        for r in rows:
            if route_takes(lid, r.get("ProcessName")):
                mine[str(r["ProcessName"])] = mine.get(str(r["ProcessName"]), 0) + int(r.get("n") or 0)
        total = sum(int(r.get("n") or 0) for r in rows)
        if mine:
            return True, "%s rows in %s with a process name this route takes (%s)" % (
                num(sum(mine.values())), t, ", ".join("%s %s" % (k, num(v)) for k, v in sorted(mine.items(), key=lambda x: (-x[1], x[0]))))
        if not total:
            return False, None
        if others:
            return None, ("%s rows from Abstract reached %s and none carries a process name this route takes; another "
                          "dataflow writes Abstract rows there too, so they cannot be told to be this route's" % (num(total), t))
        return True, "%s rows in %s" % (num(total), t)
    rows, err = ctx.la("%s | where ingestion_time() > datetime(%s) and CollectorHostName == 'Abstract' | count" % (t, since), "P3D")
    if err or not rows:
        return None, "%s could not be read (%s)" % (t, err or "no answer")
    n = int(rows[0].get("Count") or 0)
    if n and others:
        return None, ("%s rows from Abstract reached %s, and another dataflow writes Abstract rows there too, so they "
                      "cannot be told to be this route's" % (num(n), t))
    return bool(n), ("%s rows in %s" % (num(n), t) if n else None)


def left_names(lid, names):
    """(vendor, product) pairs whose rows Verify looks for in the other tables: the routes built in code from names,
    a catalog route from its match (its vendors, with the product when there is one per vendor)."""
    if lid in names:
        return [names[lid]]
    vs, ps = route_match(lid)
    return [(v, ps[0] if len(vs) == 1 and len(ps) == 1 else "") for v in vs]


# Verify counts rows ingested from VERIFY_FROM minutes after Apply, and judges once VERIFY_SETTLE more have passed. Measured
# in the lab re-run of 21 December 2026: a send 9.6 minutes after a save of the rule was still routed by an older version
# of it, and sends 10.4 and 12.1 minutes after a save by the new one. Counting from 10 minutes left seconds of margin, so
# rows the older rule routed just before the change took effect could be read as moved sources still reaching the old
# tables (inferred, not produced): 15 minutes leaves five.
VERIFY_FROM = 15
VERIFY_SETTLE = 5


def step_verify(ctx, since=None):
    h1("6  Verify")
    ctx.refresh()
    if getattr(ctx, "ws_blocked", None):
        explain(ctx, ctx.ws_blocked, cid="workspace-read", what="Verify queries the workspace, which could not be read")
        info("Not checked: rows arriving for each route. Someone who can query the workspace runs Verify, or the "
             "queries in Logs.", indent=6)
        return 1
    have = lanes_in(ctx.live["properties"]["dataFlows"])
    if not have:
        warn("This rule has none of this tool's routes. Run Apply, then Verify.")
        return 1
    if not since:
        if not ctx.applied_at:
            bad("No record of an Apply in this folder. Pass --since <UTC time to count from, at least 15 minutes after the "
                "change>, e.g. 2026-12-15T14:15:00Z. Verify counts from exactly that time.")
            return 1
        t = datetime.datetime.strptime(ctx.applied_at, "%Y%m%dT%H%M%SZ") + datetime.timedelta(minutes=VERIFY_FROM)
        since = t.strftime("%Y-%m-%dT%H:%M:%SZ")
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    if datetime.datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ") > now - datetime.timedelta(minutes=VERIFY_SETTLE):
        warn("Counting from %s UTC is too recent to judge. Run Verify again after %s UTC." % (
            since, (datetime.datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ") + datetime.timedelta(minutes=VERIFY_SETTLE)).strftime("%H:%M")))
        return 2
    kv("Counting from", since + " UTC (rows ingested after this)")
    good = True
    h2("Rows each route wrote")
    csl, err = ctx.la("CommonSecurityLog | where ingestion_time() > datetime(%s) and CollectorHostName == 'Abstract' "
                      "| summarize rows = count(), src = countif(isnotempty(SourceIP)), dst = countif(isnotempty(DestinationIP)), "
                      "dport = countif(isnotnull(DestinationPort)), act = countif(isnotempty(DeviceAction)), "
                      "id = countif(isnotempty(DeviceEventClassID)), dev = countif(isnotempty(DeviceName) or isnotempty(Computer)), "
                      "cefv = countif(isnotempty(DeviceVersion)) "
                      "by DeviceVendor, DeviceProduct | order by rows desc" % since, "P3D")
    if err:
        bad(err)
        good = False
    want = {"fortigate": "fortinet", "asa": "asa", "palo-syslog": "palo alto", "ftd": "ftd", "sonicwall": "sonicwall"}
    cef_rows, seen = csl_split(csl, want)
    # Read before the rows are formatted for the table below.
    cat_seen, cat_ids = {}, set()
    for lid in have - set(want) - {"cef", "findings"}:
        if LANES[lid]["out"] == CSL:
            got = catalog_rows(csl if not err else [], lid)
            cat_seen[lid] = bool(got)
            cat_ids |= {id(r) for r in got}
    # csl_split counts every row of a vendor no built-in firewall route names as CEF; a catalog route's own rows of such
    # a vendor are not CEF. Rows of a vendor a built-in route names (Fortinet) were counted by DeviceVersion already.
    cef_rows -= sum(int(r["rows"]) - int(r.get("cefv") or 0) for r in (csl or []) if id(r) in cat_ids and not any(
        w in ("%s %s" % (r["DeviceVendor"], r["DeviceProduct"])).lower() for w in want.values()))
    if not err:
        for r in csl:
            for k in ("src", "dst", "dport", "act", "id", "dev"):
                r[k] = pct(r[k], r["rows"])
            r["rows"] = num(r["rows"])
        table(csl, ["DeviceVendor", "DeviceProduct", "rows", "src", "dst", "dport", "act", "id", "dev"],
              ["Vendor", "Product", "Rows", "Src IP", "Dst IP", "Dst port", "Action", "Event id", "Device"])
        info("Percentages are the share of rows with each column filled.")
    wrote = set()
    inconclusive = []                            # [(route, why)]: what Verify cannot judge, each with its reason
    fails = []                                   # why the result is NOT YET: what is wrong with where the rows landed
    if err:
        fails.append("CommonSecurityLog could not be read")
    for lid in sorted(have - {"cef", "findings"}):
        detail = None
        if lid in want:
            arrived = want[lid] in seen
        elif lid in cat_seen:
            # A catalog route into CommonSecurityLog: its rows carry its vendor (as DeviceVendor writes it).
            arrived = cat_seen[lid]
        else:
            arrived, detail = catalog_table_rows(ctx, lid, since)
            if arrived is None:
                warn("%s: not proven. %s." % (lid, detail[:1].upper() + detail[1:]))
                inconclusive.append((lid, detail))
                continue
        if arrived:
            wrote.add(lid)
            ok("%s: %s" % (lid, detail + " arriving" if detail else "rows arriving"))
        else:
            warn("%s: no rows yet. If Discover showed none of these events, this route has nothing to take." % lid)
            inconclusive.append((lid, "no rows yet"))        # not proven either way: exit 2 (6 from abstract-sentinel)
    if "cef" in have:
        if cef_rows:
            ok("cef: %s rows arriving" % num(cef_rows))
        else:
            warn("cef: no CEF rows in this window, so the cef route is not proven. If Discover shows CEF sources, wait "
                 "and run Verify again.")
            inconclusive.append(("cef", "no CEF rows in this window"))
    if "findings" in have:
        rows, err = ctx.la("ASimAlertEventLogs | where ingestion_time() > datetime(%s) | where EventVendor == 'Abstract Security' | count" % since, "P3D")
        if rows is not None:
            if rows[0]["Count"]:
                ok("findings: %s rows in ASimAlertEventLogs" % num(rows[0]["Count"]))
            else:
                info("findings: none in this window. Abstract sends a finding when one of its rules fires, so a "
                     "quiet window is not a failure; it is not counted in the result.")
    # What Microsoft's ASIM parsers return for the moved rows is a note for whoever runs ASIM content. It is not part of
    # the result: the result says where the rows landed, and waiting changes nothing about a parser's filter.
    notes = asim_continuity(ctx, have, since, wrote, added_routes(ctx.live))
    h2("Rows of those sources still reaching the other tables")
    names = {"fortigate": ("fortinet", "fortigate"), "asa": ("cisco", "asa"), "palo-syslog": ("paloaltonetworks", ""),
             "ftd": ("cisco", "firepower"), "sonicwall": ("sonicwall", "")}
    conds = []
    forti_traffic = any(FORTI_TRAFFIC in (f.get("transformKql") or "") for f in ctx.live["properties"]["dataFlows"])
    if forti_traffic and "fortigate" in have:
        info("The fortigate route takes traffic events. Its other FortiGate events (UTM, system, VPN, user and "
             "dns-action traffic) stay where they went before by design, so FortiGate traffic alone is counted here.")
        # Traffic rows still reaching ASimNetworkSessionLogs, or AbstractEventLogs_CL with a raw type of traffic.
        conds.append("(V =~ 'fortinet' and P =~ 'fortigate' and A != 'dns' "
                     "and (Ty == 'traffic' or SrcTable == 'ASimNetworkSessionLogs'))")
    left_pairs = [vp for lid in have - {"cef", "findings"} - ({"fortigate"} if forti_traffic else set())
                  for vp in left_names(lid, names)]
    for v, p in left_pairs:
        conds.append("(V =~ '%s'%s)" % (v.replace("'", ""), " and P =~ '%s'" % p.replace("'", "") if p else ""))
    if "cef" in have:
        # CEF events still in the Abstract table (it keeps the raw line; ASIM tables do not, so they are not read here).
        cv = [x.strip().replace("'", "") for x in (ctx.cef_vendors or "all").split(",") if x.strip()]
        conds.append("(tostring(_e.original) startswith 'CEF:'%s)" % (
            "" if (ctx.cef_vendors or "all").lower() == "all" else " and V in~ (%s)" % ", ".join("'%s'" % x for x in cv)))
    if conds:
        q = (LANDING_Q.replace("TimeGenerated > ago(1d)", "ingestion_time() > datetime(%s)" % since)
             .replace("| summarize n = count() by SrcTable, V, P",
                      "| extend A = tolower(coalesce(tostring(column_ifexists('action', '')), "
                      "tostring(column_ifexists('EventOriginalType', ''))))\n"
                      "| extend _e = column_ifexists('event', dynamic(null))\n"
                      "| extend Ty = extract('[ ]type=[^A-Za-z0-9]*([A-Za-z0-9_-]+)', 1, tostring(_e.original))\n"
                      "| where " + " or ".join(conds) + "\n"
                      "| summarize n = count() by SrcTable, V, P")
             % ", ".join(READ_TABLES))
        left, err = ctx.la(q, "P3D")
        ctl, cerr = ctx.la("union withsource = SrcTable isfuzzy=true %s | where ingestion_time() > datetime(%s) "
                           "| summarize n = count() by SrcTable" % (", ".join(READ_TABLES), since), "P3D")
        lake, lake_err = ctx.lake_counts("TimeGenerated > datetime(%s)" % since)
        for e in lake_err:
            warn("Lake not checked (Auxiliary tables answer /search, not /query): " + e)
        if lake and not (err or cerr):
            cond_py = left_pairs
            for r in lake:
                v, pr = str(r["V"]).lower(), str(r["P"]).lower()
                if any(v == cv and (not cp or pr == cp) for cv, cp in cond_py):
                    left.append({"SrcTable": r["SrcTable"], "V": r["V"], "P": r["P"], "n": r["n"]})
                ctl.append({"SrcTable": r["SrcTable"], "n": r["n"]})
        if ctx.lake_tables():
            info("%s read through /search, by event time." % ", ".join(ctx.lake_tables()))
        if err or cerr:
            bad(err or cerr)
            good = False
            fails.append("the other tables could not be read")
        else:
            table([dict(r, n=num(r["n"])) for r in left], ["SrcTable", "V", "P", "n"], ["Table", "Vendor", "Product", "Rows"])
            total = sum(int(r["n"]) for r in ctl)
            kv("Control", "%s rows of any source reached those tables in the same window" % num(total))
            if not left and total == 0:
                warn("With the control at zero this window proves nothing. Wait and run Verify again.")
                good = False
                fails.append("no row of any source reached the other tables in this window, so it proves nothing yet")
            elif left:
                warn("Rows above are events older than two days, or events in a format the route does not take "
                     "(check the CEF and raw-line columns in Discover).")
                good = False
                fails.append("rows of the moved sources still reach the other tables")
            else:
                ok("None, while %s other rows arrived: each event is stored once" % num(total))
    h2("DCRLogErrors for this rule")
    by, err = dcr_errors(ctx, [ctx.rule_id], "datetime(%s)" % since, "P3D")
    rows = by.get(ctx.rule_id.lower()) or []
    if err:
        warn(err)
    else:
        level, text = dcr_errors_verdict(rows, rule_error_logging(ctx.rule_id, ctx.ws_path))
        if rows:
            table(rows, ["Operation", "n", "sample"])
            good = False
            fails.append("DCRLogErrors has rows for this rule")
        {"ok": ok, "warn": warn, "bad": bad}[level](text)
        if level == "warn":
            info(error_logging_fix(ctx.rule_id, ctx.ws_path, rule_diag_settings(ctx.rule_id)))
    print()
    noted = ("  with %d note%s above on Microsoft's ASIM parsers (%s); they do not change where the rows landed"
             % (len(notes), "" if len(notes) == 1 else "s", ", ".join(notes)) if notes else "")
    if good and inconclusive:
        # What Verify cannot judge, each route with its reason. Every other route is proven and nothing is stored twice.
        print("  " + ("\033[48;2;245;198;30m\033[1m INCONCLUSIVE \033[0m" if COLOR else "Result: INCONCLUSIVE")
              + "  not proven: " + "; ".join("%s (%s)" % x for x in inconclusive) + noted.replace("  with", "; with", 1))
        return 2
    if good:
        print("  " + ("\033[48;2;1;150;100m\033[1m PASS \033[0m" if COLOR else "Result: PASS") + noted)
    else:
        print("  " + ("\033[48;2;194;0;76m\033[1m NOT YET \033[0m" if COLOR else "Result: NOT YET") + "  "
              + ("; ".join(fails) or "see the lines marked above"))
    return 0 if good else 1


# ---------------------------------------------------------------- analytics rules
def templates(ctx):
    base = ctx.ws_path + "/providers/Microsoft.SecurityInsights"
    out = []
    try:
        for t in get_all(base + "/alertRuleTemplates", SI_API):
            p = t.get("properties", {})
            dt = " ".join(" ".join(x.get("dataTypes", [])) for x in p.get("requiredDataConnectors", []) or [])
            out.append({"id": t["id"], "name": t["name"], "kind": t.get("kind"), "src": "gallery",
                        "display": p.get("displayName", ""), "severity": p.get("severity", ""),
                        "text": "%s %s %s" % (p.get("query", ""), dt, p.get("displayName", "")), "props": p})
    except AzError as e:
        warn("Could not read rule templates: " + last_line(e))
    try:
        for t in get_all(base + "/contentTemplates?%24filter=(properties%2FcontentKind%20eq%20'AnalyticsRule')", SI_API):
            p = t.get("properties", {})
            out.append({"id": t["id"], "name": p.get("contentId", t["name"]), "kind": "content", "src": "solution",
                        "display": p.get("displayName", ""), "severity": "",
                        "text": "%s %s" % (p.get("displayName", ""), json.dumps(p.get("source", {}))), "props": None,
                        "solution": p.get("source", {}).get("name", "")})
    except AzError:
        pass
    return out


SOLUTION_HINT = {"fortigate": "fortinet", "asa": "cisco asa", "ftd": "cisco asa", "palo-syslog": "palo alto",
                 "sonicwall": "sonicwall", "cef": "", "findings": "abstract"}


# What Microsoft's unifying ASIM parser returns for each lane's rows in CommonSecurityLog (EventVendor, EventProduct or "").
# Measured in the lab re-run of 21 December 2026 (send A): the fortigate route's rows came back as Fortinet / FortiGate and
# the palo-syslog route's as Palo Alto / PanOS; the cef route's Palo Alto rows came back as Palo Alto / Cortex Data Lake,
# which is why palo-syslog names its product. ftd and asa are read from the parsers' source, not measured.
ASIM_EXPECT = {"fortigate": ("Fortinet", ""), "palo-syslog": ("Palo Alto", "PanOS"), "ftd": ("Cisco", "FTD"),
               "asa": ("Cisco", "ASA")}


# What Microsoft's ASIM network-session parsers keep of a route's rows in CommonSecurityLog, read from their source on
# 2026-12-21 (Azure-Sentinel, Parsers/ASimNetworkSession/Parsers: vimNetworkSessionFortinetFortiGate 0.6.3,
# vimNetworkSessionCiscoASA 1.1.0). The template's own FortiGate dataflow fills neither column the FortiGate parser
# asks about, which is why the lab's Verify got none of its rows back; this tool's fortigate route fills the first.
ASIM_KEEPS = {
    "fortigate": "Microsoft's FortiGate parser keeps a row when DeviceEventCategory has traffic or AdditionalExtensions has cat=traffic",
    "asa": "Microsoft's Cisco ASA parser keeps the rows of 27 message ids (DeviceEventClassID) and no others",
}


def asim_reason(lid, flows):
    """Why Microsoft's parser may return none of a route's rows, from what its dataflow on the rule writes."""
    keeps = ASIM_KEEPS.get(lid)
    if not keeps:
        return ""
    if lid == "fortigate":
        mine = [f.get("transformKql") or "" for f in flows if "fortigate" in lanes_in([f])]
        if mine and not any("DeviceEventCategory" in k or "AdditionalExtensions" in k for k in mine):
            return (" %s. This route's dataflow fills neither column, so the parser drops its rows: it is the template's "
                    "dataflow, and this tool's own fortigate route fills DeviceEventCategory with the FortiGate log "
                    "type." % keeps)
        return " %s, so its rows are returned for traffic events and no others." % keeps
    return " %s." % keeps


def asim_continuity(ctx, have, since, wrote=None, added=None):
    """Whether Microsoft's ASIM network-session parser returns the rows the routes wrote. Returns the routes it returns
    none for: notes, each said with whether this tool added the route or it was in the rule already (the template's).
    added: the routes this tool added, or None when that is not known."""
    h2("Microsoft's ASIM parsers on the moved rows")
    # The parsers project columns away, so ingestion_time() is lost for some vendors; filter on the event time.
    # Bounded to 15 minutes: on a busy workspace an open window pushes a day of rows through the parser.
    # Type names the table a row was read from (it survives the parsers: measured in the lab re-run), so a vendor's rows
    # that stayed in an ASIM table are not counted as the route's.
    q = ("_Im_NetworkSession(starttime=datetime(%s), endtime=datetime(%s) + 15m) "
         "| summarize n = count() by EventVendor, EventProduct, SrcTable = tostring(column_ifexists('Type', ''))"
         % (since, since))
    rows, err = ctx.la(q, "P3D")
    if err:
        warn("Could not run _Im_NetworkSession (%s). Run it in Logs to check that ASIM rules still see these sources."
             % err.splitlines()[0][:120])
        return []
    got = {}
    for r in rows:
        if str(r.get("SrcTable") or "") in ("", "CommonSecurityLog"):     # an empty Type: the table is not known
            k = (str(r["EventVendor"]), str(r["EventProduct"]))
            got[k] = got.get(k, 0) + int(r["n"])
    missing = []
    for lid in sorted(have & set(ASIM_EXPECT)):
        if wrote is not None and lid not in wrote:
            info("%s: the route wrote no rows in this window, so there is nothing for the parser to read." % lid)
            continue
        v, p = ASIM_EXPECT[lid]
        n = sum(c for (gv, gp), c in got.items() if gv == v and (not p or gp == p))
        if n:
            ok("%s: _Im_NetworkSession returns %s rows, so ASIM network-session rules still see this source" % (lid, num(n)))
        else:
            why = asim_reason(lid, ctx.live["properties"]["dataFlows"])
            if added is not None and lid not in added:
                warn("%s: the route wrote rows and _Im_NetworkSession returns none of them. This route was in the rule "
                     "before this tool changed it (the template's, or an earlier change), so this is how the rule "
                     "already was, not an effect of this change.%s A note: it is not part of the result." % (lid, why))
            else:
                warn("%s: the route wrote rows but _Im_NetworkSession returns none, so ASIM network-session rules no "
                     "longer see this source; check the vendor parser's filter before leaving the route on.%s A note: "
                     "it is not part of the result, which says where the rows landed." % (lid, why))
            missing.append(lid)
    if "sonicwall" in have:
        info("sonicwall: Microsoft's SonicWall ASIM parser reads rows with gcat (CEF format) and no others, so none is expected.")
    if "fortigate" in have and not any(FORTI_TRAFFIC in (f.get("transformKql") or "") for f in ctx.live["properties"]["dataFlows"]):
        info("fortigate takes every FortiGate event. UTM, system, VPN, user (FSSO) and dns-action rows are read "
             "by no Microsoft ASIM parser from CommonSecurityLog; switch the route to traffic to keep the "
             "system, VPN, user and dns-action events in the ASIM audit and network session tables.")
    info("Palo Alto counts TRAFFIC rows and FTD the 4300xx connection events: those are what Microsoft's "
         "parsers read.")
    return missing


def step_rules(ctx, enable=False, yes=False):
    h1("7  Analytics rules for every source")
    ctx.refresh()
    sel = ctx.selected or []
    print(c("    Reading rule templates and active rules from the workspace…", "grey"))
    tpl = templates(ctx)
    try:
        active = get_all(ctx.ws_path + "/providers/Microsoft.SecurityInsights/alertRules", SI_API)
    except AzError as e:
        warn("Could not read active rules: " + last_line(e))
        active = []
    used = {a.get("properties", {}).get("alertRuleTemplateName") for a in active}
    kv("Templates", "%d in the workspace (gallery and installed solutions); %d active rules" % (len(tpl), len(active)))
    deprecated = sum(1 for t in tpl if "[deprecated]" in t["display"].lower())
    tpl = [t for t in tpl if "[deprecated]" not in t["display"].lower()]
    if deprecated:
        info("%d deprecated templates are left out." % deprecated)
    picks = []
    for lid in sel:
        L = LANES[lid]
        h2("%s → %s" % (lid, L["table"]))
        info("From Microsoft's content: " + L["ms"], 4)
        if lid == "cef":
            info("CEF rows carry their own vendor, so the rules are those of each vendor's route and solution.", 4)
            continue
        terms = [t.lower() for t in L["terms"]]
        hint = SOLUTION_HINT.get(lid, "")
        hits = []
        for t in tpl:
            text = t["text"].lower()
            if t["src"] == "gallery":
                hit = L["table"].lower() in text and any(x in text for x in terms if x.lower() != L["table"].lower())
            else:
                hit = bool(hint) and hint in (t.get("solution") or "").lower()
            if hit:
                hits.append(t)
        if not hits:
            warn("No template for this route in the workspace. Install the Microsoft solution from Content hub to get "
                 "its rules, then run this step again.")
            for l in solution_help():
                info(l, indent=6)
            continue
        rows = []
        for t in hits:
            state = "active" if t["name"] in used else "available"
            rows.append({"#": len(picks) + 1, "rule": t["display"], "sev": t["severity"], "from": t["src"], "state": state})
            picks.append((lid, t, state))
        table(rows, ["#", "rule", "sev", "from", "state"], ["#", "Rule", "Severity", "From", "State"],
              colors={"state": lambda r: "teal" if r["state"] == "active" else "amber"})
    rules_for_staying(ctx, sel, tpl, used, picks)
    if not picks:
        return
    can = [p for p in picks if p[2] == "available" and p[1]["src"] == "gallery"]
    if not can:
        info("Every matching gallery rule is active already. Solution rules are created from Content hub.")
        return
    if not enable and sys.stdin.isatty():
        v = ask("Numbers of rules to create from their template (e.g. 1,4,7; routes; all; Enter for none)")
    elif enable:
        v = "lanes"
    else:
        return
    if not v:
        return
    chosen = can if v == "all" else [p for p in can if p[0] in LANES] if v == "lanes" else [picks[int(x) - 1] for x in re.findall(r"\d+", v)
                                     if 1 <= int(x) <= len(picks) and picks[int(x) - 1] in can]
    if not chosen:
        return
    if check_before(ctx, [("gallery-rule", ("read", "write"), False)])["no"]:
        return stopped()
    on = ask("Create them enabled or disabled?", "disabled").lower().startswith("e") if not yes else False
    if not yes and not confirm("Create %d analytics rule(s) in %s (%s)?" % (len(chosen), ctx.ws_name,
                                                                              "enabled" if on else "disabled")):
        return
    fails, refused = 0, {}
    for lid, t, _ in chosen:
        try:
            create_rule(ctx, t, on)
            ok("Created (%s): %s" % ("enabled" if on else "disabled", t["display"]))
        except AzError as e:
            fails += 1
            if refusal(e) is None:
                bad("%s: %s" % (t["display"], last_line(e)))
            else:
                warn("%s: Azure refused the change" % t["display"])
                refused.setdefault("gallery-rule", (e, "put", ""))
    explain_once(ctx, refused)
    return 1 if fails else 0


def solution_help():
    """Why this tool installs no Microsoft Content hub solution, and where it is installed: from the permissions file."""
    e = change_entry("microsoft-solution") or {}
    return [x for x in [e.get("without"), "Microsoft: " + e["learn"] if e.get("learn") else "",
                        "Steps in the portal: " + by_hand_url(e) if by_hand_url(e) else "",
                        "Needs: %s on %s." % (e.get("role"), (PERMS.get("scopes") or {}).get(e.get("scope"), "")) if e.get("role") else ""] if x]


# Words that show a template reads an ASIM table: the table itself, or the ASIM functions that union it in.
ASIM_READERS = {
    "ASimNetworkSessionLogs": ["asimnetworksessionlogs", "_im_networksession", "imnetworksession", "_asim_networksession"],
    "ASimAuditEventLogs": ["asimauditeventlogs", "_im_auditevent", "imauditevent", "_asim_auditevent"],
    "ASimWebSessionLogs": ["asimwebsessionlogs", "_im_websession", "imwebsession", "_asim_websession"],
    "ASimAuthenticationEventLogs": ["asimauthenticationeventlogs", "_im_authentication", "imauthentication",
                                    "_asim_authentication"],
    "ASimDnsActivityLogs": ["asimdnsactivitylogs", "_im_dns", "imdns", "_asim_dns"],
    "ASimFileEventLogs": ["asimfileeventlogs", "_im_fileevent", "imfileevent", "_asim_fileevent"],
    "ASimProcessEventLogs": ["asimprocesseventlogs", "_im_processevent", "improcess", "_asim_processevent"],
    "ASimRegistryEventLogs": ["asimregistryeventlogs", "_im_registryevent", "imregistry", "_asim_registryevent"],
    "ASimDhcpEventLogs": ["asimdhcpeventlogs", "_im_dhcpevent", "imdhcp", "_asim_dhcpevent"],
    "ASimUserManagementActivityLogs": ["asimusermanagementactivitylogs", "_im_usermanagement", "imusermanagement",
                                       "_asim_usermanagement"],
}
# Sources whose Microsoft rules read a native table only Microsoft's own connector can fill.
NATIVE_RULE_TABLES = [
    (("microsoft", "office 365"), ["officeactivity"], "Microsoft 365 connector"),
    (("microsoft", "graph api"), ["signinlogs", "auditlogs"], "Microsoft Entra ID connector"),
]


def rules_for_staying(ctx, sel, tpl, used, picks):
    """Rules for every source no selected route takes: the ASIM rules that read the tables it lands in today."""
    h2("Sources that stay where they are")
    if ctx.discovery is None:
        info("Discover has not run in this session; running it now to see where each source lands.", 4)
        step_discover(ctx)
        if ctx.discovery is None:
            return
    staying = [d for d in ctx.discovery if not set(d["lanes"]) & set(sel)]
    if not staying:
        info("Every source Discover found is taken by a selected route.", 4)
        return
    gallery = [t for t in tpl if t["src"] == "gallery"]
    by_table = {}
    for d in staying:
        for tname, n in d["where"].items():
            if tname in ASIM_READERS:
                by_table.setdefault(tname, []).append((d, n))
    for tname in sorted(by_table, key=lambda x: -sum(n for _, n in by_table[x])):
        feeds = sorted(by_table[tname], key=lambda x: -x[1])
        h2("%s, fed by %s" % (tname, ", ".join("%s %s %s" % (d["vendor"], d["product"], num(n)) for d, n in feeds)))
        words = ASIM_READERS[tname]
        hits = [t for t in gallery if any(w in t["text"].lower() for w in words)]
        if not hits:
            warn("No rule template in the workspace reads %s or its ASIM functions." % tname)
            continue
        rows = []
        for t in sorted(hits, key=lambda t: t["display"]):
            state = "active" if t["name"] in used else "available"
            rows.append({"#": len(picks) + 1, "rule": t["display"], "sev": t["severity"], "from": t["src"], "state": state})
            picks.append((tname, t, state))
        table(rows, ["#", "rule", "sev", "from", "state"], ["#", "Rule", "Severity", "From", "State"],
              colors={"state": lambda r: "teal" if r["state"] == "active" else "amber"})
        info("ASIM rules read every source in the table through Microsoft's ASIM functions, Abstract's rows included.", 4)
    for d in staying:
        v, pr = str(d["vendor"]).lower(), str(d["product"]).lower()
        native = next((x for x in NATIVE_RULE_TABLES if x[0][0] == v and x[0][1] == pr), None)
        if native:
            n = sum(1 for t in gallery if any(w in t["text"].lower() for w in native[1]))
            kv("%s %s" % (d["vendor"], d["product"]),
               "%d rule templates read %s, which the %s alone fills. They are not created here."
               % (n, " / ".join(native[1]), native[2]))
        elif not any(tn in ASIM_READERS for tn in d["where"]):
            kv("%s %s" % (d["vendor"], d["product"]), d.get("stays") or stay_reason(d["vendor"], d["product"]))


def create_rule(ctx, t, enabled):
    """Create one analytics rule from a gallery template, the way the portal's Create rule does."""
    p = t["props"]
    props = {k: p[k] for k in ("displayName", "description", "severity", "query", "queryFrequency", "queryPeriod",
                               "triggerOperator", "triggerThreshold", "tactics", "techniques", "entityMappings",
                               "customDetails", "eventGroupingSettings", "alertDetailsOverride") if p.get(k) is not None}
    props.update({"enabled": enabled, "alertRuleTemplateName": t["name"], "templateVersion": p.get("version"),
                  "suppressionDuration": "PT5H", "suppressionEnabled": False})
    if t["kind"] == "NRT":
        for k in ("queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold", "suppressionDuration"):
            props.pop(k, None)
    rid = "%s/providers/Microsoft.SecurityInsights/alertRules/%s" % (ctx.ws_path, uuid.uuid4())
    rest("put", mgmt(rid, SI_API), {"kind": t["kind"], "properties": props})
    return rid


def step_rollback(ctx, path=None, yes=False):
    h1("8  Roll back")
    ctx.refresh()
    bs = backups(ctx)
    if not path:
        if not bs:
            warn("No backup of this rule in this folder.")
            return 1
        rows = [{"#": i + 1, "saved": re.sub(r".*-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z\.json$", r"\1-\2-\3 \4:\5:\6 UTC",
                                             os.path.basename(p)), "flows": len(d["properties"]["dataFlows"]),
                 "lanes": ", ".join(sorted(lanes_in(d["properties"]["dataFlows"]))) or "none"} for i, (p, d) in enumerate(bs)]
        table(rows, ["#", "saved", "flows", "lanes"], ["#", "Saved", "Dataflows", "Routes"])
        v = ask("Backup number (number 1 is the rule before any change)", "1")
        if not (v.isdigit() and 1 <= int(v) <= len(bs)):
            return 1
        path = bs[int(v) - 1][0]
    saved = json.load(open(path))
    if ctx.live["properties"].get("immutableId") != saved["properties"].get("immutableId"):
        bad("That backup is for a different rule. Nothing changed.")
        return 1
    body = put_body(saved, saved["properties"]["dataFlows"])
    # The backup's own body is what is written, so the linked rights are asked about where it links.
    if check_before(ctx, [("routes", ("read", "write"), False)], links=links_of(body))["no"]:
        return stopped("The rule is as it was: nothing was sent to Azure.")
    if not yes and not confirm("Put %s back on %s?" % (os.path.basename(path), ctx.live["name"]), typed=ctx.live["name"]):
        warn("Nothing changed.")
        return 5                                   # declined: a stop, as a declined Apply
    tags = dict(ctx.live.get("tags") or {})
    tags.pop(OWN_TAG, None)
    if (saved.get("tags") or {}).get(OWN_TAG):
        tags[OWN_TAG] = saved["tags"][OWN_TAG]
    if tags:
        body["tags"] = tags
    else:
        body.pop("tags", None)
    try:
        put_rule(ctx, body)
    except AzError as e:
        if precondition_failed(e):
            bad(STALE_RULE.replace("planned", "chose the backup").replace("plan again", "run Roll back again"))
            return 2
        bad("Azure refused the change; the rule is as it was." if answered_no(e) else
            "The save did not complete, and this error does not say whether Azure took it. Read the rule again "
            "(connect) before anything else.")
        explain(ctx, e, cid="routes")
        return 1
    after = ctx.refresh()
    same = json.dumps(after["properties"]["dataFlows"], sort_keys=True) == json.dumps(saved["properties"]["dataFlows"], sort_keys=True)
    (ok if same else bad)("Rolled back: %d dataflows, identical to the backup: %s" % (len(after["properties"]["dataFlows"]),
                                                                                     "yes" if same else "NO"))
    if same:
        info("Roll back restores the rule and nothing else. Abstract's analytics rules, saved searches, parser and "
             "workbooks keep the route lists an Apply gave them; that is harmless: they read a table for a route that "
             "no longer writes there, and find no rows from it.")
        ctx.applied_at = None
        ctx.selected = starting_lanes(lanes_in(after["properties"]["dataFlows"]))
        ctx.save_state()
    return 0 if same else 1


def step_report(ctx):
    h1("9  Report")
    ctx.refresh()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = "abstract-sentinel-router-report-%s.md" % stamp
    L = ["# Abstract Sentinel in-place report", "",
         "- Rule: `%s`" % ctx.rule_id, "- Workspace: %s (%s)" % (ctx.ws_name, ctx.cid),
         "- Generated: %s UTC by abstract_sentinel_router.py %s" % (stamp, VERSION),
         "- Dataflows now: %d of %d" % (len(ctx.live["properties"]["dataFlows"]), MAX_FLOWS),
         "- Routes in the rule: %s" % (", ".join(sorted(lanes_in(ctx.live["properties"]["dataFlows"]))) or "none"),
         "- Routes selected: %s" % ", ".join(ctx.selected or []),
         "- FortiGate route scope: %s" % FORTI_SCOPE_TEXT[ctx.forti_scope],
         "- Last apply: %s" % (ctx.applied_at or "none recorded here"), ""]
    if ctx.discovery:
        L += ["## Sources (last 24 hours)", "", "| Vendor | Product | Events | CEF | Raw line | Route | Why it stays |",
              "|---|---|---|---|---|---|---|"]
        for d in ctx.discovery:
            L.append("| %s | %s | %s | %s | %s | %s | %s |" % (d["vendor"], d["product"], num(total_of(d)),
                     "?" if d["cef"] is None else pct(d["cef"], d["events"]),
                     "?" if d["raw"] is None else pct(d["raw"], d["events"]), ", ".join(d["lanes"]) or "stays",
                     d["stays"].replace("|", "/")))
        L.append("")
    L += ["## Routes", ""]
    for lid in ORDER:
        x = LANES[lid]
        L += ["### %s: %s" % (lid, x["title"]), "", "- Writes to: %s" % x["table"],
              "- Selected: %s" % ("yes" if lid in (ctx.selected or []) else "no"),
              "- Status: %s" % x["status"], "- What it does: %s" % x["what"], "- Microsoft content: %s" % x["ms"]]
        if x.get("caution"):
            L.append("- Caution: %s" % x["caution"])
        L.append("")
    open(path, "w").write("\n".join(L) + "\n")
    ok("Wrote " + path)


# ======================================================================= assess (read-only, everything)
# What each change needs, checked against the signed-in user's effective permissions at the scope it happens.
# Microsoft.Authorization/permissions returns the role actions that apply at a scope (deny assignments are not in it).
OP_WORDS = {"read": "read", "write": "change", "delete": "remove"}


def needs_table():
    """[(key, what, actions, scope)] for every change and operation the in-place tool can make, and the reads every
    command needs, straight from the permissions file. The right to run a template deployment is listed too, so Assess
    can say why this tool works where the template cannot run."""
    out = []
    for e in change_entries():
        if e.get("side") not in ("inplace", "read") and e.get("id") != "template-deployment":
            continue
        for op in ("read", "write", "delete"):
            if op == "read" and e.get("side") == "inplace" and e.get("id") != "routes":
                continue
            if e.get(op):
                # The operation leads, so two rows of one change (read and change, change and remove) still differ when
                # the table cuts a long label short. A row that is itself a read keeps its own words.
                label = e.get("label", e["id"])
                what = label if e.get("side") == "read" else "%s: %s" % (OP_WORDS[op].capitalize(), label)
                out.append(("%s.%s" % (e["id"], op), what, list(e[op]), e.get("scope") or "workspace"))
        # A right the change also needs on a resource it links to is a row of its own, at that resource's scope.
        for n, l in enumerate(linked_of(e, ("read", "write", "delete"))):
            out.append((linked_key(e, n), l.get("label") or "%s: linked right" % e.get("label", e["id"]),
                        list(l.get("actions") or []), l.get("scope") or "workspace"))
    return out


def linked_key(e, n=0):
    return "%s.linked%s" % (e["id"], "" if n == 0 else n + 1)


def linked_by_key():
    return {linked_key(e, n): (e, l) for e in change_entries() for n, l in enumerate(linked_of(e, ("read", "write", "delete")))}


SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _pat(p):
    return re.compile("^" + re.escape(p.lower()).replace(r"\*", ".*") + "$")


def allowed(perms, action):
    """True when one permission entry grants action and none of that entry's notActions takes it away."""
    a = action.lower()
    for p in perms or []:
        if any(_pat(x).match(a) for x in p.get("actions", [])) and not any(_pat(x).match(a) for x in p.get("notActions", [])):
            return True
    return False


def probe_permissions(ctx):
    """One row per change and operation: allowed True, False, or None when the account's permissions at that scope
    could not be read. errs: {scope: why} for each scope that could not be read."""
    out, errs = [], {}
    linked = linked_by_key()
    for key, what, actions, scope in needs_table():
        ok_, missing = can(ctx, actions, scope)
        if ok_ is None and effective(ctx, scope)[1]:
            errs[scope] = effective(ctx, scope)[1]
        if key in linked:
            if not scope_ids(ctx).get(scope):
                continue                                           # this rule links to no such resource (no endpoint)
            ok_, missing, _ = linked_can(ctx, linked[key][1])      # never a no for a right the lab has not measured
        out.append({"key": key, "what": what, "action": ", ".join(actions), "scope": scope, "allowed": ok_,
                    "missing": missing})
    return out, errs


def store_once_issues(ctx, flows, have):
    """[(severity, finding, fix)] about the line that keeps an event out of AbstractEventLogs_CL once a route takes it.
    The template writes its own routes into its own expression (extend _lane = (...) | where not(_lane)); this tool puts
    one exclusion line of its own in front, for the routes it added, and records that line on the rule (the tag). So
    the line is judged against the tool's record, for the tool's routes, and the template's own exclusion is left to
    the template: comparing it with what this tool would build for every route on the rule raised a false issue on
    every rule the template gave a firewall route (lab, 2026-12-21)."""
    out = []
    marks = owned_marks(ctx.live)
    mine = added_routes(ctx.live) if marks else set()
    for f in flows:
        if f["outputStream"] != "Custom-AbstractEventLogs_CL" or not have:
            continue
        k = f.get("transformKql") or ""
        head, _, rest_ = k.partition("\n")
        line = rest_.partition("\n")[0] if head.strip() == "source" else ""
        if "| where not(" not in k:
            out.append(("high", "Routes are in the rule but the AbstractEventLogs_CL flow excludes nothing, so the events "
                        "they take are stored twice.", "Plan then Apply rebuilds the exclusion from the routes in place."))
        elif marks:
            if mine and line_hash(line) not in marks:
                out.append(("medium", "The line that keeps the events of this tool's routes (%s) out of AbstractEventLogs_CL "
                            "is not the one this tool wrote: a hand edit, or a template run since." % ", ".join(sorted(mine)),
                            "Plan shows the difference; Apply puts the matching one in."))
        elif line.startswith("| where not(("):
            # No record on the rule and an exclusion line in this tool's form: a rule saved by hand from a plan file
            # without its tag. It is compared with what this version builds for the routes on the rule.
            sel = [x for x in ORDER if x in have]
            wants = {exclusion(plan_lanes(sel, ctx.cef_vendors, ctx.forti_scope)),
                     exclusion(plan_lanes([x for x in sel if x != "findings"], ctx.cef_vendors, ctx.forti_scope))}
            if not any(w and w.rstrip("\n") == line for w in wants):
                out.append(("medium", "The AbstractEventLogs_CL exclusion is not the one these routes need with the last "
                            "settings used here (CEF vendors %s, FortiGate %s): a hand edit, or other settings."
                            % (ctx.cef_vendors, ctx.forti_scope), "Plan shows the difference; Apply puts the matching one in."))
    return out


def stack_owners(ctx):
    """Deployment stacks in the rule's group that manage this rule: a stack or template run replaces its dataflows."""
    rg = "/".join(ctx.rule_id.split("/")[:5])
    try:
        stacks = get_all(rg + "/providers/Microsoft.Resources/deploymentStacks", "2024-03-01")
    except AzError:
        return None
    rid = ctx.rule_id.lower()
    return [s["name"] for s in stacks
            if any(str(r.get("id", "")).lower() == rid for r in s.get("properties", {}).get("resources", []))]


ROWS_Q = {
    "AbstractEventLogs_CL": "AbstractEventLogs_CL | where TimeGenerated > ago(1d) | count",
    "CommonSecurityLog": "CommonSecurityLog | where TimeGenerated > ago(1d) and CollectorHostName == 'Abstract' | count",
    "Syslog": "Syslog | where TimeGenerated > ago(1d) and CollectorHostName == 'Abstract' | count",
}


def table_rows(ctx, table):
    q = ROWS_Q.get(table)
    if not q and table.startswith("ASim"):
        q = ("%s | where TimeGenerated > ago(1d) | where isnotempty(tostring(column_ifexists('AdditionalFields', "
             "dynamic({})).AbstractEventId)) | count" % table)
    if not q:
        q = "%s | where TimeGenerated > ago(1d) | count" % table
    rows, err = ctx.la(q)
    return (int(rows[0]["Count"]) if rows else 0), err


def sentinel_list(ctx, kind, api=SI_API):
    try:
        return get_all(ctx.ws_path + "/providers/Microsoft.SecurityInsights/" + kind, api), None
    except AzError as e:
        return [], last_line(e)


def step_assess(ctx, report_dir="."):
    """Everything about this rule and what it feeds, read-only, with a list of issues and the fix for each."""
    h1("A  Assess (read-only)")
    ctx.refresh()
    issues = []

    def issue(sev, area, finding, fix, evidence=""):
        issues.append({"severity": sev, "area": area, "finding": finding, "fix": fix, "evidence": evidence})

    # 1. Permissions decide what the rest of this tool may do.
    h2("Your permissions (measured at each scope)")
    perms, perr = probe_permissions(ctx)
    for k, e in perr.items():
        warn("Could not read permissions at the %s scope: %s" % (k, e))
    table([{"can": {True: "yes", False: "no", None: "?"}[p["allowed"]], "what": p["what"], "scope": p["scope"],
            "action": p["action"]} for p in perms], ["can", "what", "scope", "action"],
          colors={"can": lambda r: "teal" if r["can"] == "yes" else ("pink" if r["can"] == "no" else "grey")})
    allowed_ = {p["key"]: p["allowed"] for p in perms}
    missing_ = {p["key"]: p["missing"] for p in perms}

    def blocked(cid, op, sev, finding):
        """An issue, with the fix from the permissions file, when this change is not allowed and matters here."""
        key = "%s.%s" % (cid, op)
        if allowed_.get(key) is False:
            e = change_entry(cid)
            issue(sev, "permissions", finding, need_text(ctx, e, missing_.get(key), e.get("scope")))

    if allowed_.get("template-deployment.write") is False:
        info("You cannot run a template deployment here. Every change this tool makes is a direct change to one resource, "
             "which is why it works without the template.")
    blocked("routes", "write", "high", "You cannot change this rule, so routes cannot be added, removed or corrected.")
    for key, (e, l) in linked_by_key().items():
        # The right on the resource itself is in place and the one on the linked resource is not: Azure accepts the
        # first and then refuses the save, so the change this account can plan is one it cannot apply.
        if allowed_.get(key) is False and all(allowed_.get("%s.%s" % (e["id"], op)) is True for op in l.get("ops") or ["write"]):
            issue("high" if e["id"] == "routes" else "medium", "permissions",
                  "%s: your right on %s is in place, and Azure would still refuse the save, because it also asks for a "
                  "right on %s. %s"
                  % (e.get("label", e["id"]), scope_words(ctx, e.get("scope") or "workspace"), l.get("on") or "a linked resource",
                     "Plan works; Apply and Roll back stop before the change." if e["id"] == "routes"
                     else "The check before the change stops it."),
                  " ".join(linked_lines(ctx, l, e)))
    info("Deny assignments and Azure Policy can still refuse a change these roles allow; Plan checks Azure Policy.")

    # 2. The rule itself.
    h2("The rule")
    flows = ctx.live["properties"]["dataFlows"]
    have = lanes_in(flows)
    longest = max(len(f.get("transformKql") or "") for f in flows) if flows else 0
    kv("Dataflows", "%d of %d" % (len(flows), MAX_FLOWS))
    kv("Longest", "%s of %s characters" % (num(longest), num(MAX_KQL)))
    kv("Routes in place", ", ".join(sorted(have)) or "none")
    if len(flows) >= MAX_FLOWS - 1:
        issue("medium", "rule", "The rule has %d of %d dataflows; at most %d more routes fit." % (len(flows), MAX_FLOWS, MAX_FLOWS - len(flows)),
              "Turn off routes you do not use, or move a route family to its own rule (template laneFamilies).")
    if longest > MAX_KQL * 0.9:
        issue("medium", "rule", "A transformation is at %s of %s characters." % (num(longest), num(MAX_KQL)),
              "Fewer CEF vendors on the cef route shortens the store-once clause; Plan shows the length before you apply.")
    for sev, finding, fix in store_once_issues(ctx, flows, have):
        issue(sev, "store-once", finding, fix)
    owners = stack_owners(ctx)
    if owners:
        issue("high", "ownership", "Deployment stack %s manages this rule. A run of that stack or of the template replaces the "
              "dataflows with the template's and removes routes the template does not have." % ", ".join(owners),
              "Keep a backup (Apply saves one), and after any template run open Assess again; Plan then Apply restores the routes.")
    elif owners is None:
        info("The stacks in the rule's resource group could not be read: that needs a role that reads the group "
             "(Reader carries it), which the roles for a route change do not give. If a template or stack manages "
             "this rule, a run of it replaces these dataflows.")
    for s in sorted({f["outputStream"] for f in flows}):
        if s.startswith("Custom-") and s != "Custom-AbstractEventLogs_CL":
            t = s.split("-", 1)[1]
            try:
                rest("get", mgmt("%s/tables/%s" % (ctx.ws_path, t), "2022-10-01"))
            except AzError as e:
                if not_found(e):          # a refused read is not a missing table
                    issue("high", "tables", "The rule writes %s, which is not in the workspace: every row for it is dropped." % t,
                          "Create the table (the template's vendor table step), or turn the route off.")
                else:
                    warn("%s: not checked, the table could not be read (%s)" % (t, last_line(e)))
    pol = policy_check(ctx)
    if isinstance(pol, list):
        issue("high", "policy", "Azure Policy would refuse a change to this rule: %s" % "; ".join(pol),
              "Ask the policy owner for an exemption on this rule before you apply.")

    def finish(rows_by, errors, health_rec, content, disc_ok):
        h2("Issues")
        issues.sort(key=lambda i: SEV_ORDER[i["severity"]])
        if not issues:
            ok("None found.")
        for i in issues:
            col = {"high": "pink", "medium": "amber", "low": "white", "info": "grey"}[i["severity"]]
            print("  " + c(i["severity"].upper().ljust(7), col, bold=True) + c(i["area"].ljust(12), "grey") + i["finding"])
            info("Fix: " + i["fix"], indent=21)
        rec = {"tool": "abstract_sentinel_router.py %s" % VERSION, "generated": utc_stamp(), "rule": ctx.rule_id,
               "workspace": {"name": ctx.ws_name, "id": ctx.cid}, "permissions": perms,
               "rule_summary": {"dataflows": len(flows), "max_dataflows": MAX_FLOWS, "longest_kql": longest, "max_kql": MAX_KQL,
                                "lanes": sorted(have), "outputs": sorted({f["outputStream"] for f in flows}),
                                "managed_by_stacks": owners},
               "rows_24h": rows_by, "sources": ctx.discovery or [], "discover_ran": bool(disc_ok), "errors": errors,
               "sentinel_health": health_rec, "content": content, "issues": issues,
               "not_checked": list(WS_SKIPPED) if getattr(ctx, "ws_blocked", None) else []}
        paths = write_assessment(rec, report_dir)
        for p in paths:
            ok("Wrote " + p)
        return 0 if not any(i["severity"] == "high" for i in issues) else EXIT_HIGH

    if getattr(ctx, "ws_blocked", None):
        # Rights on the rule alone: the rule is assessed, and every workspace section is named as skipped.
        h2("Skipped: the workspace could not be read")
        for x in WS_SKIPPED:
            info("Not checked: " + x)
        e = change_entry("workspace-read") or {}
        issue("medium", "permissions", "The workspace could not be read, so this assessment covers the rule alone. Not "
              "checked: %s." % "; ".join(WS_SKIPPED), need_text(ctx, e, e.get("read"), "workspace"))
        return finish([], {"read": False, "rules": [], "rows": []}, None, {}, False)

    # 3. What each output table received from Abstract.
    h2("Rows from Abstract in the last 24 hours, per table the rule writes")
    rows_by, empty, total = [], [], 0
    for s in sorted({f["outputStream"] for f in flows}):
        t = s.split("-", 1)[1]
        n, err = table_rows(ctx, t)
        rows_by.append({"table": t, "rows": "?" if err else num(n)})
        if err:
            warn("%s: %s" % (t, err))
        else:
            total += n
            if n == 0:
                empty.append(t)
    table(rows_by, ["table", "rows"])
    if rows_by and total == 0 and any(r["rows"] != "?" for r in rows_by):      # a table that could not be read is not empty
        issue("high", "intake", "No Abstract row reached any table this rule writes in 24 hours.",
              "Check the Abstract Sentinel destination is active and routed, its app has Monitoring Metrics Publisher on "
              "this rule, and the DCR errors section.")
    else:
        lane_tables = {LANES[l]["table"] for l in have if l in LANES}
        for t in empty:
            if t in lane_tables:
                issue("low", "routes", "A route writes %s but no Abstract row arrived there in 24 hours." % t,
                      "No matching source today, or the route drops what arrives: Discover shows the sources and formats.")
    # Every Abstract rule on this workspace (the template's, and the API connector's that the portal makes): DCRLogErrors
    # is empty both when nothing was refused and when the rule records nothing, so each rule's error logging is read before its rows.
    h2("Ingestion errors, per Abstract rule on this workspace (24 hours)")
    try:
        ab_rules = abstract_rules(ctx)
    except AzError as e:
        warn("The rules in this subscription could not be listed (%s); this rule alone is checked." % last_line(e))
        ab_rules = [ctx.live]
    errors = assess_rule_errors(ctx, ab_rules, issue)

    # What the workspace itself dropped or cut: the daily cap, the ingestion rate, the column limit, trimmed values.
    h2("Workspace limits (_LogOperation, 7 days)")
    lrows, lerr = ctx.la(LOG_OPERATION_Q, "P8D")
    if lerr:
        warn("_LogOperation: " + lerr)
    else:
        found = log_operation_issues(lrows)
        for i in found:
            issues.append(i)
            (bad if i["severity"] == "high" else warn)(i["finding"])
        if not found:
            ok("No daily cap, ingestion-rate, column-limit or trimmed-value entries in 7 days.")

    # Split rules and ingest-time normalization: both move rows away from the table a route writes, and neither has an
    # API this tool can read, so both are detected from what is in the workspace.
    h2("Where rows of these tables end up (detected from the data)")
    outs = {f["outputStream"].split("-", 1)[1] for f in flows if "-" in f["outputStream"]}
    try:
        names = {t.get("name") for t in workspace_tables(ctx)}
    except AzError as e:
        names = set()
        warn("Tables not listed: " + last_line(e))
    splits = split_tables(names, outs)
    for t, sp in splits:
        warn("%s has a split table, %s." % (t, sp))
        issue("medium", "split", "%s exists, so a Microsoft Sentinel data lake split rule sends the %s rows that do not match "
              "its condition to the lake, where analytics rules on %s do not see them (inferred from the table name)."
              % (sp, t, t), "Check the split rule's condition in the Defender portal (Data lake > Table management) keeps "
              "every Abstract row this kit's rules read.")
    norm = normalized_elsewhere(ctx, have)
    for n in norm:
        warn("%s: no Abstract row in CommonSecurityLog, while %s %s rows from some feed reached %s (not tied to this route)."
             % (n["route"], num(n["asim_rows"]), n["vendor"], ", ".join(n["tables"])))
        issues.append(normalization_issue(n))
    if not splits and not norm:
        ok("No split table, and no route that is quiet in CommonSecurityLog while its vendor's normalized rows arrive.")
    if not have:
        info("No routes in this rule, so the normalized-only check has nothing to compare.")

    # Sentinel's own health and audit records.
    h2("Microsoft Sentinel health and audit")
    health_rec = None
    try:
        hcats, hsettings = read_health(ctx)
        hs = health_state_of(hsettings, hcats, ctx.ws_path)
        kv("Health", "on" if hs["health"] else "off")
        kv("Audit", "on" if hs["audit"] else "off")
        if hs["missing"]:
            fix = ("abstract-sentinel inplace health on (shows the plan, asks, saves a backup). SentinelHealth is free; "
                   "SentinelAudit is billed as data ingestion.")
            if allowed_.get("sentinel-health.write") is False:
                e = change_entry("sentinel-health")
                fix += " Your account may not turn it on: " + need_text(ctx, e, missing_.get("sentinel-health.write"), e.get("scope"))
            issue("low", "health", "Sentinel health and audit categories not sent to this workspace: %s." % ", ".join(hs["missing"]), fix)
        health_rec = hs
    except AzError as e:
        warn("Sentinel health settings not read: " + last_line(e))

    # 4. Sources, and where they could go.
    disc_ok = step_discover(ctx)
    if disc_ok:
        for d in ctx.discovery or []:
            off = [l for l in d["lanes"] if l not in have]
            if off and d["events"]:
                issue("info", "sources", "%s %s (%s events/24h) could go to %s with route %s, which is not in the rule."
                      % (d["vendor"], d["product"], num(total_of(d)), ", ".join(sorted({LANES[l]["table"] for l in off})),
                         ", ".join(off)), "Routes, then Plan and Apply.")

    # 5. Content: what reads the data.
    h2("Content")
    rules, rerr = sentinel_list(ctx, "alertRules")
    ab = [r for r in rules if "abstract" in str(r.get("properties", {}).get("displayName", "")).lower()]
    content = {"analytics": len(rules), "analytics_abstract": len(ab),
               "analytics_abstract_on": sum(1 for r in ab if r.get("properties", {}).get("enabled"))}
    kv("Analytics", "%d, of which %d Abstract (%d on)" % (len(rules), len(ab), content["analytics_abstract_on"]))
    if rerr:
        warn("Analytics rules: " + rerr)
    autos, _ = sentinel_list(ctx, "automationRules")
    kv("Automations", "%d (%d Abstract)" % (len(autos), sum(1 for a in autos if "abstract" in str(a.get("properties", {}).get("displayName", "")).lower())))
    pkgs, perr2 = sentinel_list(ctx, "contentPackages")
    names = {str(p.get("properties", {}).get("displayName", "")).lower(): p.get("properties", {}).get("version", "") for p in pkgs}
    abv = [v for n, v in names.items() if "abstract" in n]
    kv("Content hub", "%d packages; Abstract %s" % (len(pkgs), abv[0] if abv else "not installed"))
    content.update({"automations": len(autos), "packages": len(pkgs), "abstract_solution": abv[0] if abv else None})
    for lid in sorted(have):
        hint = SOLUTION_HINT.get(lid, "")
        if hint and not perr2 and not any(hint in n for n in names):
            issue("low", "content", "Route %s fills %s, but no installed Content hub solution matches '%s', so Microsoft's "
                  "parsers, rules and workbooks for it are absent." % (lid, LANES[lid]["table"], hint),
                  "Install the vendor's solution from Content hub (Microsoft Sentinel > Content hub). " + " ".join(solution_help()))
    conns, cerr = sentinel_list(ctx, "dataConnectors")
    defs, derr = sentinel_list(ctx, "dataConnectorDefinitions")
    kv("Connectors", "%d connected; %d definitions (%s)" % (len(conns), len(defs), ", ".join(sorted(d["name"] for d in defs)) or "none"))
    if (not cerr and not derr and not any("abstract" in d["name"].lower() for d in defs)
            and not any("abstract" in json.dumps(c).lower() for c in conns)):
        issue("low", "content", "No Abstract data connector in this workspace, so Data connectors does not show Abstract's status.",
              "Content: install the data-connector item.")
    try:
        ss = get_all(ctx.ws_path + "/savedSearches", "2020-08-01")
    except AzError:
        ss = []
    hunt = [s for s in ss if str(s.get("properties", {}).get("category", "")).lower().startswith("hunting")]
    funcs = [s for s in ss if s.get("properties", {}).get("functionAlias")]
    kv("Hunting", "%d (%d Abstract)" % (len(hunt), sum(1 for s in hunt if "abstract" in str(s.get("properties", {}).get("displayName", "")).lower())))
    has_parser = any(s["properties"]["functionAlias"] == "ASim_AbstractEvent" for s in funcs)
    kv("Parsers", "%d; ASim_AbstractEvent %s" % (len(funcs), "present" if has_parser else "absent"))
    content.update({"connectors": len(conns), "connector_definitions": sorted(d["name"] for d in defs), "hunting": len(hunt),
                    "hunting_abstract": sum(1 for s in hunt if "abstract" in str(s.get("properties", {}).get("displayName", "")).lower()),
                    "parsers": len(funcs), "abstract_parser": has_parser})
    stale = []
    if have:
        stale, rerrs = find_readers(ctx, have)
        content["readers_missing_routes"] = [{"kind": k, "name": n, "missing": g} for k, n, _, _, _, g in stale]
        if stale:
            issue("medium", "readers", "%d of Abstract's readers (%s) do not read the tables the routes in this rule write, so "
                  "the data-stopped rule and the workbooks miss those sources." % (len(stale), ", ".join(sorted({"%s %s" % (k, n) for k, n, _, _, _, _ in stale}))[:400]),
                  "Someone with Microsoft Sentinel Contributor runs: %s (it updates each of them after saving a backup, and "
                  "changes nothing else)." % cli(ctx, READERS_COMMAND))
        for e in rerrs:
            warn("Could not read " + e)
    # A "no" that blocks something installed here, or selected, is an issue with its fix, not a table row alone.
    reader_words = {"reader-analytics-rules": "analytics rules", "reader-saved-searches": "saved searches and parser",
                    "reader-workbooks": "workbooks"}
    for cid in sorted({READER_CHANGE[k] for k, *_ in stale if k in READER_CHANGE}):      # one issue per kind of reader
        blocked(cid, "write", "medium", "You cannot update Abstract's %s that miss the routes on this rule." % reader_words[cid])
    wb_n = 0
    try:
        wb_n = sum(1 for w in get_all("/".join(ctx.ws_path.split("/")[:5]) + "/providers/Microsoft.Insights/workbooks?category=sentinel", WB_API)
                   if str((w.get("properties") or {}).get("sourceId") or "").lower() == ctx.ws_path.lower()
                   and "abstract" in str((w.get("properties") or {}).get("displayName") or "").lower())
    except AzError:
        pass
    content["workbooks_abstract"] = wb_n
    here = [("analytics-rule", len(ab), "Abstract analytics rules"), ("hunting-query", content["hunting_abstract"], "Abstract hunting queries"),
            ("parser", int(has_parser), "the parser ASim_AbstractEvent"), ("workbook", wb_n, "Abstract workbooks"),
            ("automation-rule", sum(1 for a in autos if "abstract" in str(a.get("properties", {}).get("displayName", "")).lower()), "Abstract automation rules"),
            ("package-record", int(bool(abv)), "the Abstract package record in Content hub"),
            ("connector-page", int(any("abstract" in d["name"].lower() for d in defs)), "the Abstract data connector page")]
    for cid, n, words in here:
        if n:
            blocked(cid, "write", "low", "%s installed here (%d): you cannot update, switch or reinstall %s."
                    % (words[0].upper() + words[1:], n, "it" if n == 1 else "them"))
    blocked("table-settings", "write", "low", "You cannot change the plan or the retention of the tables Abstract writes.")
    if any(x.get("error_logging") in ("off", "elsewhere") and x.get("rule") == ctx.live.get("name") for x in errors.get("rules") or []):
        blocked("rule-error-logging", "write", "low", "Error logging is off for this rule and you cannot turn it on.")
    on_ids = sorted(TEMPLATE_RULES[r["name"]]["id"] for r in rules
                    if r.get("name") in TEMPLATE_RULES and r.get("properties", {}).get("enabled"))
    content["template_rules_on"] = on_ids
    if on_ids:
        issue("medium", "template", "%d Abstract analytics rules are on (%s). A template rerun with its default settings "
              "writes every one of them back as off, and replaces this rule's dataflows." % (len(on_ids), ", ".join(on_ids)),
              "Change this install with abstract-sentinel, not the template. If the template must run again, pass "
              "enabledAnalyticsRules=[%s], then run Assess and Plan/Apply to restore the routes."
              % ",".join('"%s"' % x for x in on_ids))
    content["template_rules_earlier"] = assess_earlier_rules(rules, outs, issue)
    if not ab and not rerr:
        issue("info", "content", "No Abstract analytics rules in this workspace.",
              "Content: install the Abstract items you want, each on its own (abstract-sentinel inplace content).")

    # 6. Write it down.
    return finish(rows_by, errors, health_rec, content, disc_ok)


def utc_stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _h(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


def content_lines(ct):
    """The content counts of an assessment as (label, value) rows."""
    if not ct:
        return []
    return [("Analytics rules", "%s, of which %s Abstract (%s on)" % (ct["analytics"], ct["analytics_abstract"], ct["analytics_abstract_on"])),
            ("Automation rules", ct["automations"]),
            ("Content hub", "%s packages; Abstract solution %s" % (ct["packages"], ct["abstract_solution"] or "not installed")),
            ("Data connectors", "%s connected; definitions: %s" % (ct["connectors"], ", ".join(ct["connector_definitions"]) or "none")),
            ("Hunting queries", "%s (%s Abstract)" % (ct["hunting"], ct["hunting_abstract"])),
            ("Parsers", "%s; ASim_AbstractEvent %s" % (ct["parsers"], "present" if ct["abstract_parser"] else "absent"))]


LOGERRORS_EMPTY = ("No rows. An empty DCRLogErrors shows that nothing was refused when the rule's error logging is on "
                   "(the table above), and proves nothing when it is off.")


def write_assessment(rec, report_dir="."):
    os.makedirs(report_dir, exist_ok=True)
    base = os.path.join(report_dir, "abstract-sentinel-assess-%s" % rec["generated"])
    json.dump(rec, open(base + ".json", "w"), indent=1, default=str)
    L = ["# Abstract Security for Microsoft Sentinel: assessment", "", "- Rule: `%s`" % rec["rule"],
         "- Workspace: %s (%s)" % (rec["workspace"]["name"], rec["workspace"]["id"]), "- Generated: %s UTC" % rec["generated"], "",
         "## Issues", "", "| Severity | Area | Finding | Fix |", "|---|---|---|---|"]
    for i in rec["issues"]:
        L.append("| %s | %s | %s | %s |" % (i["severity"], i["area"], i["finding"].replace("|", "/"), i["fix"].replace("|", "/")))
    L += ["", "## Permissions", "", "| Allowed | What | Scope | Action |", "|---|---|---|---|"]
    for p in rec["permissions"]:
        L.append("| %s | %s | %s | `%s` |" % ({True: "yes", False: "no", None: "?"}[p["allowed"]], p["what"], p["scope"], p["action"]))
    s = rec["rule_summary"]
    L += ["", "## Rule", "", "- Dataflows: %d of %d" % (s["dataflows"], s["max_dataflows"]),
          "- Longest transformation: %d of %d characters" % (s["longest_kql"], s["max_kql"]),
          "- Routes: %s" % (", ".join(s["lanes"]) or "none"), "- Writes to: %s" % ", ".join(s["outputs"]),
          "- Managed by deployment stacks: %s" % (", ".join(s["managed_by_stacks"]) if s["managed_by_stacks"] else
                                                   ("none" if s["managed_by_stacks"] == [] else "could not read")), "",
          "## Rows from Abstract, last 24 hours", "", "| Table | Rows |", "|---|---|"]
    L += ["| %s | %s |" % (r["table"], r["rows"]) for r in rec["rows_24h"]]
    if rec["sources"]:
        L += ["", "## Sources, last 24 hours", "", "| Vendor | Product | Events | Route | Why it stays |", "|---|---|---|---|---|"]
        for d in rec["sources"]:
            L.append("| %s | %s | %s | %s | %s |" % (d["vendor"], d["product"], total_of(d), ", ".join(d["lanes"]) or "stays",
                                                    str(d.get("stays", "")).replace("|", "/")))
    er, ct = rec.get("errors") or {"rows": [], "read": False}, rec.get("content") or {}
    L += ["", "## DCR errors, last 24 hours", ""]
    if er.get("rules"):
        L += ["| Rule | Error logging | Rows | Template release |", "|---|---|---|---|"]
        L += ["| %s | %s | %s | %s |" % (e["rule"], e["error_logging"], "could not read" if e["errors"] is None else e["errors"],
                                        e.get("release") or "before 1.3.0")
              for e in er["rules"]] + [""]
    if er["rows"]:
        L += ["| Rule | Operation | Count | Sample |", "|---|---|---|---|"]
        L += ["| %s | %s | %s | %s |" % (e.get("rule", ""), e["operation"], e["count"], e["sample"].replace("|", "/"))
              for e in er["rows"]]
    else:
        L.append(LOGERRORS_EMPTY if er["read"] else "Could not read DCRLogErrors.")
    if ct:
        L += ["", "## Content", ""] + ["- %s: %s" % (k, v) for k, v in content_lines(ct)]
    open(base + ".md", "w").write("\n".join(L) + "\n")
    logo = ""
    lp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "abstract-logo-white.svg")
    if os.path.exists(lp):
        logo = open(lp).read()
    sev_col = {"high": "#C2004C", "medium": "#b8860b", "low": "#2e2e38", "info": "#5b5b66"}
    rows = "".join("<tr><td><span class=s style='background:%s'>%s</span></td><td>%s</td><td>%s</td><td>%s</td></tr>"
                   % (sev_col[i["severity"]], _h(i["severity"]), _h(i["area"]), _h(i["finding"]), _h(i["fix"])) for i in rec["issues"])
    prow = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>"
                   % ({True: "yes", False: "no", None: "?"}[p["allowed"]], _h(p["what"]), _h(p["scope"]), _h(p["action"])) for p in rec["permissions"])
    trow = "".join("<tr><td>%s</td><td>%s</td></tr>" % (_h(r["table"]), _h(r["rows"])) for r in rec["rows_24h"])
    srow = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                   % (_h(d["vendor"]), _h(d["product"]), _h(total_of(d)), _h(", ".join(d["lanes"]) or "stays"), _h(d.get("stays", "")))
                   for d in rec["sources"])
    erow = "".join("<tr><td>%s</td><td>%s</td><td><code>%s</code></td></tr>" % (_h(e["operation"]), _h(e["count"]), _h(e["sample"]))
                   for e in er["rows"]) or "<tr><td colspan=3>%s</td></tr>" % (
                       _h(LOGERRORS_EMPTY) if er["read"] else "Could not read DCRLogErrors")
    crow = "".join("<tr><td>%s</td><td>%s</td></tr>" % (_h(k), _h(v)) for k, v in content_lines(ct)) or "<tr><td colspan=2>Not read</td></tr>"
    stacks = s["managed_by_stacks"]
    rrow = "".join("<tr><td>%s</td><td>%s</td></tr>" % (_h(k), _h(v)) for k, v in [
        ("Routes in the rule", ", ".join(s["lanes"]) or "none"), ("Writes to", ", ".join(x.split("-", 1)[1] for x in s["outputs"])),
        ("Managed by deployment stacks", ", ".join(stacks) if stacks else ("none" if stacks == [] else "could not read"))])
    counts = {k: sum(1 for i in rec["issues"] if i["severity"] == k) for k in SEV_ORDER}
    html = ("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>Abstract Sentinel assessment</title><link rel=stylesheet href='https://fonts.googleapis.com/css2?family=Barlow:wght@400;600"
            "&family=Barlow+Semi+Condensed:wght@800&family=JetBrains+Mono&display=swap'><style>"
            "body{margin:0;font:16px/1.55 Barlow,system-ui,sans-serif;color:#15151a;background:#fff}"
            "header{background:linear-gradient(#ffffff0d 1px,transparent 1px) 0 0/64px 64px,linear-gradient(90deg,#ffffff0d 1px,transparent 1px) 0 0/64px 64px,#060608;"
            "color:#fff;padding:32px max(5vw,16px)}header svg{height:28px;width:auto}"
            "h1{font:800 clamp(28px,4vw,44px)/1.05 'Barlow Semi Condensed',sans-serif;text-transform:uppercase;margin:18px 0 6px}"
            "h1 .bar{background:#FF216B;padding:0 .2em}h2{font:800 22px 'Barlow Semi Condensed',sans-serif;text-transform:uppercase;margin:32px 0 10px}"
            "main{padding:8px max(5vw,16px) 48px;max-width:1240px}.k{display:flex;gap:12px;flex-wrap:wrap}.k div{border:1px solid #e4e4ea;border-radius:8px;padding:10px 16px}"
            ".k b{display:block;font:800 28px 'Barlow Semi Condensed',sans-serif}.w{overflow-x:auto}table{border-collapse:collapse;width:100%%;font-size:14px}"
            "th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #ececf0;vertical-align:top}th{background:#f6f6f8}"
            ".s{color:#fff;border-radius:4px;padding:1px 8px;font-size:12px;text-transform:uppercase}code{font:13px 'JetBrains Mono',monospace;overflow-wrap:anywhere}"
            ".m{color:#c8c8d0;font:13px 'JetBrains Mono',monospace;overflow-wrap:anywhere}</style></head><body><header>%s"
            "<h1>Sentinel <span class=bar>assessment</span></h1><div class=m>%s · %s · %s UTC</div></header><main>"
            "<div class=k><div><b>%d</b>high</div><div><b>%d</b>medium</div><div><b>%d</b>low</div><div><b>%d</b>info</div>"
            "<div><b>%d/%d</b>dataflows</div><div><b>%s</b>longest transformation</div></div>"
            "<h2>Issues</h2><div class=w><table><tr><th>Severity</th><th>Area</th><th>Finding</th><th>Fix</th></tr>%s</table></div>"
            "<h2>Permissions</h2><div class=w><table><tr><th>Allowed</th><th>What</th><th>Scope</th><th>Action</th></tr>%s</table></div>"
            "<h2>Rule</h2><div class=w><table>%s</table></div>"
            "<h2>Rows from Abstract, last 24 hours</h2><div class=w><table><tr><th>Table</th><th>Rows</th></tr>%s</table></div>"
            "<h2>Sources, last 24 hours</h2><div class=w><table><tr><th>Vendor</th><th>Product</th><th>Events</th><th>Route</th><th>Why it stays</th></tr>%s</table></div>"
            "<h2>DCR errors, last 24 hours</h2><div class=w><table><tr><th>Operation</th><th>Count</th><th>Sample</th></tr>%s</table></div>"
            "<h2>Content</h2><div class=w><table>%s</table></div>"
            "</main></body></html>") % (logo, _h(rec["workspace"]["name"]), _h(rec["rule"].split("/")[-1]), _h(rec["generated"]),
                                         counts["high"], counts["medium"], counts["low"], counts["info"], s["dataflows"], s["max_dataflows"],
                                         num(s["longest_kql"]), rows or "<tr><td colspan=4>None found</td></tr>", prow, rrow, trow,
                                         srow or "<tr><td colspan=5>%s</td></tr>" % ("No source sent rows in the last 24 hours"
                                                                                  if rec.get("discover_ran") else "Discover could not read the workspace"),
                                         erow, crow)
    open(base + ".html", "w").write(html)
    return [base + ".json", base + ".md", base + ".html"]


# ======================================================================= health of the rules, the tables and Sentinel
DIAG_API = "2021-05-01-preview"
TABLES_API = "2022-10-01"
RELEASE_TAG_NAME = "abstract-sentinel-release"
API_RULE_PREFIX = "microsoft-sentinel-abstract-api-dcr-"   # the rule the portal's Connect makes for the Abstract API connector


def release_stamp(resource):
    """The template release stamped on a resource (its abstract-sentinel-release tag), or None before 1.3.0."""
    return ((resource or {}).get("tags") or {}).get(RELEASE_TAG_NAME) or None


def error_logging_of(settings, ws):
    """'on' when a diagnostic setting of the rule sends LogErrors (or allLogs) to this workspace, 'elsewhere' when one
    sends them to other destinations, 'off' when none does. DCRLogErrors stays empty when it is not 'on'."""
    state = "off"
    for s in settings or []:
        p = s.get("properties") or {}
        sends = any(x.get("enabled") and (x.get("category") == "LogErrors" or str(x.get("categoryGroup") or "").lower() == "alllogs")
                    for x in p.get("logs") or [])
        if not sends:
            continue
        if str(p.get("workspaceId") or "").lower() == str(ws or "").lower():
            return "on"
        state = "elsewhere"
    return state


def rule_diag_settings(rule_id):
    """A rule's diagnostic settings, read from Azure; None when they cannot be read."""
    try:
        return rest("get", mgmt(rule_id + "/providers/Microsoft.Insights/diagnosticSettings", DIAG_API)).get("value", [])
    except AzError:
        return None


def rule_error_logging(rule_id, ws):
    """error_logging_of for one rule, read from Azure; None when its diagnostic settings cannot be read."""
    got = rule_diag_settings(rule_id)
    return None if got is None else error_logging_of(got, ws)


def free_setting_name(base, settings):
    """A diagnostic setting name no existing setting has: writing a name that exists replaces that setting, and with it
    the destination it sends to (a setting holds one Log Analytics workspace)."""
    taken = {str(x.get("name") or "").lower() for x in settings or []}
    name, n = base, 2
    while name.lower() in taken:
        name, n = "%s-%d" % (base, n), n + 1
    return name


def abstract_rules(ctx):
    """Every Abstract Data Collection Rule that writes to this workspace, in the subscription: the rule in use, the
    template's rules (abstract*, or named after the rule in use) and the Abstract API connector's rule, which the
    portal creates when the connector is connected."""
    sub = ctx.rule_id.split("/")[2]
    ws, own = ctx.ws_path.lower(), ctx.rule_id.lower()
    stem = str((ctx.live or {}).get("name") or "").lower()
    out = []
    for r in get_all("/subscriptions/%s/providers/Microsoft.Insights/dataCollectionRules" % sub, API):
        dests = ((r.get("properties") or {}).get("destinations") or {}).get("logAnalytics") or []
        if not any(str(d.get("workspaceResourceId", "")).lower() == ws for d in dests):
            continue
        n = str(r.get("name", "")).lower()
        if (str(r.get("id", "")).lower() == own or n.startswith("abstract") or n.startswith(API_RULE_PREFIX)
                or (stem and n.startswith(stem)) or release_stamp(r)):
            out.append(r)
    return out


def dcr_errors_verdict(rows, state):
    """(level, text) for a rule's DCRLogErrors: rows are a fault; an empty table is good news when the rule's
    error logging sends to this workspace, and proves nothing otherwise."""
    if rows:
        return "bad", "%s DCRLogErrors rows: those rows were dropped." % num(sum(int(r.get("n") or 0) for r in rows))
    if state == "on":
        return "ok", "None, and the rule's error logging sends here, so no row was refused."
    if state == "elsewhere":
        return "warn", ("None here, but the rule sends its LogErrors to another destination, so this workspace's empty "
                        "DCRLogErrors proves nothing. Read them where they go.")
    if state == "off":
        return "warn", ("None, but error logging is off for this rule (no diagnostic setting sends LogErrors), so an empty "
                        "DCRLogErrors proves nothing: refused rows leave no trace.")
    return "warn", "None, but the rule's diagnostic settings could not be read, so an empty DCRLogErrors proves nothing."


def error_logging_fix(rule_id, ws, settings=None):
    """The command that turns a rule's error logging on, under a setting name the rule does not use yet (create with an
    existing name would replace that setting and the workspace it sends to)."""
    return ("Turn on the rule's error logging: abstract-sentinel inplace errors on --rule %s (shows the plan, asks, saves "
            "a backup). By hand it is one diagnostic setting, category LogErrors, to this workspace: az monitor "
            "diagnostic-settings create --name %s --resource %s --workspace %s "
            "--logs '[{\"category\":\"LogErrors\",\"enabled\":true}]'"
            % (rule_id, free_setting_name("abstract-dcr-errors", settings), rule_id, ws))


def step_errors(ctx, action="show", yes=False, report_dir="."):
    """Show whether the rule's error logging is on; 'on' adds one diagnostic setting on the rule that sends LogErrors to
    this workspace. A role on the rule carries the setting's own action; Azure also asks for a right on the workspace it
    sends to (measured 22 December 2026), so an account that lacks it stops before the change with exit code 5."""
    h1("E  Error logging of the rule (DCRLogErrors)")
    try:
        settings = rest("get", mgmt(ctx.rule_id + "/providers/Microsoft.Insights/diagnosticSettings", DIAG_API)).get("value", [])
    except AzError as e:
        explain(ctx, e, cid="rule-error-logging", what="The rule's diagnostic settings could not be read")
        return 1
    state = error_logging_of(settings, ctx.ws_path)
    kv("Rule", ctx.live["name"])
    kv("Error logging", {"on": "on: LogErrors are sent to this workspace", "off": "off: no diagnostic setting sends LogErrors",
                         "elsewhere": "sent to another destination, not this workspace"}[state])
    info("With it on, Azure records each row the rule refuses in DCRLogErrors in this workspace. With it off, an empty "
         "DCRLogErrors proves nothing: refused rows leave no trace.")
    if action in ("show", "list", None):
        return 0
    if action != "on":
        bad("errors takes show or on.")
        return 2
    if state == "on":
        ok("Error logging already sends to this workspace.")
        return 0
    # A setting holds one Log Analytics workspace and a resource takes at most five settings, so a setting that sends
    # elsewhere is kept as it is and a new one is added under a name the rule does not use.
    if len(settings) >= MAX_DIAG_SETTINGS:
        bad("The rule already has five diagnostic settings (%s), the most Azure allows, and none sends LogErrors to this "
            "workspace. Nothing changed: add LogErrors to one of them, or remove one, then run errors on again."
            % ", ".join(str(x.get("name")) for x in settings))
        return 1
    name = free_setting_name("abstract-dcr-errors", settings)
    h2("Plan")
    kv("Setting", "%s (created on the rule)" % name)
    kv("Sends", "LogErrors to %s" % ctx.ws_path.rstrip("/").split("/")[-1])
    if check_before(ctx, [("rule-error-logging", ("write",), False)])["no"]:
        return stopped()
    if not (yes or confirm("Turn error logging on for %s?" % ctx.live["name"])):
        warn("Nothing changed.")
        return 5
    bdir = os.path.join(report_dir, "errors-backup-%s" % utc_stamp())
    os.makedirs(bdir, exist_ok=True)
    save_backup(os.path.join(bdir, "rule-diagnostic-settings.json"), settings)
    try:
        rest("put", mgmt(ctx.rule_id + "/providers/Microsoft.Insights/diagnosticSettings/" + name, DIAG_API),
             {"properties": {"workspaceId": ctx.ws_path, "logs": [{"category": "LogErrors", "enabled": True}]}})
    except AzError as e:
        explain(ctx, e, cid="rule-error-logging")
        return 1
    ok("Error logging is on: %s sends LogErrors to this workspace. What was there before is saved in %s" % (name, bdir))
    return 0


DCR_ERRORS_Q = ("union isfuzzy=true DCRLogErrors | where TimeGenerated > %s "
                "| extend R = tolower(tostring(column_ifexists('_ResourceId', ''))) | where R in (%s) "
                "| summarize n = count(), sample = take_any(tostring(column_ifexists('Message', ''))) "
                "by R, Operation = tostring(column_ifexists('OperationName', ''))")


def dcr_errors(ctx, rule_ids, since="ago(1d)", span="P2D"):
    """DCRLogErrors rows per rule (by the full rule id, so abstract-dcr never counts abstract-dcr-csl's errors)."""
    ids = [str(x).lower() for x in rule_ids]
    rows, err = ctx.la(DCR_ERRORS_Q % (since, ", ".join("'%s'" % x for x in ids)), span)
    by = {x: [] for x in ids}
    for r in rows or []:
        by.setdefault(str(r.get("R", "")).lower(), []).append(r)
    return by, err


def assess_rule_errors(ctx, ab_rules, issue):
    """Assess's DCRLogErrors section: each Abstract rule's error logging and its rows (24 hours), with an issue per fault."""
    by, err = dcr_errors(ctx, [r["id"] for r in ab_rules])
    errors = {"read": not err, "rules": [], "rows": []}
    if err:
        warn("DCRLogErrors: " + err)
    for r in ab_rules:
        diag = rule_diag_settings(r["id"])
        state = None if diag is None else error_logging_of(diag, ctx.ws_path)
        rows = by.get(str(r["id"]).lower()) or []
        level, text = dcr_errors_verdict(rows, state) if not err else ("warn", unread_errors_text(state))
        # A query that failed counts nothing: the count is unknown (None, "could not read" in the report), never 0.
        errors["rules"].append({"rule": r["name"], "error_logging": state or "unknown",
                                "errors": None if err else sum(int(x["n"]) for x in rows), "release": release_stamp(r)})
        errors["rows"] += [{"rule": r["name"], "operation": x["Operation"], "count": x["n"], "sample": str(x["sample"])[:300]}
                           for x in rows]
        {"ok": ok, "warn": warn, "bad": bad}[level]("%s: %s" % (r["name"], text))
        for x in rows:
            issue("high", "errors", "%s: %s DCRLogErrors (%s) in 24 hours." % (r["name"], num(x["n"]), x["Operation"]),
                  "Read the sample; a column type or a transformation fault drops those rows.", str(x["sample"])[:300])
        # Error logging off or sent elsewhere is read from the rule's diagnostic settings, so it is reported whether or
        # not the query ran.
        if not rows and state != "on" and (not err or state in ("off", "elsewhere")):
            issue("medium", "errors", "%s: %s" % (r["name"], text), error_logging_fix(r["id"], ctx.ws_path, diag))
    return errors


def unread_errors_text(state):
    """What Assess says about a rule when DCRLogErrors could not be queried: the count is unknown, and what the rule's
    diagnostic settings say still stands."""
    text = "DCRLogErrors could not be read, so this rule's error count is unknown"
    if state == "off":
        return text + "; error logging is off for this rule (no diagnostic setting sends LogErrors), so refused rows leave no trace."
    if state == "elsewhere":
        return text + "; the rule sends its LogErrors to another destination, so read them there."
    return text + "."


def split_tables(names, outputs):
    """(table, table_SPLT) for each table a rule writes that has a split table: a Microsoft Sentinel data lake split rule
    sends the rows that do not match its condition to <table>_SPLT, which is kept in the lake."""
    return [(t, t + "_SPLT") for t in sorted(outputs) if t + "_SPLT" in names]


# The vendor each route writes into CommonSecurityLog, as a prefix of the vendor name with spaces and punctuation removed.
ROUTE_VENDOR = {"fortigate": "fortinet", "palo-syslog": "paloalto", "asa": "cisco", "ftd": "cisco", "sonicwall": "sonicwall"}
ASIM_TABLES = [t for t in READ_TABLES if t.startswith("ASim")]
NORMALIZED_Q = ("union withsource = SrcTable isfuzzy=true %s | where TimeGenerated > ago(1d) "
                "| where isempty(tostring(column_ifexists('AdditionalFields', dynamic({})).AbstractEventId)) "
                "| summarize n = count() by V = tolower(tostring(column_ifexists('EventVendor', ''))), SrcTable")
SOURCE_Q = ("CommonSecurityLog | where TimeGenerated > ago(1d) and CollectorHostName == 'Abstract' "
            "| summarize n = count() by V = tolower(DeviceVendor)")


def normalized_elsewhere(ctx, have):
    """Routes whose vendor reaches Microsoft's normalized (ASIM) tables while none of Abstract's rows reach
    CommonSecurityLog: what an ingest-time parser does when it keeps the normalized rows and drops the originals. Read from the data, since parser
    management has no API to read; the kit's own ASIM rows (with AbstractEventId) are not counted."""
    routes = sorted(r for r in have if r in ROUTE_VENDOR)
    if not routes:
        return []
    asim, err = ctx.la(NORMALIZED_Q % ", ".join(ASIM_TABLES))
    src, err2 = ctx.la(SOURCE_Q)
    if err or err2 or asim is None or src is None:
        return []
    squash = lambda x: re.sub(r"[^a-z0-9]", "", str(x).lower())
    out = []
    for lid in routes:
        key = ROUTE_VENDOR[lid]
        a = [r for r in asim if squash(r.get("V")).startswith(key)]
        s = sum(int(r.get("n") or 0) for r in src if squash(r.get("V")).startswith(key))
        n = sum(int(r.get("n") or 0) for r in a)
        if n and not s:
            out.append({"route": lid, "vendor": key, "asim_rows": n, "source_rows": s,
                        "tables": sorted({r.get("SrcTable") for r in a})})
    return out


def normalization_issue(n):
    """The issue for a normalized_elsewhere entry. The ASIM rows have no field that ties them to the route (the count
    compares vendors, not feeds), so the finding is inconclusive and says what to check, never that the route's rows moved."""
    return {"severity": "low", "area": "normalization", "evidence": "",
            "finding": "Route %s writes CommonSecurityLog and no Abstract row reached it in 24 hours, while %s %s rows without "
                       "Abstract's id reached %s. Inconclusive: those rows cannot be tied to this route and may come from "
                       "another %s feed. If they are this route's, a Microsoft ingest-time parser set to keep the normalized "
                       "rows and drop the originals would explain it (parser settings cannot be read through an API)."
                       % (n["route"], num(n["asim_rows"]), n["vendor"], ", ".join(n["tables"]), n["vendor"]),
            "fix": "Check whether another feed sends %s logs to this workspace, and whether this route's sources sent anything "
                   "today (Discover). If neither explains it, open the vendor's ingest-time parser in the Defender portal "
                   "(parser management) and check its setting: 'Original and normalized' keeps the CommonSecurityLog rows."
                   % n["vendor"]}


LOG_OPERATION_Q = ("_LogOperation | where TimeGenerated > ago(7d) | where Level != 'Info' "
                   "| summarize n = count(), Detail = take_any(Detail) by Operation, Level")
LOG_OPERATION_KINDS = [
    (("data collection", "daily limit", "overquota", "daily cap"), "Daily cap", "high",
     "the workspace daily cap was reached and data collection stopped; rows sent until the next reset are dropped",
     "Raise or remove the daily cap (workspace > Usage and estimated costs > Daily cap)."),
    (("ingestion rate",), "Ingestion rate", "high",
     "the workspace ingestion rate limit was crossed; Azure Monitor drops what it cannot take",
     "Spread the volume, or open a support case to raise the workspace rate limit."),
    (("column count", "maximum table column"), "Column limit", "high",
     "a table reached its column limit and the rows that needed more columns were dropped",
     "Read the detail for the table; send fewer distinct fields to it."),
    (("field content validation",), "Values trimmed", "medium",
     "values longer than the column limit were cut short",
     "Read the detail for the table and column that were cut."),
]


def log_operation_issues(rows):
    """Issues from _LogOperation rows: what the workspace itself dropped or cut (Info rows are left out)."""
    out = []
    for r in rows or []:
        if str(r.get("Level", "")).lower() == "info":
            continue
        text = ("%s %s" % (r.get("Operation", ""), r.get("Detail", ""))).lower()
        for needles, name, sev, what, fix in LOG_OPERATION_KINDS:
            if any(x in text for x in needles):
                out.append({"severity": sev, "area": "workspace", "finding": "%s: %s (%s times in 7 days)."
                            % (name, what, num(r.get("n"))), "fix": fix, "evidence": str(r.get("Detail", ""))[:300]})
                break
        else:
            out.append({"severity": "low", "area": "workspace", "finding": "Workspace notice: %s (%s, %s times in 7 days)."
                        % (r.get("Operation", ""), r.get("Level", ""), num(r.get("n"))),
                        "fix": "Read _LogOperation for the detail.", "evidence": str(r.get("Detail", ""))[:300]})
    return out


# ---------------------------------------------------------------- Sentinel health and audit
HEALTH_CATEGORIES = ["Analytics", "Automation", "DataConnectors", "CustomDetections"]


def health_base(ctx):
    return ctx.ws_path + "/providers/Microsoft.SecurityInsights/settings/SentinelHealth"


def health_state_of(settings, categories, ws):
    """What the SentinelHealth diagnostic settings send to this workspace: health (SentinelHealth) and audit
    (SentinelAudit, which Microsoft writes for analytics rules, through the Analytics category)."""
    on, name = set(), None
    for s in settings or []:
        p = s.get("properties") or {}
        if str(p.get("workspaceId") or "").lower() != str(ws or "").lower():
            continue
        name = name or s.get("name")
        on |= {x.get("category") for x in p.get("logs") or [] if x.get("enabled")}
        if any(x.get("enabled") and str(x.get("categoryGroup") or "").lower() in ("alllogs", "audit") for x in p.get("logs") or []):
            on |= set(categories)
    return {"health": bool(on & set(categories)), "audit": "Analytics" in on, "setting": name,
            "on": [x for x in categories if x in on], "missing": [x for x in categories if x not in on]}


def read_health(ctx):
    base = health_base(ctx)
    try:
        cats = [x["name"] for x in rest("get", mgmt(base + "/providers/Microsoft.Insights/diagnosticSettingsCategories",
                                                    DIAG_API)).get("value", []) if x.get("name")]
    except AzError:
        cats = []
    settings = rest("get", mgmt(base + "/providers/Microsoft.Insights/diagnosticSettings", DIAG_API)).get("value", [])
    return cats or list(HEALTH_CATEGORIES), settings


MAX_DIAG_SETTINGS = 5


def step_health(ctx, action="show", yes=False, report_dir="."):
    """Show whether Microsoft Sentinel health and audit are on for this workspace; 'on' turns every category on."""
    h1("H  Sentinel health and audit")
    cats, settings = read_health(ctx)
    st = health_state_of(settings, cats, ctx.ws_path)
    table([{"category": x, "state": "on" if x in st["on"] else "off"} for x in cats], ["category", "state"],
          ["Category", "Sent to this workspace"])
    kv("Health", "on (SentinelHealth)" if st["health"] else "off")
    kv("Audit", "on (SentinelAudit, analytics rules)" if st["audit"] else "off")
    info("SentinelHealth records each analytics rule run, automation rule and playbook run, and polling data connector "
         "(including codeless connectors such as the Abstract API connector). It does not cover the rows Abstract sends "
         "through the Data Collection Rule; the data-stopped rule watches those. SentinelHealth is free; SentinelAudit "
         "is billed as data ingestion.")
    if action in ("show", "list", None):
        return 0
    if action != "on":
        bad("health takes show or on.")
        return 2
    if not st["missing"]:
        ok("Every category is already on.")
        return 0
    # Only a setting that already sends to this workspace is extended. Any other setting keeps its destination: a setting
    # holds one Log Analytics workspace and a resource takes at most five settings
    # (learn.microsoft.com/azure/azure-monitor/data-collection/diagnostic-settings#destinations), so a new one is added.
    name = st["setting"]
    if not name:
        if len(settings) >= MAX_DIAG_SETTINGS:
            bad("SentinelHealth already has five diagnostic settings (%s), the most Azure allows, and none sends to this "
                "workspace. Nothing changed: point one of them at this workspace, or remove one, then run health on again."
                % ", ".join(str(x.get("name")) for x in settings))
            return 1
        name = free_setting_name("abstract-sentinel-health", settings)
        if name != "abstract-sentinel-health":
            info("abstract-sentinel-health sends to another destination and is kept as it is; %s is added for this "
                 "workspace." % name)
    cur = next((s for s in settings if s.get("name") == name), None)
    props = {k: v for k, v in ((cur or {}).get("properties") or {}).items() if v is not None}
    logs = [{"category": x.get("category"), "enabled": bool(x.get("enabled"))} if x.get("category")
            else {"categoryGroup": x.get("categoryGroup"), "enabled": bool(x.get("enabled"))} for x in props.get("logs") or []]
    for x in logs:
        if x.get("category") in cats:
            x["enabled"] = True
    logs += [{"category": x, "enabled": True} for x in cats if x not in {y.get("category") for y in logs}]
    props.update({"workspaceId": ctx.ws_path, "logs": logs})
    if not props.get("metrics"):
        props.pop("metrics", None)
    h2("Plan")
    kv("Setting", "%s (%s)" % (name, "extended" if cur else "created"))
    kv("Turns on", ", ".join(st["missing"]))
    if "Analytics" in st["missing"]:
        info("Analytics turns SentinelAudit on as well, which is billed as data ingestion.")
    if check_before(ctx, [("sentinel-health", ("write",), False)])["no"]:
        return stopped()
    if not (yes or confirm("Turn these on?")):
        warn("Nothing changed.")
        return 5
    bdir = os.path.join(report_dir, "health-backup-%s" % utc_stamp())
    os.makedirs(bdir, exist_ok=True)
    save_backup(os.path.join(bdir, "sentinel-health-settings.json"), settings)
    try:
        rest("put", mgmt(health_base(ctx) + "/providers/Microsoft.Insights/diagnosticSettings/" + name, DIAG_API),
             {"properties": props})
    except AzError as e:
        explain(ctx, e, cid="sentinel-health")
        return 1
    ok("Turned on: %s. What was there before is saved in %s" % (", ".join(st["missing"]), bdir))
    return 0


# ---------------------------------------------------------------- table plan and retention
PLANS = ("Analytics", "Basic", "Auxiliary")
_grid = table                      # step_tables takes a parameter named table


def workspace_tables(ctx):
    out, url = [], mgmt(ctx.ws_path + "/tables", TABLES_API)
    while url:
        r = rest("get", url)
        out += r.get("value", [])
        url = r.get("nextLink")
    return out


def abstract_tables(ctx):
    """The tables Abstract's rules write, and Abstract's own custom tables: plan, analytics and total retention, and
    whether each retention is the inherited default. When the subscription's rules cannot be listed, the connected rule
    alone names the tables (said, and its 'written by' marks what could not be read)."""
    try:
        rules, partial = abstract_rules(ctx), False
    except AzError as e:
        warn("The Data Collection Rules in this subscription could not be listed (%s): the tables come from the connected "
             "rule and Abstract's own tables, and Written by names the connected rule alone." % last_line(e))
        rules, partial = ([ctx.live] if ctx.live else []), True
    wanted = {}
    for r in rules:
        for f in (r.get("properties") or {}).get("dataFlows") or []:
            s = str(f.get("outputStream") or "")
            if "-" in s:
                wanted.setdefault(s.split("-", 1)[1], set()).add(r.get("name"))
    rows = []
    for t in workspace_tables(ctx):
        n = t.get("name")
        if n not in wanted and not re.fullmatch(r"Abstract\w*_CL", str(n)):
            continue
        p = t.get("properties") or {}
        rows.append({"table": n, "plan": p.get("plan"), "retention": p.get("retentionInDays"),
                     "total": p.get("totalRetentionInDays"),
                     "retention_default": bool(p.get("retentionInDaysAsDefault")),
                     "total_default": bool(p.get("totalRetentionInDaysAsDefault")),
                     "defaults": "yes" if p.get("retentionInDaysAsDefault") and p.get("totalRetentionInDaysAsDefault") else "no",
                     "written_by": ", ".join(sorted(wanted.get(n, []))) or ("could not read" if partial else "-")})
    return sorted(rows, key=lambda r: r["table"])


# Reads of a table after a change, and seconds between them (five minutes at most). Tables - Update can answer 202 Accepted
# and finish later; the table's provisioningState is Updating or InProgress until it is Succeeded
# (learn.microsoft.com/rest/api/loganalytics/tables/update?view=rest-loganalytics-2022-10-01).
TABLE_WAIT = (31, 10)
TABLE_BUSY = ("updating", "inprogress")


def _sleep(seconds):
    time.sleep(seconds)


def wait_for_table(url, change=None):
    """The table's properties once Azure has finished with it and the change shows, or the last read when that has not
    happened within TABLE_WAIT. A read can say Succeeded before the new values show, so a read without them is read again."""
    tries, every = TABLE_WAIT
    p = {}
    for i in range(max(1, tries)):
        if i:
            _sleep(every)
        p = (rest("get", url) or {}).get("properties") or {}
        if (str(p.get("provisioningState") or "").lower() not in TABLE_BUSY
                and not (change and table_change_missing(change, p))):
            break
    return p


def table_change_missing(change, after):
    """The requested settings a table does not have after the change. -1 asks for the inherited default, so its *AsDefault
    flag must be true; a number asks for that value set on the table (its flag false)."""
    out = []
    for k, v in change.items():
        if k == "plan":
            if after.get("plan") != v:
                out.append("plan is %s, not %s" % (after.get("plan"), v))
            continue
        inherited = after.get(k.replace("InDays", "InDaysAsDefault"))
        if v == -1 and inherited is not True:
            out.append("%s is %s set on the table, not the default" % (k, after.get(k)))
        elif v != -1 and (after.get(k) != v or inherited is True):
            out.append("%s is %s%s, not %s" % (k, after.get(k), " (inherited)" if inherited else "", v))
    return out


def same_retention(requested, value, inherited):
    """True when a requested retention is already what the table has: -1 when it inherits, a number when that number is
    set on the table itself (an inherited 90 follows a later change to the default; a set 90 does not)."""
    return bool(inherited) if requested == -1 else (requested == value and not inherited)


def retention_after(cur, change, workspace_days):
    """(analytics, total) days a table keeps after the change, None where it cannot be told here. Per Microsoft: retention
    -1 inherits the workspace retention, total -1 is the analytics retention (no long-term period), and a total that is
    itself the default follows the analytics retention."""
    r = change.get("retentionInDays")
    ret = cur["retention"] if r is None else (workspace_days if r == -1 else r)
    tot = change.get("totalRetentionInDays")
    if "plan" in change and tot is None and cur.get("total_default"):
        return ret, None                                # a new plan's default retention is not read here
    if (tot is None and cur.get("total_default") and isinstance(ret, int) and isinstance(cur["retention"], int)
            and ret < cur["retention"]):
        # Microsoft's two pages read differently here: Tables - Update says a default total follows the table retention,
        # the retention article's example lowers analytics from 180 to 90 days with the total staying 180
        # (learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure). Say it can shorten, not that it does.
        return ret, None
    if tot is None:
        total = ret if cur.get("total_default") else cur["total"]
    else:
        total = ret if tot == -1 else tot
    if isinstance(ret, int) and isinstance(total, int):
        total = max(total, ret)
    return ret, total if isinstance(total, int) else None


def workspace_retention(ctx):
    try:
        return ((rest("get", mgmt(ctx.ws_path, TABLES_API)) or {}).get("properties") or {}).get("retentionInDays")
    except AzError:
        return None


def step_tables(ctx, action="list", table=None, plan=None, retention=None, total=None, yes=False, report_dir="."):
    """List the Abstract tables with plan and retention, or change one table with a PATCH (a PUT resets retention)."""
    h1("T  Tables: plan and retention")
    rows = abstract_tables(ctx)
    _grid(rows, ["table", "plan", "retention", "total", "defaults", "written_by"],
                       ["Table", "Plan", "Analytics days", "Total days", "Workspace default", "Written by"])
    if action in ("list", None):
        info("Change one: tables set --table NAME [--plan Analytics|Basic|Auxiliary] [--retention 4-730|-1] "
             "[--total-retention 4-4383|-1]")
        return 0
    if action != "set":
        bad("tables takes list or set.")
        return 2
    cur = {r["table"]: r for r in rows}.get(table)
    if not cur:
        bad("Name one of the tables above: --table NAME.")
        return 2
    change, problems = {}, []
    if plan is not None:
        if plan not in PLANS:
            problems.append("--plan takes %s (got %s)." % (", ".join(PLANS), plan))
        elif plan != cur["plan"]:
            change["plan"] = plan
    if retention is not None:
        if not (retention == -1 or 4 <= retention <= 730):
            problems.append("--retention takes 4 to 730 days, or -1 for the workspace default (got %s)." % retention)
        elif (change.get("plan") or cur["plan"]) != "Analytics":
            problems.append("Analytics retention is read-only on the %s plan; set --total-retention instead."
                            % (change.get("plan") or cur["plan"]))
        elif not same_retention(retention, cur["retention"], cur.get("retention_default")):
            change["retentionInDays"] = retention
    if total is not None:
        if not (total == -1 or 4 <= total <= 4383):
            problems.append("--total-retention takes 4 to 4383 days, or -1 for the analytics retention (got %s)." % total)
        elif not same_retention(total, cur["total"], cur.get("total_default")):
            change["totalRetentionInDays"] = total
    if plan is None and retention is None and total is None:
        problems.append("Name a change: --plan, --retention or --total-retention.")
    for p in problems:
        bad(p)
    if problems:
        return 2
    if not change:
        ok("%s already has those values." % table)
        return 0
    h2("Plan")
    ws_days = workspace_retention(ctx) if change.get("retentionInDays") == -1 else None
    new_ret, new_total = retention_after(cur, change, ws_days)
    was = {"plan": cur["plan"], "retentionInDays": cur["retention"], "totalRetentionInDays": cur["total"]}
    then = {"retentionInDays": new_ret, "totalRetentionInDays": new_total}

    def shown(k, v):
        if v != -1:
            return v
        return "-1 (default%s)" % (", %s days" % then[k] if isinstance(then.get(k), int) else "")
    _grid([{"setting": k, "now": was[k], "then": shown(k, v)} for k, v in change.items()], ["setting", "now", "then"])
    if not re.fullmatch(r"Abstract\w*_CL", table):
        warn("%s holds the rows of every source that writes it, Abstract's and others': the change applies to all of them." % table)
    if "plan" in change:
        info("Microsoft allows one plan change per table per week. On Basic or Auxiliary, analytics rules and alerts "
             "stop reading the table and queries are billed.")
    # Total retention decides when data is removed: shortening it removes the older data 30 days after the change
    # (learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure). Analytics retention alone moves data to
    # long-term retention and removes nothing.
    shorter = False
    if new_total is None:
        shorter = True
        warn("This can shorten total retention: what %s keeps after the change could not be read here (a default follows "
             "another setting). Azure Monitor removes data older than the new total retention 30 days after the change; "
             "setting it back before then keeps it." % table)
    elif isinstance(new_total, int) and isinstance(cur["total"], int) and new_total < cur["total"]:
        shorter = True
        warn("This shortens total retention from %s to %s days. Azure Monitor removes data older than %s days 30 days after "
             "the change; setting it back before then keeps it." % (cur["total"], new_total, new_total))
    if (isinstance(new_ret, int) and isinstance(cur["retention"], int) and new_ret < cur["retention"]
            and not shorter and cur["plan"] == "Analytics"):
        info("Rows older than %s days move to long-term retention: kept, but analytics rules and ordinary queries no longer "
             "read them (a search job does)." % new_ret)
    if check_before(ctx, [("table-settings", ("write",), False, "%s/tables/%s" % (ctx.ws_path, table))])["no"]:
        return stopped()
    if not (yes or confirm("Change %s?" % table, typed=table if shorter else None)):
        warn("Nothing changed.")
        return 5
    url = mgmt("%s/tables/%s" % (ctx.ws_path, table), TABLES_API)
    before = rest("get", url)
    bdir = os.path.join(report_dir, "tables-backup-%s" % utc_stamp())
    os.makedirs(bdir, exist_ok=True)
    save_backup(os.path.join(bdir, table + ".json"), before)
    try:
        rest("patch", mgmt("%s/tables/%s" % (ctx.ws_path, table), TABLES_API), {"properties": change})
    except AzError as e:
        explain(ctx, e, cid="table-settings")
        info("Nothing changed. What the table held is saved in " + bdir, indent=6)
        return 1
    after = wait_for_table(url, change)
    state = str(after.get("provisioningState") or "")
    if state.lower() in TABLE_BUSY:
        warn("Azure accepted the change to %s and is still applying it (provisioningState %s after %d reads, %d seconds "
             "apart). Run tables list later to see the result. What was there before is saved in %s"
             % (table, state, TABLE_WAIT[0], TABLE_WAIT[1], bdir))
        return 3
    missing = table_change_missing(change, after)
    if missing:
        bad("Azure finished with %s (provisioningState %s) but the change did not take effect: %s. What was there before "
            "is saved in %s" % (table, state or "not given", "; ".join(missing), bdir))
        return 1
    ok("%s: plan %s, analytics %s days, total %s days. What was there before is saved in %s"
       % (table, after.get("plan"), after.get("retentionInDays"), after.get("totalRetentionInDays"), bdir))
    return 0


# ======================================================================= content, installed resource by resource
# The template's content as plain resources (content/direct in the template folder, shipped beside this file): each item
# is one PUT with {placeholders}. No deployment is created, so this works where templates cannot be run.
def bundle_dir(arg=None):
    if arg:
        return arg
    if CATALOG.get("content"):
        return CATALOG["content"]
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (os.path.join(here, "content-direct"), os.path.join(here, "direct")):
        if os.path.exists(os.path.join(d, "index.json")):
            return d
    return os.path.join(here, "content-direct")


def load_bundle(d):
    idx = json.load(open(os.path.join(d, "index.json")))
    items = []
    for e in idx.get("items", []):
        f = os.path.join(d, e["file"]) if e.get("file") else None
        body = json.load(open(f)) if f and os.path.exists(f) else e
        items.append(dict(e, **{k: v for k, v in body.items() if k not in e}))
    return idx, items


TOKEN = re.compile(r"\{([A-Za-z][A-Za-z0-9_.-]*)\}")


def fill(obj, values):
    """Replace {name} tokens. A string that is exactly one token takes the value's own type (bool, number, list)."""
    if isinstance(obj, dict):
        return {k: fill(v, values) for k, v in obj.items()}
    if isinstance(obj, list):
        return [fill(v, values) for v in obj]
    if isinstance(obj, str):
        m = TOKEN.fullmatch(obj)
        if m and m.group(1) in values:
            return values[m.group(1)]
        return TOKEN.sub(lambda m: as_text(values[m.group(1)]) if m.group(1) in values else m.group(0), obj)
    return obj


def as_text(v):
    """A value written inside a longer string (a query, a path): true or false lowercase, a list or object as compact
    JSON, so KQL reads dynamic(["csl-acs"]) and let storeOnce = false; anything else as it is."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, dict)):
        return json.dumps(v, separators=(",", ":"))
    return "" if v is None else str(v)


def item_values(ctx, item, sets):
    p = ctx.ws_path.split("/")
    v = {"subscriptionId": p[2], "resourceGroup": p[4], "workspace": p[8], "workspaceResourceId": ctx.ws_path,
         "workspaceId": ctx.ws_path, "customerId": ctx.cid, "location": ctx.live["location"]}
    if "{tenantId}" in json.dumps(item.get("body") or {}):
        tenant = tenant_of(ctx, p[2])
        if tenant:                               # unread: the token stays in the body, and item_ready refuses the item
            v["tenantId"] = tenant
    for name, spec in (item.get("parameters") or {}).items():
        v[name] = spec.get("default") if isinstance(spec, dict) else spec
    for k, val in sets.items():
        iid, _, name = k.rpartition(".")
        if iid in ("", item["id"]):
            v[name] = val
    v = resolve_values(v)
    # A workbook's name is ARM's guid(workspace, content id): uuid5 of the documented namespace and the parts joined by '-'.
    made = False
    for name, spec in (item.get("parameters") or {}).items():
        if isinstance(spec, dict) and spec.get("uuid5") and v.get(name) is None:
            u = spec["uuid5"]
            v[name] = str(uuid.uuid5(uuid.UUID(u["namespace"]), fill(u["name"], v)))
            made = True
    # contentProductId: the value the workspace already has, else a stable one (ARM's uniqueString cannot be reproduced).
    if "contentProductId" in (item.get("parameters") or {}) and v.get("contentProductId") is None:
        v["contentProductId"] = content_product_id(ctx, item, v)
        made = True
    return resolve_values(v) if made else v


def content_product_id(ctx, item, values):
    cache = ctx.__dict__.setdefault("_cpid", {})
    if item["id"] not in cache:
        cur = None
        try:
            cur = rest("get", "https://management.azure.com" + fill(item["path"], dict(values, contentProductId="")))
        except AzError:
            cur = None
        have = ((cur or {}).get("properties") or {}).get("contentProductId")
        cache[item["id"]] = have or "abstract-security-%s-%s" % (
            item.get("kind", "item").lower(), hashlib.sha256((ctx.ws_path.lower() + "|" + item["id"]).encode()).hexdigest()[:13])
    return cache[item["id"]]


def resolve_values(v):
    """Fill tokens inside the values themselves before the body (a default such as a rule id list may hold {subscriptionId}),
    a few passes deep, so the item body never receives a value that still carries a token."""
    for _ in range(5):
        nxt = {k: fill(val, v) for k, val in v.items()}
        if nxt == v:
            break
        v = nxt
    return v


def parse_sets(pairs):
    out = {}
    for s in pairs or []:
        if "=" not in s:
            raise SystemExit("--set takes ITEM.NAME=VALUE (got %s)" % s)
        k, val = s.split("=", 1)
        try:
            out[k] = json.loads(val)
        except ValueError:
            out[k] = val
    return out


def item_sha(item):
    """The catalog's version of an item: a hash of the item as the catalog holds it, before any value is filled."""
    return hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()[:12]


def write_state(state):
    """Write the folder's record in one step (a temporary file, then a rename), so an interrupt leaves the old record or
    the new one, never half of one."""
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(dict(state, **{"tool": VERSION}), f, indent=2)
    os.replace(tmp, STATE_FILE)


def token_value(live, body, name):
    """The value live holds where body has the token {name}, or None when body has no such token or live lacks it."""
    tok = "{%s}" % name
    if body == tok:
        return live
    pairs = []
    if isinstance(body, dict) and isinstance(live, dict):
        pairs = [(v, live.get(k)) for k, v in body.items()]
    elif isinstance(body, list) and isinstance(live, list):
        pairs = list(zip(body, live))
    for b, l in pairs:
        got = token_value(l, b, name)
        if got is not None:
            return got
    return None


def enabled_change(item, vals, sets, cur):
    """(now, then, asked) for an item's on/off switch ({enabled}), or None when it has none. A reinstall keeps the value
    the installed rule has, so a rule someone turned on stays on; --set ITEM.enabled=... changes it on purpose."""
    if "enabled" not in (item.get("parameters") or {}):
        return None
    now = token_value(cur, item["body"], "enabled") if cur is not None else None
    asked = any(k.rpartition(".")[2] == "enabled" and k.rpartition(".")[0] in ("", item["id"]) for k in sets or {})
    then = vals.get("enabled") if (asked or now is None) else now
    return now, then, asked


def is_on(v):
    return v is True or str(v).lower() == "true"


def body_sha(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:12]


def project(live, shape):
    """live cut down to the keys shape has, so what Azure adds (ids, etags, system data) does not count as a change."""
    if isinstance(shape, dict) and isinstance(live, dict):
        return {k: project(live.get(k), v) for k, v in shape.items()}
    if isinstance(shape, list) and isinstance(live, list) and len(shape) == len(live):
        return [project(a, b) for a, b in zip(live, shape)]
    return live


# Which built-in routes build from each of the template's routes (KIT): a change to one changes these.
KIT_USERS = {"csl-cef": ["cef"], "csl-acs": ["fortigate", "asa"], "asim-alert": ["findings"]}


def catalog_diff(cur, nxt, key):
    """(new, changed, removed) ids between two {id: thing} maps, compared by key(thing)."""
    new = sorted(set(nxt) - set(cur))
    gone = sorted(set(cur) - set(nxt))
    changed = sorted(x for x in set(cur) & set(nxt) if key(cur[x]) != key(nxt[x]))
    return new, changed, gone


def route_key(e):
    return hashlib.sha256(json.dumps([e.get("switchKql"), e.get("selectKql"), e.get("transformKql"), e.get("status")],
                                     sort_keys=True).encode()).hexdigest()


def catalog_routes(e):
    """The routes of a vendor catalog entry as this tool names them. The catalog names the template's routes (csl-cef);
    this tool's route for the same events has its own id (cef), and an entry can name several (asa,ftd)."""
    ids = [x.strip() for x in str(e.get("option") or e.get("route") or "").split(",") if x.strip()]
    return [r for i in ids for r in (KIT_USERS.get(i) or [i])]


def vendor_rows(discovery, catalog):
    """For each source Discover saw: its catalog entry (solution, tier, status) and the route for it, or none.

    A source is matched on what Discover measured of it, not on its name alone: a catalog entry whose route takes CEF
    lines is not the entry of a source that sends none, and among the entries of one vendor the one whose route
    Discover itself names for the source comes before the others. The route shown is Discover's when it names one (the
    route that takes these events as they arrive), else the entry's, in this tool's route ids."""
    entries = (catalog or {}).get("entries") or []
    squash = lambda x: re.sub(r"[^a-z0-9]", "", str(x).lower())
    out = []
    for d in discovery or []:
        v, p = squash(d["vendor"]), squash(d["product"])
        lanes = [x for x in d.get("lanes") or [] if x != "findings"]
        no_cef = d.get("cef") == 0 and bool(d.get("events"))          # measured: none of its events arrive as CEF
        best, rank = None, None
        for n, e in enumerate(entries):
            sel = [tuple(squash(y) for y in x.split("/", 1)) for x in e.get("abstractSelector") or [] if "/" in x]
            dv = [squash(x) for x in (e.get("filters") or {}).get("DeviceVendor") or []]
            dp = [squash(x) for x in (e.get("filters") or {}).get("DeviceProduct") or []]
            routes = catalog_routes(e)
            shared = [r for r in routes if r in lanes]
            exact = (v, p) in sel
            if not (exact or (v in dv and (not dp or p in dp or shared))):
                continue
            if e.get("tier") == "cef" and no_cef and not exact:
                continue
            key = (0 if exact else 1, 0 if shared else 1, 0 if (dp and p in dp) else 1, 0 if routes else 1, n)
            if rank is None or key < rank:
                best, rank = e, key
        # With no answer from Discover for the source, the catalog's own value is shown as it is.
        named = [x.strip() for x in str(best.get("option") or best.get("route") or "").split(",") if x.strip()] if best else []
        # The status shown is that of the route shown: a tool route's own, else the catalog entry's (one route, one status).
        shown = lanes if (best and lanes) else named
        status = ", ".join({status_text(LANES[x]["status"]): LANES[x]["status"] for x in reversed(shown)}.get(t)
                           for t in dict.fromkeys(status_text(LANES[x]["status"]) for x in shown)) if shown and all(
            x in LANES for x in shown) else (best.get("status", "") if best else "")
        out.append({"vendor": d["vendor"], "product": d["product"], "events": num(total_of(d)),
                    "solution": best["name"] if best else "not in the catalog",
                    "tier": best.get("tier", "") if best else "", "status": status,
                    "route": ",".join(lanes if (best and lanes) else named)})
    return out


def route_offers(discovery, have):
    """[(source, route)] a rule could still take: for each source, the routes Discover names for it as it arrives that
    are not on the rule and that take no events a route on the rule already takes. This is the one place an offer comes
    from. A vendor catalog's route name is never compared with the rule's routes: it names the template's routes, and
    it knows nothing of the format a source arrives in (the false offers of 2026-12-20 and 2026-12-21)."""
    out = []
    on_rule = [x for x in have if x not in ("cef", "findings")]
    for d in discovery or []:
        all_cef = d.get("cef") is not None and bool(d.get("events")) and d["cef"] >= d["events"]
        for r in d.get("lanes") or []:
            if r == "findings" or r in have or r not in LANES:
                continue
            if all_cef and r != "cef":
                continue                                   # measured: all of it CEF, which this route does not take
            if r != "cef" and any(r in pair for pair in overlaps(on_rule + [r])):
                continue                                   # another name for events a route on the rule takes
            out.append((d, r))
    return out


def step_check(ctx, report_dir="."):
    """What is new or changed since this rule and this workspace were set up: the tool, the routes on the rule, the
    routes and vendors in the newest catalog, and the content this tool installed. It reads; it changes nothing."""
    h1("U  Check for updates")
    found = []
    nxt_ver = os.environ.get("ABSTRACT_SENTINEL_NEXT_VERSION", "")
    nxt = read_catalog(os.environ.get("ABSTRACT_SENTINEL_CATALOG_NEXT", ""))
    kv("This tool", "%s (catalog: %s)" % (VERSION, CATALOG["source"]))
    stamp = release_stamp(ctx.live)
    kv("Template", "deployed by template release %s" % stamp if stamp else
       "deployed by a template release before 1.3.0 (no abstract-sentinel-release tag on the rule)")
    for n in CATALOG["notes"] + nxt["notes"]:
        warn(n)
    if nxt_ver:
        warn("abstract-sentinel %s is out. Its routes, vendors and content are compared below; to use them, update "
             "the tool: abstract-sentinel update" % nxt_ver)
        found.append("tool %s" % nxt_ver)
    elif os.environ.get("ABSTRACT_SENTINEL_CATALOG_NEXT") is not None and nxt["dir"]:
        label = os.environ.get("ABSTRACT_SENTINEL_CHANNEL_LABEL", "")
        ok("These are the newest routes, vendors and content%s, read this run." % (" (%s)" % label if label else ""))
    else:
        info("The branch could not be read at a commit, so this shows the catalog this run read.")

    h2("Routes on this rule")
    have = lanes_in(ctx.live["properties"]["dataFlows"])
    owned = owned_marks(ctx.live)
    sel = [x for x in ORDER if x in have]
    if not owned:
        info("This tool has not changed the rule yet, so it has no routes of its own to compare.")
    else:
        gone = owned - live_marks(ctx.live)
        if gone:
            warn("%d of the %d dataflows or exclusion lines this tool added have been changed or removed outside it "
                 "since Apply. Plan leaves a changed dataflow as it is; compare it with the backup before Apply."
                 % (len(gone), len(owned)))
            found.append("routes changed outside this tool: %d" % len(gone))
        res = build(ctx, sel)
        stale = sorted({i for ids, _, f in res["lanes"] for i in ids if flow_hash(f) not in owned})
        if stale:
            warn("This version builds %s differently from what the rule holds. Plan shows the change; Apply makes it."
                 % ", ".join(stale))
            found.append("routes on the rule: " + ", ".join(stale))
        else:
            mine = added_routes(ctx.live)
            ok("The routes this tool added match what this version builds: %s" % (", ".join(x for x in ORDER if x in mine) or "none"))
            theirs = [x for x in sel if x not in mine]
            if theirs:
                info("Also on the rule, and not this tool's to compare: %s (the template's, or an earlier change)." % ", ".join(theirs))

    h2("Routes in the catalog")
    cur_r, cur_kit, since = data_entries(), KIT, "in the newest release"
    # Live from main, the newest catalog is this run's own, so it is compared with the catalog this in-place folder last
    # set the rule up with (ABSTRACT_SENTINEL_CATALOG_BASE; empty when none is recorded yet).
    base_env = os.environ.get("ABSTRACT_SENTINEL_CATALOG_BASE")
    base = read_catalog(base_env) if base_env else None
    if base_env is not None and not (base and base["routes"]):
        info("No earlier catalog is recorded for this rule here, so routes added on main since it was set up cannot be "
             "listed yet. This run records one; the next check compares against it.")
    elif nxt["routes"]:
        if base:
            cur_r, cur_kit, since = data_entries(base["routes"].get("inplace") or {}), base["routes"].get("kit") or {}, "since this rule was last set up here"
        new, changed, gone = catalog_diff(cur_r, data_entries(nxt["routes"].get("inplace") or {}), route_key)
        # The built-in routes build from the template's own routes (kit): a change there changes those routes.
        _, kit_changed, _ = catalog_diff(cur_kit, nxt["routes"].get("kit") or {}, lambda e: json.dumps(e, sort_keys=True))
        changed = sorted(set(changed) | {r for k in kit_changed for r in KIT_USERS.get(k, [k])})
        rows = [{"route": x, "state": "new %s" % since} for x in new]
        rows += [{"route": x, "state": "changed %s" % since} for x in changed]
        rows += [{"route": x, "state": "no longer in the catalog %s (left as it is)" % since} for x in gone]
        if rows:
            table(rows, ["route", "state"], ["Route", "State"])
            found += ["route %s" % r["route"] for r in rows]
        else:
            ok("No route was added or changed %s." % since)
    info("%d routes in this catalog: %s" % (len(ORDER), ", ".join(ORDER)))

    h2("Vendors")
    cat = nxt["vendors"] or VENDOR_CATALOG
    if not cat:
        info("This release carries no vendor catalog.")
    else:
        if getattr(ctx, "discovery", None) is None:
            step_discover(ctx)
        rows = vendor_rows(getattr(ctx, "discovery", None), cat)
        if rows:
            table(rows, ["vendor", "product", "events", "solution", "tier", "status", "route"],
                  ["Vendor", "Product", "Events/24h", "Microsoft solution", "Tier", "Status", "Route"])
            for d, r in route_offers(getattr(ctx, "discovery", None), have):
                info("%s %s: route %s is available (%s)." % (d["vendor"], d["product"], r, status_text(LANES[r]["status"])))
                found.append("vendor %s %s: route %s" % (d["vendor"], d["product"], r))
        cnt = cat.get("counts") or {}
        if cnt:
            info("The catalog lists %s vendors: %s." % (cnt.get("vendors", "?"), ", ".join(
                "%s %s" % (v, k) for k, v in sorted((cnt.get("byStatus") or {}).items()))))

    h2("Content")
    d = CATALOG.get("content") or ""
    if not d:
        info("This release carries no content bundle.")
    else:
        _, items = load_bundle(d)
        cur_i = {i["id"]: i for i in items if i.get("id")}
        if nxt["content"]:
            _, n_items = load_bundle(nxt["content"])
            new, changed, gone = catalog_diff(cur_i, {i["id"]: i for i in n_items if i.get("id")}, item_sha)
            for label, ids in (("new in the newest release", new), ("changed in the newest release", changed),
                               ("no longer in the newest release (left installed)", gone)):
                if ids:
                    info("%s: %s" % (label[0].upper() + label[1:], ", ".join(ids)))
                    found += ["content %s" % x for x in ids]
        state = json.load(open(STATE_FILE)) if os.path.exists(STATE_FILE) else {}
        rows = []
        for path, e in created_ledger(state).items():
            i = cur_i.get(e["id"])
            st = "installed here"
            if i is None:
                st = "not in this catalog"
            elif e.get("src") and e["src"] != item_sha(i):
                st = "update available"
            try:
                live = rest("get", "https://management.azure.com" + e["path"])
                if i is not None and e.get("sha"):
                    body = fill(i["body"], item_values(ctx, i, e.get("sets") or {}))
                    if body_sha(project(live, body)) != e["sha"]:
                        moved = changed_outside_text(i)
                        st = moved if st == "installed here" else st + "; " + moved
            except AzError as err:
                st = "not found in Azure" if not_found(err) else "could not be read"
            rows.append({"item": e["id"], "state": st})
            if st != "installed here":
                found.append("content %s: %s" % (e["id"], st))
        if rows:
            table(rows, ["item", "state"], ["Installed by this tool", "State"])
        else:
            info("This folder holds no record of content this tool installed, so no item is compared here. Content "
                 "installed by the template, or by this tool from another folder, is not compared item by item: "
                 "abstract-sentinel updates compares the installed package version with this release's.")

    h2("Result")
    if found:
        warn("%d update%s to look at." % (len(found), "" if len(found) == 1 else "s"))
        return 3
    ok("Everything this tool manages is current.")
    return 0


def created_ledger(state):
    """The content this tool created, keyed by full resource id (lowercase). An older ledger keyed by item id is read
    by the resource id it recorded."""
    out = {}
    for k, v in (state.get("content_installed") or {}).items():
        if isinstance(v, str):
            out[v.lower()] = {"id": k, "path": v}
        elif isinstance(v, dict) and v.get("path"):
            out[v["path"].lower()] = v
    return out


def not_found(e):
    """True when an Azure error says the resource does not exist. ARM names it NotFound (ResourceNotFound, ...) or 404;
    for a missing saved search az rest prints just 'ERROR: Not Found' (measured on a lab workspace, 2026-12-20)."""
    t = str(e)
    return "NotFound" in t or "404" in t or "was not found" in t or bool(re.search(r"(?m)^(?:ERROR: )?Not Found\s*$", t))


def content_state(ctx, item, values):
    path = fill(item["path"], values)
    try:
        cur = rest("get", "https://management.azure.com" + path)
        return "installed", cur, path
    except AzError as e:
        if not_found(e):
            return "not installed", None, path
        return "unknown: " + last_line(e), None, path


SECURITY_INSIGHTS_APP = "98785600-1bb7-4fb9-b9fa-19afe2c8a360"       # Azure Security Insights (Microsoft Sentinel)
AUTOMATION_CONTRIBUTOR = "f4c81013-99ee-4d62-a7ee-b3f1f648599a"      # Microsoft Sentinel Automation Contributor


def tenant_of(ctx, sub):
    """The Microsoft Entra tenant of the workspace's subscription (an automation rule's RunPlaybook names it)."""
    cache = ctx.__dict__.setdefault("_tenant", {})
    if sub not in cache:
        try:
            cache[sub] = rest("get", mgmt("/subscriptions/%s" % sub, "2022-12-01")).get("tenantId")
        except AzError:
            cache[sub] = None
    return cache[sub]


def automation_grant(ctx, rg):
    """True when Azure Security Insights holds Microsoft Sentinel Automation Contributor on rg (or above it), False when
    it does not, None when that cannot be read. Without it Azure refuses an automation rule that runs a playbook there."""
    cache = ctx.__dict__.setdefault("_grant", {})
    if rg.lower() not in cache:
        try:
            sp = rest("get", "https://graph.microsoft.com/v1.0/servicePrincipals(appId='%s')?$select=id" % SECURITY_INSIGHTS_APP)
            got = rest("get", mgmt(rg + "/providers/Microsoft.Authorization/roleAssignments?$filter="
                                   + urllib.parse.quote("principalId eq '%s'" % sp.get("id")), "2022-04-01")).get("value", [])
        except AzError:
            cache[rg.lower()] = None
            return None
        cache[rg.lower()] = any(
            str((a.get("properties") or {}).get("roleDefinitionId", "")).lower().endswith(AUTOMATION_CONTRIBUTOR)
            and rg.lower().startswith(str((a.get("properties") or {}).get("scope") or rg).lower().rstrip("/"))
            for a in got)
    return cache[rg.lower()]


def item_ready(ctx, item, vals, by_id):
    """(values, problem): what an item needs before it is written. The items it needs must be in the workspace; a playbook
    it runs must exist where the rule points, and Sentinel needs Automation Contributor on that playbook's group; a list
    parameter marked installed keeps the resources that exist (the analytics rules an automation rule reads), and none
    is a stop."""
    body = fill(item.get("body") or {}, vals)
    runs = [str((a.get("actionConfiguration") or {}).get("logicAppResourceId") or "")
            for a in (body.get("properties") or {}).get("actions") or [] if a.get("actionType") == "RunPlaybook"]
    for n in [x.strip() for x in str(item.get("needs") or "").split(",") if x.strip()]:
        dep = by_id.get(n)
        if dep is None or (runs and dep.get("kind") == "playbook"):
            continue                                  # a playbook it runs is checked where the rule points, below
        st, _, _ = content_state(ctx, dep, item_values(ctx, dep, {}))
        if st != "installed":
            how = ("install it with the template's playbooks (abstract-sentinel playbooks install)"
                   if dep.get("delivery") == "template" or not dep.get("direct", True)
                   else "install it before this one: content install --items %s" % n)
            return vals, "it needs %s (%s), which is %s in this workspace; %s." % (dep.get("label", n), n, st, how)
    for la in runs:
        if la.count("/") < 8:
            return vals, "its playbook id %s is not a full resource id." % la
        rg, name = "/".join(la.split("/")[:5]), la.rstrip("/").split("/")[-1]
        try:
            rest("get", mgmt(la, "2019-05-01"))
        except AzError as e:
            if not_found(e):
                return vals, ("it runs the playbook %s, which is not in resource group %s. Install it with the template's "
                              "playbooks (abstract-sentinel playbooks install), or name the group it is in: --set "
                              "%s.playbookResourceGroup=<group>." % (name, rg.split("/")[-1], item["id"]))
            warn("%s: the playbook %s could not be read (%s); Azure answers when the rule is written."
                 % (item["id"], name, last_line(e)))
        g = automation_grant(ctx, rg)
        if g is False:
            return vals, ("Microsoft Sentinel cannot run playbooks in %s: Azure Security Insights does not hold Microsoft "
                          "Sentinel Automation Contributor there, and Azure refuses the rule without it. Ask an Owner: az role "
                          "assignment create --assignee %s --role 'Microsoft Sentinel Automation Contributor' --scope %s, "
                          "or abstract-sentinel playbooks install --items automation-grant --grant-automation-role."
                          % (rg.split("/")[-1], SECURITY_INSIGHTS_APP, rg))
        if g is None:
            warn("%s: Sentinel's permission on %s could not be read; Azure answers when the rule is written." % (item["id"], rg))
    if "{tenantId}" in json.dumps(body):
        return vals, "the tenant of subscription %s could not be read." % vals.get("subscriptionId")
    vals = dict(vals)
    for name, spec in (item.get("parameters") or {}).items():
        if not (isinstance(spec, dict) and spec.get("installed")) or not isinstance(vals.get(name), list):
            continue
        keep = []
        for rid in vals[name]:
            try:
                rest("get", mgmt(str(rid), SI_API))
                keep.append(rid)
            except AzError as e:
                if not not_found(e):
                    keep.append(rid)                  # could not tell: kept, and Azure answers
        if not keep:
            return vals, "none of the rules it reads (%s) is installed in this workspace; install them, then this one." % name
        if len(keep) < len(vals[name]):
            info("%s: %d of the %d rules in %s are installed here; it reads those." % (item["id"], len(keep), len(vals[name]), name))
        vals[name] = keep
    return vals, None


def changed_outside_text(item):
    """What check says about an installed item that no longer matches what this tool wrote."""
    if (item or {}).get("delivery") == "template":
        return ("changed outside this tool (a template run also writes this item and may have replaced it; content "
                "install puts this version back)")
    return "changed outside this tool"


def step_content(ctx, action="list", names=None, sets=None, yes=False, bundle=None, report_dir="."):
    h1("C  Content, one resource at a time (no template)")
    d = bundle_dir(bundle)
    if not os.path.exists(os.path.join(d, "index.json")):
        bad("No content bundle at %s (index.json). Install the tool's files again, or pass --bundle DIR." % d)
        return 1
    idx, items = load_bundle(d)
    sets = sets or {}
    pick = None if not names else {n.strip() for n in names.split(",") if n.strip()}
    if pick:
        unknown = pick - {i["id"] for i in items} - {"all", "defaults"}
        if unknown:
            bad("Unknown content items: %s. List them: content" % ", ".join(sorted(unknown)))
            return 2
    chosen = [i for i in items if pick is None or "all" in pick or i["id"] in pick or ("defaults" in pick and i.get("default"))]
    rows, cur_by = [], {}
    for i in chosen:
        vals0 = item_values(ctx, i, sets)
        st, cur, _ = content_state(ctx, i, vals0)
        cur_by[i["id"]] = (cur, vals0)
        rows.append({"id": i["id"], "kind": i.get("kind", ""), "default": "on" if i.get("default") else "off",
                     "direct": "yes" if i.get("direct", True) else "no", "state": st, "label": i.get("label", i["id"])[:60]})
    if action == "list":
        table(rows, ["id", "kind", "default", "direct", "state", "label"])
        info("Install picks: content install --items a,b (or defaults, or all). Change a value: --set ITEM.NAME=VALUE.")
        info("Turn an analytics rule on or off and keep the rest of it: content on --items a,b, or content off --items a,b.")
        for i in chosen:
            for n, spec in (i.get("parameters") or {}).items():
                if isinstance(spec, dict) and spec.get("description"):
                    info("%s.%s = %s  %s" % (i["id"], n, json.dumps(spec.get("default")), spec["description"]), indent=6)
        return 0
    if pick is None:
        bad("Name the items: --items a,b, or defaults, or all.")
        return 2
    st_by = {r["id"]: r["state"] for r in rows}
    stamp = utc_stamp()
    bdir = os.path.join(report_dir, "content-backup-%s" % stamp)
    state = json.load(open(STATE_FILE)) if os.path.exists(STATE_FILE) else {}
    made = created_ledger(state)
    if action in ("on", "off"):
        return step_switch(ctx, action == "on", chosen, cur_by, st_by, yes, bdir, state, made)
    if action == "install":
        todo = [i for i in chosen if i.get("direct", True)]
        for i in chosen:
            if not i.get("direct", True):
                warn("%s cannot be installed without a deployment: %s" % (i["id"], i.get("why", "")))
        h2("Plan")
        plan_rows, turned_off = [], []
        for i in todo:
            cur, vals0 = cur_by[i["id"]]
            e = enabled_change(i, vals0, sets, cur)
            sw = "-"
            if e:
                now, then, asked = e
                sw = ("on" if is_on(then) else "off") + (", kept" if now is not None and is_on(now) == is_on(then) else "")
                if now is not None and is_on(now) != is_on(then):
                    sw = "%s → %s" % ("on" if is_on(now) else "off", "on" if is_on(then) else "off")
                    if is_on(now):
                        turned_off.append(i["id"])
            plan_rows.append({"id": i["id"], "now": st_by[i["id"]], "then": "replaced" if st_by[i["id"]] == "installed" else "created",
                              "enabled": sw})
        table(plan_rows, ["id", "now", "then", "enabled"], ["id", "now", "then", "on/off"])
        for x in turned_off:
            warn("%s is on and this turns it off (--set %s.enabled=false)." % (x, x))
        entry_of = lambda i, m: kind_entry(i.get("kind")) or change_of(m, fill(i["path"], cur_by[i["id"]][1]))
        if todo:
            chk = check_before(ctx, [(entry_of(i, "put")["id"], ("write",), False) for i in todo if entry_of(i, "put")])
            if chk["no"]:
                return stopped("Nothing changed: leave those kinds out of --items, or ask for the role named above.")
        if not todo or not (yes or confirm("Write these %d resources?" % len(todo))):
            warn("Nothing changed.")
            return 5 if todo else 0
        refused = {}
        fails = 0
        by_id = {x["id"]: x for x in items if x.get("id")}
        # A Content hub template and metadata item describe the resource of the same key: that resource is written
        # before them, and when it is not written they are not either (they would point at nothing).
        companion = ("contentTemplate", "metadata")
        todo = [i for i in todo if i.get("kind") not in companion] + [i for i in todo if i.get("kind") in companion]
        primary_keys = {i.get("key") for i in todo if i.get("key") and i.get("kind") not in companion}
        unwritten = set()
        # A reader installed now gets the routes already in the rule, as Apply gives the readers installed before it.
        flows = ((getattr(ctx, "live", None) or {}).get("properties") or {}).get("dataFlows") or []
        add = reader_ids(lanes_in(flows)) if flows else []
        for i in todo:
            if i.get("kind") in companion and i.get("key") in unwritten:
                bad("%s was not written: %s was not written, and this item would point at it." % (i["id"], i["key"]))
                fails += 1
                continue
            if i.get("key") in primary_keys and i.get("kind") not in companion:
                unwritten.add(i["key"])               # until its write succeeds, below
            vals = item_values(ctx, i, sets)
            st, cur, path = content_state(ctx, i, vals)
            if st.startswith("unknown"):
                # Could not tell whether it exists: skip it, so nothing is overwritten or dropped from the record.
                bad("%s: could not read it, so it was skipped (%s)" % (i["id"], st[len("unknown: "):]))
                fails += 1
                continue
            vals, problem = item_ready(ctx, i, vals, by_id)
            if not problem and getattr(ctx, "cid", None) is None and "{customerId}" in json.dumps(i.get("body") or {}):
                problem = "it carries the workspace's id, which could not be read."
            if problem:
                bad("%s was not written: %s" % (i["id"], problem))
                fails += 1
                continue
            e = enabled_change(i, vals, sets, cur)
            if e:
                vals = dict(vals, enabled=e[1])
            if cur is not None:
                os.makedirs(bdir, exist_ok=True)
                save_backup(os.path.join(bdir, i["id"] + ".json"), cur)
            body = fill(i["body"], vals)
            widened = set()
            if i.get("kind") not in companion:
                body, widened = widen_item(body, add)
            try:
                rest("put", "https://management.azure.com" + path, body)
                if widened:
                    info("%s reads %s too: the routes in this rule write there." % (i["id"], ", ".join(sorted(widened))))
                if i.get("kind") not in companion:
                    unwritten.discard(i.get("key"))
                ok("%s %s" % ("Replaced" if cur is not None else "Created", i["id"]))
                if cur is None:
                    made[path.lower()] = {"id": i["id"], "path": path}
                if path.lower() in made:
                    made[path.lower()].update({"src": item_sha(i), "sha": body_sha(body), "sets": {
                        k: v for k, v in (sets or {}).items() if k.rpartition(".")[0] in ("", i["id"])}})
                    # Recorded as soon as it is written: an interrupt later in the run leaves it in the record, so
                    # remove and check still know it.
                    state["content_installed"] = made
                    write_state(state)
            except AzError as e:
                fails += 1
                if refusal(e) is None:
                    bad("%s: %s" % (i["id"], last_line(e)))
                else:
                    warn("%s: Azure refused the change" % i["id"])
                    ent = entry_of(i, "put")
                    refused.setdefault(ent["id"] if ent else i.get("kind", i["id"]), (e, "put", path))
        explain_once(ctx, refused)
        state["content_installed"] = made
        write_state(state)
        if os.path.isdir(bdir):
            info("What was there before is saved in " + bdir)
        return 1 if fails else 0
    if action == "remove":
        # Ownership is the full Azure resource id this tool created, so the same item in another workspace (or one
        # someone else created) is never taken for ours.
        todo = [i for i in chosen if fill(i["path"], item_values(ctx, i, sets)).lower() in made]
        for i in chosen:
            if i not in todo:
                warn("%s in this workspace was not created by this tool; it is kept (remove it in the portal if you mean "
                     "to)." % i["id"])
        if not todo:
            return 0
        typed = "remove %d" % len(todo)
        entry_of = lambda i: kind_entry(i.get("kind")) or change_of("delete", fill(i["path"], item_values(ctx, i, sets)))
        if check_before(ctx, [(entry_of(i)["id"], ("delete",), False) for i in todo if entry_of(i)])["no"]:
            return stopped("Nothing deleted.")
        if not yes and not confirm("Delete %s?" % ", ".join(i["id"] for i in todo), typed=typed):
            warn("Nothing deleted.")
            return 5
        fails, refused = 0, {}
        for i in todo:
            vals = item_values(ctx, i, sets)
            st, cur, path = content_state(ctx, i, vals)
            if st.startswith("unknown"):
                # Could not tell whether it exists: skip it, so nothing is overwritten or dropped from the record.
                bad("%s: could not read it, so it was skipped (%s)" % (i["id"], st[len("unknown: "):]))
                fails += 1
                continue
            if cur is not None:
                os.makedirs(bdir, exist_ok=True)
                save_backup(os.path.join(bdir, i["id"] + ".json"), cur)
                try:
                    rest("delete", "https://management.azure.com" + path)
                    ok("Deleted " + i["id"])
                except AzError as e:
                    fails += 1
                    if refusal(e) is None:
                        bad("%s: %s" % (i["id"], last_line(e)))
                    else:
                        warn("%s: Azure refused the delete" % i["id"])
                        refused.setdefault(entry_of(i)["id"] if entry_of(i) else i.get("kind", i["id"]), (e, "delete", path))
                    continue
            made.pop(path.lower(), None)
        explain_once(ctx, refused)
        state["content_installed"] = made
        write_state(state)
        return 1 if fails else 0
    bad("content takes list, install, remove, on or off.")
    return 2


def step_switch(ctx, want, chosen, cur_by, st_by, yes, bdir, state, made):
    """content on / content off: turn Abstract analytics rules on or off and keep everything else each rule holds. The
    rule is read, its enabled value changed and the same body written back with the etag of that read, so a change made
    since is refused by Azure and nothing a person edited in the rule (query, thresholds, entity mapping) is replaced.
    It works on a rule the template installed as on one this tool installed."""
    word = "on" if want else "off"
    todo, rows = [], []
    passed = 0                       # items named that this command cannot switch
    for i in chosen:
        cur, _ = cur_by[i["id"]]
        if i.get("kind") != "analyticsRule" or "enabled" not in (i.get("parameters") or {}):
            warn("%s is not an Abstract analytics rule; on and off switch those, and it is left as it is." % i["id"])
            passed += 1
            continue
        if cur is None:
            warn("%s is %s in this workspace, so there is nothing to switch. Install it %s: content install --items %s "
                 "--set %s.enabled=%s" % (i["id"], st_by[i["id"]].split(":")[0], word, i["id"], i["id"], str(want).lower()))
            rows.append({"id": i["id"], "now": st_by[i["id"]].split(":")[0], "then": "-"})
            continue
        now = bool((cur.get("properties") or {}).get("enabled"))
        rows.append({"id": i["id"], "now": "on" if now else "off", "then": word if now != want else "%s, kept" % word})
        if now != want:
            todo.append(i)
    h2("Plan")
    table(rows, ["id", "now", "then"], ["id", "now", "then"])
    if not todo:
        if passed or any(r["then"] == "-" for r in rows):
            bad("Nothing was switched.")
            return 1
        ok("Nothing to switch.")
        return 0
    info("Each rule keeps its query, thresholds and every other setting; its on/off value alone changes.")
    if check_before(ctx, [("analytics-rule", ("write",), False)])["no"]:
        return stopped()
    if not (yes or confirm("Turn these %d rules %s?" % (len(todo), word))):
        warn("Nothing changed.")
        return 5
    fails, refused = 0, {}
    for i in todo:
        cur, vals = cur_by[i["id"]]
        path = fill(i["path"], vals)
        os.makedirs(bdir, exist_ok=True)
        save_backup(os.path.join(bdir, i["id"] + ".json"), cur)
        # What the reader update writes back for an analytics rule (the lab's Apply did that on 2026-12-20): the rule's
        # own kind, etag and properties, without the timestamp Azure sets.
        body = {"kind": cur.get("kind"), "properties": dict(
            {k: v for k, v in (cur.get("properties") or {}).items() if k != "lastModifiedUtc"}, enabled=want)}
        if cur.get("etag"):
            body["etag"] = cur["etag"]
        e = made.get(path.lower())
        was_ours = bool(e and e.get("sha") and body_sha(project(cur, fill(i["body"], item_values(ctx, i, e.get("sets") or {})))) == e["sha"])
        try:
            rest("put", "https://management.azure.com" + path, body)
            ok("%s is %s" % (i["id"], word))
            if was_ours:
                # Recorded from the rule as Azure now holds it, so check does not report a switch made here as a
                # change made outside this tool. When that read fails the record is left, and check says so.
                try:
                    sets_ = dict(e.get("sets") or {}, **{"%s.enabled" % i["id"]: want})
                    now = rest("get", "https://management.azure.com" + path)
                    e["sets"], e["sha"] = sets_, body_sha(project(now, fill(i["body"], item_values(ctx, i, sets_))))
                    state["content_installed"] = made
                    write_state(state)
                except AzError:
                    pass
        except AzError as err:
            fails += 1
            if precondition_failed(err):
                bad("%s changed since it was read; it is as it was. Run this again." % i["id"])
            elif refusal(err) is None:
                bad("%s: %s" % (i["id"], last_line(err)))
            else:
                warn("%s: Azure refused the change" % i["id"])
                refused.setdefault("analytics-rule", (err, "put", path))
    explain_once(ctx, refused)
    if os.path.isdir(bdir):
        info("What each rule held before is saved in " + bdir)
    return 1 if fails else 0


# ======================================================================= menu
MENU = [("1", "Connect", "pick the subscription and the Abstract data collection rule"),
        ("2", "Discover", "what Abstract sends, in what format, and where it lands today"),
        ("3", "Sources and routes", "every route with full details; turn routes on or off"),
        ("4", "Review the plan", "dataflows before and after, limits, tables, Azure Policy"),
        ("5", "Apply", "save a backup, change the rule, read it back"),
        ("6", "Verify", "about 15 minutes after Apply: rows per route, leftovers, errors"),
        ("7", "Analytics rules", "Microsoft rules these routes feed; create them from templates"),
        ("8", "Roll back", "put a saved backup back"),
        ("9", "Report", "write the rule, routes and discovered sources to a Markdown file"),
        ("a", "Assess", "read-only: permissions, rule limits, store-once, tables, errors, sources, content; issues"),
        ("c", "Content", "Abstract rules, hunting, parsers, workbooks: list, install or remove one by one"),
        ("u", "Check for updates", "read-only: new and changed routes, vendors and content in the newest release"),
        ("t", "Tables", "plan, analytics and total retention of the Abstract tables; change one"),
        ("h", "Sentinel health", "whether Sentinel health and audit are on; turn them on"),
        ("e", "Error logging", "whether the rule records the rows it refuses (DCRLogErrors); turn it on"),
        ("r", "Readers", "update Abstract's rules, parser and workbooks to the routes on the rule, and nothing else"),
        ("q", "Quit", "")]


def status_line(ctx):
    if not ctx.live:
        return c("  Not connected", "grey")
    have = lanes_in(ctx.live["properties"]["dataFlows"])
    return ("  " + c(ctx.live["name"], "white", bold=True) + c("  ·  %s  ·  %d dataflows  ·  in rule: %s  ·  selected: %s"
            % (ctx.ws_name, len(ctx.live["properties"]["dataFlows"]), ", ".join(sorted(have)) or "none",
               ", ".join(ctx.selected or []) or "none"), "grey"))


def menu(ctx):
    banner()
    connected = step_connect(ctx)
    while True:
        print()
        print(status_line(ctx))
        rule_line()
        for k, name, desc in MENU:
            print("   " + c(k, "pink", bold=True) + "  " + c(name.ljust(20), "white", bold=True) + c(desc, "grey"))
        v = ask("Choose", "q").lower()
        if v == "q":
            return 0
        if v != "1" and not connected:
            warn("Run Connect (1) before this.")
            continue
        try:
            if v == "1":
                ctx.rule_id = None if ctx.live else ctx.rule_id
                connected = step_connect(ctx)
            elif v == "2":
                step_discover(ctx); pause()
            elif v == "3":
                step_catalog(ctx)
            elif v == "4":
                step_plan(ctx); pause()
            elif v == "5":
                step_apply(ctx); pause()
            elif v == "6":
                step_verify(ctx); pause()
            elif v == "7":
                step_rules(ctx); pause()
            elif v == "8":
                step_rollback(ctx); pause()
            elif v == "9":
                step_report(ctx); pause()
            elif v == "a":
                step_assess(ctx, REPORT_DIR); pause()
            elif v == "u":
                step_check(ctx); pause()
            elif v == "t":
                step_tables(ctx, "list", report_dir=REPORT_DIR)
                name = ask("Table to change, or Enter to go back")
                if name:
                    plan = ask("Plan (Analytics, Basic, Auxiliary; Enter keeps it)") or None
                    ret = ask("Analytics retention days (Enter keeps it)")
                    tot = ask("Total retention days (Enter keeps it)")
                    try:
                        step_tables(ctx, "set", table=name, plan=plan, retention=int(ret) if ret else None,
                                    total=int(tot) if tot else None, report_dir=REPORT_DIR)
                    except ValueError:
                        bad("Days are whole numbers.")
                pause()
            elif v == "h":
                step_health(ctx, "show", report_dir=REPORT_DIR)
                if ask("Type on to turn every category on, or Enter to go back").lower() == "on":
                    step_health(ctx, "on", report_dir=REPORT_DIR)
                pause()
            elif v == "e":
                step_errors(ctx, "show", report_dir=REPORT_DIR)
                if ask("Type on to turn error logging on, or Enter to go back").lower() == "on":
                    step_errors(ctx, "on", report_dir=REPORT_DIR)
                pause()
            elif v == "r":
                step_readers(ctx); pause()
            elif v == "c":
                step_content(ctx, "list", report_dir=REPORT_DIR)
                act = ask("install, remove, on, off, or Enter to go back").lower()
                if act in ("install", "remove", "on", "off"):
                    names = ask("Items (comma list, defaults or all)")
                    if names:
                        step_content(ctx, act, names, report_dir=REPORT_DIR)
                pause()
        except AzError as e:
            explain(ctx, e)
        except KeyboardInterrupt:
            print()
            warn("Stopped. Nothing is changed by stopping during a read.")


class Actions(list):
    """The actions --help lists. The earlier name of routes is accepted without being listed."""
    def __contains__(self, x):
        return list.__contains__(self, x) or x == "lanes"


def exit_codes_text():
    """The exit codes, from the permissions file: this tool's own code for each row, and abstract-sentinel's beside it
    where that differs (abstract-sentinel reports two of them under another number)."""
    out = ["Exit codes (run on its own; abstract-sentinel's code in brackets where it differs):"]
    for r in PERMS.get("exitCodes") or []:
        for action, code in r.get("from") or []:
            if action == "*" and code != r["code"]:
                continue
            what = r["means"] if action == "*" or r["code"] != 1 else "the rule changed since it was read; nothing was written."
            out.append("  %s%s  %s%s" % (code, " from %s" % action if action != "*" else "", what,
                                         " [%s]" % r["code"] if code != r["code"] else ""))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, epilog=exit_codes_text(), formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", nargs="?", choices=Actions(["menu", "connect", "assess", "discover", "routes", "plan", "apply",
                                                           "verify", "rules", "content", "rollback", "report", "check",
                                                           "tables", "health", "errors", "readers"]),
                    default="menu")
    ap.add_argument("backup", nargs="?", help="rollback: the backup file to put back; content: list, install, remove, on or off; "
                                              "tables: list or set; health: show or on; errors: show or on")
    ap.add_argument("--rule", help="DCR resource id: /subscriptions/.../dataCollectionRules/<name>")
    ap.add_argument("--routes", dest="lanes", metavar="ROUTES",
                    help="comma list of routes: %s ('none' for none)" % ",".join(ORDER))
    ap.add_argument("--lanes", dest="lanes", help=argparse.SUPPRESS)          # the earlier name, still accepted
    ap.add_argument("--add-routes", dest="add_routes", metavar="ROUTES",
                    help="comma list of routes to add to the ones the rule holds; every other route stays")
    ap.add_argument("--remove-routes", dest="remove_routes", metavar="ROUTES",
                    help="comma list of routes to take out of the ones the rule holds; every other route stays")
    ap.add_argument("--skip-permission-check", dest="skip_check", action="store_true",
                    help="do not check your permissions before a change; Azure answers at the change itself")
    ap.add_argument("--cef", help="CEF header vendors the cef route takes, comma list, or 'all'. "
                                  "Default 'Palo Alto Networks,Fortinet'")
    ap.add_argument("--fortigate", choices=["all", "traffic"],
                    help="fortigate route scope: traffic events (default), which leaves UTM, system, VPN, "
                         "user and dns-action events where they land today; or all FortiGate events")
    ap.add_argument("--since", help="verify: UTC time to count from, at least 15 minutes after the change, e.g. 2026-12-15T14:15:00Z")
    ap.add_argument("--yes", action="store_true", help="apply/rollback/rules: do not ask")
    ap.add_argument("--non-interactive", dest="non_interactive", action="store_true",
                    help="never wait for an answer: a change without --yes stops (exit 5)")
    ap.add_argument("--what-if", dest="what_if", action="store_true",
                    help="preview: every step runs up to the point of a change and stops there; nothing is written")
    ap.add_argument("--enable", action="store_true", help="rules: create every available gallery rule that matches a selected route (staying-source rules are picked by number in the menu)")
    ap.add_argument("--items", help="content: the items, comma list, or defaults, or all")
    ap.add_argument("--set", action="append", metavar="ITEM.NAME=VALUE", help="content: a value for one item (repeatable)")
    ap.add_argument("--bundle", help="content: the folder holding index.json (default: content-direct beside this file)")
    ap.add_argument("--table", help="tables set: the table to change")
    ap.add_argument("--plan", help="tables set: Analytics, Basic or Auxiliary")
    ap.add_argument("--retention", type=int, help="tables set: analytics retention in days, 4 to 730 (-1: the workspace's)")
    ap.add_argument("--total-retention", dest="total_retention", type=int,
                    help="tables set: total retention in days, 4 to 4383 (-1: the analytics retention)")
    ap.add_argument("--report-dir", default=".", help="where assess and content write their files (default: here)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args()
    if a.action == "lanes":
        a.action = "routes"
    if a.what_if:
        os.environ["ABSTRACT_SENTINEL_WHATIF"] = "1"
    if a.non_interactive:
        NONINTERACTIVE.append(1)
    if a.skip_check:
        SKIP_CHECK.append(1)
    global COLOR, REPORT_DIR
    REPORT_DIR = a.report_dir
    if a.no_color:
        COLOR = False
    ctx = Ctx(a.rule)

    def route_list(value):
        got = [x.strip() for x in (value or "").split(",") if x.strip() and x.strip() != "none"]
        bad_ = [x for x in got if x not in LANES]
        if bad_:
            sys.exit("Unknown routes %s; choose from %s" % (bad_, ",".join(ORDER)))
        return got

    if a.lanes and (a.add_routes or a.remove_routes):
        sys.exit("--routes names the whole list of routes to have; --add-routes and --remove-routes change the list the "
                 "rule holds. Use one or the other.")
    add_r, remove_r = route_list(a.add_routes), route_list(a.remove_routes)
    if set(add_r) & set(remove_r):
        sys.exit("A route is in both --add-routes and --remove-routes: %s" % ", ".join(sorted(set(add_r) & set(remove_r))))
    if a.lanes:
        picks = route_list(a.lanes)
        ctx.selected = [x for x in ORDER if x in picks]
    if a.cef:
        ctx.cef_vendors, ctx.cef_from_flag = a.cef, True
    if a.fortigate:
        ctx.forti_scope, ctx.forti_from = a.fortigate, "flag"
    try:
        if a.action == "menu":
            if not sys.stdin.isatty():
                sys.exit("No terminal for the menu; name a step, e.g. discover or plan. See --help.")
            return menu(ctx)
        banner()
        pick = not ctx.rule_id and not NONINTERACTIVE and sys.stdin.isatty()
        if not (step_connect(ctx, interactive=False, pick=True) if pick else step_connect(ctx, interactive=False)):
            return 1
        if a.lanes:
            ctx.selected = [x for x in ORDER if x in picks]
        if add_r or remove_r:
            # Built on the routes read from the rule itself, so a route that is not named stays as it is. Plan works it
            # out again from its own read of the rule.
            have = lanes_in(ctx.live["properties"]["dataFlows"])
            for x in remove_r:
                if x not in have:
                    warn("Route %s is not on the rule; there is nothing to take out for it." % x)
            ctx.delta = (add_r, remove_r)
            apply_delta(ctx)
            kv("Routes now", ", ".join(x for x in ORDER if x in have) or "none")
            kv("Routes asked", ", ".join(ctx.selected) or "none")
        if a.action == "connect":
            return 0
        if a.action == "discover":
            return 0 if step_discover(ctx) else 1
        if a.action == "routes":
            step_discover(ctx)
            for lid in ORDER:
                lane_detail(ctx, lid)
            return 0
        if a.action == "plan":
            res = step_plan(ctx)
            return 0 if res and not res["problems"] else 1
        if a.action == "apply":
            if step_apply(ctx, yes=a.yes):
                # 4: the routes are applied and a part (the readers) is left for someone with other rights.
                return EXIT_LEFT if ctx.readers_left else 0
            if getattr(ctx, "stale", False):
                return 2                           # the rule changed since the plan: nothing written, plan again
            return EXIT_STOP if getattr(ctx, "declined", False) or getattr(ctx, "stopped", False) else 1
        if a.action == "check":
            return step_check(ctx)
        if a.action == "verify":
            return step_verify(ctx, a.since)
        if a.action == "rules":
            return step_rules(ctx, enable=a.enable, yes=a.yes) or 0
        if a.action == "readers":
            return step_readers(ctx, yes=a.yes)
        if a.action == "errors":
            return step_errors(ctx, a.backup or "show", yes=a.yes, report_dir=a.report_dir)
        if a.action == "rollback":
            return step_rollback(ctx, a.backup, yes=a.yes)
        if a.action == "assess":
            return step_assess(ctx, a.report_dir)
        if a.action == "content":
            return step_content(ctx, a.backup or "list", a.items, parse_sets(a.set), yes=a.yes, bundle=a.bundle,
                                report_dir=a.report_dir)
        if a.action == "tables":
            return step_tables(ctx, a.backup or "list", table=a.table, plan=a.plan, retention=a.retention,
                               total=a.total_retention, yes=a.yes, report_dir=a.report_dir)
        if a.action == "health":
            return step_health(ctx, a.backup or "show", yes=a.yes, report_dir=a.report_dir)
        if a.action == "report":
            step_discover(ctx)
            step_report(ctx)
            return 0
    except PreviewStop as e:
        info("Preview (--what-if): stopped before a change, %s. Nothing was written." % e)
        return 0
    except AzError as e:
        explain(ctx, e)
        return 1
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    sys.exit(main())
