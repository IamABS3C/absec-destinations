variable "resource_group_name" {
  type        = string
  description = "The resource group to deploy into. It must already exist. New workspace: it holds the workspace. Existing workspace: it must be the workspace's own resource group. Example: abstract-sentinel."
}

variable "extra_parameters" {
  type        = any
  default     = {}
  description = "Optional. Any parameter of ../azuredeploy.json by its exact name, sent as given and overriding the variable of the same name. Values may mix types. Default: none. Example: { enableAsim = true, asimSchemas = [\"Authentication\"] }."

  validation {
    condition     = can(keys(var.extra_parameters))
    error_message = "extra_parameters must be an object of parameter names, for example { enableAsim = true }."
  }
}

variable "location" {
  type        = string
  default     = ""
  description = "Azure region of a new workspace, and of the Data Collection Endpoint and Rule. Change it only when the resource group's region is not where the data should live; every Abstract resource must sit in the workspace's region, and moving it later means a new workspace. Find it: Azure portal > Resource groups > your group > Overview > Location. Default: the resource group's region. Example: eastus."
}

variable "createWorkspace" {
  type        = bool
  default     = true
  description = "true creates a Log Analytics workspace and switches Microsoft Sentinel on. Set false to use a workspace that already runs Sentinel in this resource group; nothing about that workspace (SKU, retention, daily cap, network) is changed. Find it: Azure portal > Microsoft Sentinel lists every workspace that runs Sentinel, with its resource group. Default: true. Example: false. A new workspace is a new billable resource; pointing Abstract at a second workspace splits your data."
}

variable "workspaceName" {
  type        = string
  default     = ""
  description = "Name of the workspace. New workspace: leave empty to generate abstract-sentinel-<hash>, or give a name of 4 to 63 letters, digits and hyphens. Existing workspace: its exact name, which must be in this resource group, or the deployment fails. Find it: Azure portal > Log Analytics workspaces > Name. Default: empty. Example: sentinel-prod."
}

variable "workspaceRetentionDays" {
  type        = number
  default     = 90
  description = "Interactive retention of a new workspace, 7 to 730 days. Used only when createWorkspace is true; an existing workspace is never changed. Raise it when policy needs searchable data longer. Find the current value: Azure portal > Log Analytics workspaces > the workspace > Usage and estimated costs > Data retention. Default: 90. Example: 180. Microsoft Sentinel includes 90 days; each day above that is billed per GB retained."
}

variable "existingWorkspaceLocation" {
  type        = string
  default     = ""
  description = "Region of the existing workspace, when it differs from location. The Data Collection Endpoint and Rule must be in the workspace's region; a mismatch fails the deployment. Leave empty for a new workspace, or when the workspace is in location. Find it: Azure portal > Log Analytics workspaces > the workspace > Overview > Location. Default: empty. Example: eastus2."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Tags on every resource the template creates that supports tags. Set them when your policy requires tags such as owner or cost centre; Azure Policy can deny an untagged deployment. Find what is required: Azure portal > Policy > Assignments on this subscription. Default: none. Example: {\"owner\": \"secops\"}."
}

variable "principalId" {
  type        = string
  default     = ""
  description = "Object ID of the service principal Abstract signs in as. It gets Monitoring Metrics Publisher on the Data Collection Rule only, which is all the Logs Ingestion API needs. Find it: Microsoft Entra ID > Enterprise applications > the Abstract app > Overview > Object ID. Not the Application (client) ID, which fails with PrincipalNotFound or grants nothing. Default: empty, which skips the grant: Abstract then gets HTTP 403 until you grant the role yourself. Example: the object ID GUID shown on that page."
}

variable "dataCollectionEndpointName" {
  type        = string
  default     = "abstract-dce"
  description = "Name of the Data Collection Endpoint Abstract sends to. Change it when a resource of that name already exists in the resource group for something else: a same-named endpoint is updated in place. Find existing ones: Azure portal > Monitor > Data Collection Endpoints. Default: abstract-dce. Example: abstract-dce-prod. Its URL is the output dataCollectionEndpointUrl."
}

variable "dataCollectionRuleName" {
  type        = string
  default     = "abstract-dcr"
  description = "Name of the Data Collection Rule. Keep the name across redeploys: the rule then keeps its immutable ID and Abstract keeps sending. A new name creates a second rule with a new ID, which the Abstract destination must then be changed to, and a same-named rule made for something else is replaced. Find existing ones: Azure portal > Monitor > Data Collection Rules. Default: abstract-dcr. Example: abstract-dcr-prod."
}

variable "customTablePlan" {
  type        = string
  default     = "Keep"
  description = "Table plan of AbstractEventLogs_CL. Keep leaves an existing table's plan alone and creates a new table as Analytics, so a redeploy never changes cost by accident. Analytics runs analytics rules and this content; Basic is cheaper with limited queries; Auxiliary is the data lake tier, cheapest, with no analytics rules or alerts on it. A plan set here applies to the whole table. Find the current plan: Log Analytics workspaces > the workspace > Tables > AbstractEventLogs_CL > Plan. Default: Keep. Example: Analytics."
}

variable "customTableRetentionDays" {
  type        = number
  default     = 0
  description = "Total retention of AbstractEventLogs_CL in days, 0 to 4383. 0 sends no retention: an existing table keeps its own, a new one takes the workspace's. Shortening it deletes data older than the new value; lengthening it bills each extra GB-day. Find the current value: Log Analytics workspaces > the workspace > Tables > AbstractEventLogs_CL > Total retention. Default: 0. Example: 365."
}

variable "enableDcrErrorLogs" {
  type        = bool
  default     = true
  description = "Send the Data Collection Rule's ingestion errors (rejected requests, malformed rows, transformation and limit errors) to the DCRLogErrors table. Leave it on: the ingestion API answers 204 before it validates, so without it data Azure drops is invisible to you and to Abstract. Turn it off only if another diagnostic setting already collects these errors. Where it lands: Logs > DCRLogErrors. Default: true. Example: true. Cost: only the error rows."
}

variable "enableAsim" {
  type        = bool
  default     = false
  description = "Also write each event into the Microsoft ASim table for its schema (ASimAuthenticationEventLogs, ASimNetworkSessionLogs and the others in asimSchemas), mapped from the Abstract Common Schema. Turn it on so Microsoft's ASIM analytics rules, hunting queries and workbooks see Abstract data. Expect new alerts, and duplicates where a Microsoft connector already collects the same vendor. Without excludeAsimFromAbstractTable each mapped event is stored and billed twice. Needs Microsoft Sentinel on the workspace. Find the tables: Logs > Tables > ASim*. Default: false. Example: true."
}

variable "asimSchemas" {
  type        = list(string)
  default     = ["*"]
  description = "ASIM schemas to write when enableAsim is on: ['*'] for all eight (AuditEvent, Authentication, Dns, FileEvent, NetworkSession, ProcessEvent, RegistryEvent, WebSession), or a list of names. Narrow it to bring ASIM in one schema at a time. Each schema is one dataflow of the 20 a rule allows. Default: ['*']. Example: ['Authentication', 'NetworkSession']."
}

variable "excludeAsimFromAbstractTable" {
  type        = bool
  default     = false
  description = "Applies when fallbackTable is set to empty. Store each event once. On: an event that an ASIM dataflow or a vendor table on the main rule stores is not also written to AbstractEventLogs_CL, so it is stored and billed once, in its ASim table or its vendor table. This holds with or without enableAsim: with only vendor tables on, each vendor event lands in its vendor table only (for vendor tables this needs excludeNativeVendorsFromAsim, on by default). Events nothing else takes still land in AbstractEventLogs_CL. This solution's rules and the ASim_AbstractEvent parser read the ASim and vendor tables too; content of your own that reads only AbstractEventLogs_CL stops seeing those events. Off: AbstractEventLogs_CL keeps a copy of every event. Family rules are not affected: they keep only what their vendor tables select, with no route for every other event. Default: false. Example: true."
}

variable "fallbackTable" {
  type        = string
  default     = "whenNeeded"
  description = "Which events also go to the fallback table, AbstractEventLogs_CL. whenNeeded: the events no vendor table, family table, ASim table or lake takes, so every event is stored once. always: every event, as well as its own table (billed twice where another table takes it). off: none; an event nothing else takes is dropped, and AbstractEventLogs_CL stays empty (it is still created, because the content's queries name it). Empty follows excludeAsimFromAbstractTable instead (on: whenNeeded, off: always). Default: whenNeeded, what the portal form sends. Example: whenNeeded."
  validation {
    condition     = contains(["", "whenNeeded", "always", "off"], var.fallbackTable)
    error_message = "fallbackTable is whenNeeded, always, off or empty."
  }
}

variable "unroutedEvents" {
  type        = string
  default     = "networkToCommonSecurityLog"
  description = "Where events go that no vendor table takes. networkToCommonSecurityLog: the network and security events among them, those whose Abstract event.category contains network, threat, web, intrusion_detection or malware, go to CommonSecurityLog, mapped from Abstract fields, and the rest to AbstractEventLogs_CL. allToCommonSecurityLog: all of them go to CommonSecurityLog. networkToCommonSecurityLogRestToBoth: the network and security events go to CommonSecurityLog, and the rest to both tables. allToAbstractTable: all of them go to AbstractEventLogs_CL. Findings and events older than two days never go to CommonSecurityLog: they follow fallbackTable. With enableAsim on, the main rule adds no CommonSecurityLog dataflow. Empty means allToAbstractTable. Default: networkToCommonSecurityLog, what the portal form sends. Example: allToCommonSecurityLog."
  validation {
    condition     = contains(["", "networkToCommonSecurityLog", "allToCommonSecurityLog", "networkToCommonSecurityLogRestToBoth", "allToAbstractTable"], var.unroutedEvents)
    error_message = "unroutedEvents is networkToCommonSecurityLog, allToCommonSecurityLog, networkToCommonSecurityLogRestToBoth, allToAbstractTable or empty."
  }
}

variable "lakeTableName" {
  type        = string
  default     = ""
  description = "Name of a second custom table on the Auxiliary (data lake) plan, for events nothing in Sentinel needs to alert on. Set it with lakeCategories to cut cost: lake rows cost about 0.15 USD per GB at eastus list price against about 4.30 in the Analytics tier, but analytics rules, ASIM parsers and this content do not run on them, and the /query API returns no rows for them (use the /search API or a KQL job). Must end in _CL. Default: empty, lake route off. Example: AbstractLake_CL."
}

variable "lakeCategories" {
  type        = list(string)
  default     = []
  description = "Abstract Common Schema event categories sent to the lake table instead of AbstractEventLogs_CL. An event matches when its event.category contains one of them. Events an ASIM dataflow takes never go to the lake. Find the categories in your data: in Abstract, the event.category field of the events you route. Default: empty, lake route off. Example: ['network', 'dns']."
}

variable "lakeRetentionDays" {
  type        = number
  default     = 365
  description = "Total retention of the lake table in days, 30 to 4383. Used only when the lake route is on. Lake retention is billed per GB-month at the data lake rate. Default: 365. Example: 730."
}

variable "nativeVendors" {
  type        = list(string)
  default     = []
  description = "Vendors and Microsoft tables the solution also writes to, one dataflow per vendor table, so Microsoft's own Content hub content works unchanged on Abstract-delivered data. On the main rule, or on its family's rule when the family is in laneFamilies: okta (OktaV2_CL, created if missing), crowdstrike-hosts (CrowdStrikeHostsV2_CL, created if missing; not a default, because only Microsoft's CrowdStrike parser reads it), csl-cef (CEF lines into CommonSecurityLog), csl-acs (Cisco ASA, Fortinet FortiGate and F5 ASM into CommonSecurityLog), syslog (Linux, Nutanix and Infoblox lines into Syslog), aws-cloudtrail (AWSCloudTrail), and the ASIM schemas asim-alert (Abstract findings into ASimAlertEventLogs), asim-dhcp (ASimDhcpEventLogs) and asim-user-management (ASimUserManagementActivityLogs). Only on their family's own rule, so the family must be in laneFamilies: windows-securityevent (windows: Windows Security channel events into SecurityEvent; opt-in, because those rows are billed as Analytics data and raise the Windows Security Events rules' incidents, and the Defender for Servers Plan 2 500 MB daily allowance is documented for the Azure Monitor Agent only), crowdstrike-fdr (endpoint: CrowdStrike Falcon Data Replicator events into the eight ASim tables with Microsoft's own CrowdStrike transformations, every other FDR event into AbstractEventLogs_CL), aws-vpcflow (cloud: version 2 VPC Flow Logs lines into AWSVPCFlow with Microsoft's transformation; Transit Gateway flow logs are left out), zscaler-nss-web (csl: Zscaler NSS web logs into CommonSecurityLog as Zscaler / NSSWeblog), syslog-appliances (syslog: ISC BIND, Sophos XG Firewall and Veeam Backup & Replication lines into Syslog) and cisco-umbrella (saas: Cisco Umbrella web, DNS and cloud firewall logs into CiscoUmbrellaWebTraffic_CL, CiscoUmbrellaDNS_CL and CiscoUmbrellaCloudFirewall_CL with Microsoft's transformations, created if missing). Use a vendor entry instead of, not as well as, Microsoft's own connector for that vendor, or every event arrives twice. A vendor table whose name ends in _CL gets this template's column list: if that table already exists, a custom column missing from our list can be deleted from it, so compare its columns under the workspace > Tables first. When two entries on one rule select the same event it goes to one table only, the first in this order: asim-alert, okta, crowdstrike-hosts, crowdstrike-fdr, aws-cloudtrail, aws-vpcflow, windows-securityevent, csl-cef, csl-acs, zscaler-nss-web, syslog, syslog-appliances, cisco-umbrella, asim-dhcp, asim-user-management. So Infoblox DHCP lines stay in Syslog, and CloudTrail and Okta user changes stay in AWSCloudTrail and OktaV2_CL. An unsupported name stops the deployment before any change. Default: none. Example: ['okta', 'csl-cef']."
}

variable "laneFamilies" {
  type        = list(string)
  default     = []
  description = "Families of vendor tables that get a family rule: a Data Collection Rule of their own for a group of vendor tables, on the same endpoint, needed past 20 dataflows on the main rule and always for the vendors that run only on their family rule. The families: csl, syslog, windows, cloud, endpoint, saas, apps, identity, security-tools. A listed family's vendor tables run on <main rule>-<family> instead of the main rule; each family rule needs its own Abstract Sentinel destination (output laneDataCollectionRules). Empty keeps every vendor table on the main rule, as before. Default: none. Example: [\"endpoint\", \"cloud\"]."
}

variable "matchLaneKey" {
  type        = bool
  default     = false
  description = "Let each vendor table also select an event by a key Abstract stamps upstream (ext.abstract_lane, set by a SET_FIELD function on the Abstract route). A record whose key names a route to a vendor table enabled on the rule it reaches goes to that vendor table only; a record with no key, or any other value, is selected by the vendor tables' own conditions as with this off. The vendor table still applies its own later checks (asim-alert keeps only findings; most keep only the last 2 days), and a stamped record it refuses is stored nowhere, so stamp a record only with a vendor table whose conditions also take it. Off keeps every rule byte for byte as before. Default: false. Example: true."
}

variable "oktaDomain" {
  type        = string
  default     = ""
  description = "Your Okta org domain, written to the DomainName column of OktaV2_CL as Microsoft's own Okta connector does. Used only with okta in nativeVendors. Microsoft's Okta content does not filter on it, so empty works, but the column is then empty. Quotes, spaces, backslashes, | and ; stop the deployment. Find it: the address you sign in to Okta with, without https://. Default: empty. Example: example.okta.com."
}

variable "excludeNativeVendorsFromAsim" {
  type        = bool
  default     = true
  description = "Keep each vendor event in its vendor table only. On: an event a vendor table on the main rule takes (a vendor in nativeVendors) is not also written to the ASim tables or the lake, and, with excludeAsimFromAbstractTable on, not to AbstractEventLogs_CL either, whether or not enableAsim is on. Without it the same Okta event lands in both ASimAuditEventLogs and OktaV2_CL and is billed twice, and AbstractEventLogs_CL keeps a copy too. Turn it off only if you need that vendor in Microsoft's ASIM content as well as in the vendor's own solution. With both on, this solution's event rules, the connector tile and ASim_AbstractEvent read that vendor's table, so they still see its events, but Microsoft's own ASIM rules and parsers do not. Find what a vendor table takes: Logs, then query the vendor table, for example OktaV2_CL. Default: true. Example: true."
}

variable "deployDataConnectors" {
  type        = bool
  default     = true
  description = "Install the data connector tile Abstract Security. Its status counts Abstract rows in AbstractEventLogs_CL and the ASim tables. Turn it off only if you do not want the tile. Find it after deployment: Microsoft Sentinel > Data connectors. Default: true. Example: true. No ingestion cost."
}

variable "deployParsers" {
  type        = bool
  default     = true
  description = "Install the workspace function ASim_AbstractEvent, which reads every Abstract event wherever the routes stored it and gives it ASIM column names. Three of the hunting queries and the Operations and Detection & Response workbooks read it, so turning it off breaks them. Find it after deployment: Logs > Functions > ASim_AbstractEvent. Default: true. Example: true."
}

variable "deployAnalyticsRules" {
  type        = bool
  default     = true
  description = "Install the 18 Abstract Security analytics rules: the detection rules Finding, High or Critical event, Repeated auth failures followed by success, Findings from several sources on one entity and Finding severity raised, and the health and operations rules Data stopped arriving, New source seen, Ingestion errors, Finding with no incident, Closed finding returned, Playbook failed, ASTRO verdict missing, Automation blind spot, Abstract analytics rule failing or changed, Table received nothing, Event stored in two tables, Finding lag above threshold and Findings with no entity. Each is installed off, and is on or off as enabledAnalyticsRules says. Each uses its default thresholds, which are in its query. They read the tables directly and call no workspace function. Find them: Microsoft Sentinel > Analytics. Default: true. Example: true."
}

variable "enabledAnalyticsRules" {
  type        = list(string)
  default     = []
  description = "The analytics rules to turn on: finding (one incident per Abstract finding), high-or-critical (high or critical Abstract events), repeated-auth-failures (failed sign-ins followed by a success), data-stopped (a source that sent events has been quiet for 3 hours), new-source (a source seen for the first time in 14 days) and ingestion-errors (events Azure refused, from DCRLogErrors), finding-multi-source, finding-severity-raised, finding-no-incident, tuned-source-returned, playbook-failures, verdict-not-run, automation-blind, rule-health, table-received-nothing, stored-twice, finding-lag and finding-no-entity (each named for its rule, see deployAnalyticsRules). Every deployment turns on the rules in this list and keeps every other rule on or off as it is in Microsoft Sentinel > Analytics, so turn a rule off there. An enabled rule runs every hour or every day and can create incidents. Default: none. Example: ['finding']."
}

variable "deployHuntingQueries" {
  type        = bool
  default     = true
  description = "Install the 13 hunting queries Rare or newly-seen product activity, High cumulative-risk identities, Daily volume and aggregation summary, Sources stored only in the Abstract table, Raw events behind each finding, Findings by MITRE technique, Incidents by ASTRO verdict, Closed and tuned findings and what followed, Rows and errors per table, Finding funnel per Abstract rule, ASTRO verdict against the analyst's classification, Findings whose related events are not stored, and Billed size per Abstract source. Find them: Microsoft Sentinel > Hunting > Queries. Default: true. Example: true. They run only when someone runs them."
}

variable "deployWorkbooks" {
  type        = bool
  default     = true
  description = "Install the workbook Abstract Security for Microsoft Sentinel (one workbook with eight tabs: overview, sources and coverage, data health, security activity, detections and response, cost and volume, compare workspaces, and how to use). Find them: Microsoft Sentinel > Workbooks > My workbooks. Default: true. Example: true. They query only when opened."
}

variable "deployAutomationRules" {
  type        = bool
  default     = true
  description = "Install the automation rule Abstract Security - Label Abstract incidents, which labels incidents from this solution's rules. It is on or off as enableAutomationRules says. Find it: Microsoft Sentinel > Automation. Default: true. Example: true."
}

variable "enableAutomationRules" {
  type        = bool
  default     = false
  description = "Turn on the automation rules this deployment installs: Abstract Security - Label Abstract incidents and, with deployPlaybookAutomationRules, Run ASTRO Verdict and Tune at source. True turns them on at every deployment. False leaves each one as it is in Microsoft Sentinel > Automation, so turn a rule off there. Default: false. Example: true."
}

variable "deployPlaybooks" {
  type        = bool
  default     = true
  description = "Install the playbooks Abstract-Enrich-Incident, Abstract-Verdict and Abstract-Tune-At-Source (Logic Apps with a Sentinel API connection). They call the Abstract API with the key in the secret keyVaultMode stores, or in keyVaultSecretUri. Each playbook's managed identity needs Key Vault Secrets User on that secret and Microsoft Sentinel Responder on the workspace, or runs fail: the deployment grants both when it stores the key (keyVaultMode Create or Existing, grantPlaybookRoles); otherwise grant them after deployment. Find them: Microsoft Sentinel > Automation > Active playbooks. Default: true. Example: true. Logic App runs are billed per action."
}

variable "deployPlaybookAutomationRules" {
  type        = bool
  default     = false
  description = "Install the automation rules Run ASTRO Verdict and Tune at source, which run two of the playbooks (on or off as enableAutomationRules says). Needs deployPlaybooks, and Microsoft Sentinel Automation Contributor on this resource group granted to Azure Security Insights (app id 98785600-1bb7-4fb9-b9fa-19afe2c8a360) about 10 minutes before the deployment; without it the deployment fails with \"Missing required permissions for Microsoft Sentinel on the playbook resource\". Find the grant: Resource groups > this group > Access control (IAM) > Role assignments. Default: false. Example: true."
}

variable "deployApiConnector" {
  type        = bool
  default     = true
  description = "Installs the Abstract Security (API connector) data connector into Content hub: its connector page and its content templates. It also creates the tables AbstractInsights_CL, AbstractRules_CL, AbstractVolume_CL and AbstractMttx_CL. It creates no poller, so the tables stay empty until someone opens the connector under Data connectors and selects Connect with an Abstract API key. Connect makes the rule and endpoint the poller writes through, Microsoft-Sentinel-Abstract-Api-DCR-<start of the workspace ID> and ASI-<workspace ID>. Microsoft then polls Abstract for insights, rules, volume and response times. An install from before this version also left a rule Abstract-Api-DCR-<workspace> and an endpoint named after the workspace; nothing uses them, and they are harmless to keep. Keep it on, so the connector is ready when you want that data. Turning it off later does not remove it. The default is true."
}

variable "grantSentinelAutomationRole" {
  type        = bool
  default     = false
  description = "Grants Microsoft Sentinel Automation Contributor on this resource group to Azure Security Insights, the Microsoft Sentinel service principal (app 98785600-1bb7-4fb9-b9fa-19afe2c8a360). Sentinel needs this role to run a playbook from an automation rule, ours or your own. It creates one role assignment with a fixed name, so a rerun updates it rather than adding another. It needs sentinelAutomationPrincipalId and an account with Owner or User Access Administrator on this resource group. We recommend it when you have that right, because the automation rules cannot start the playbooks without it. If the role is already assigned by another assignment, the deployment stops with RoleAssignmentExists, so leave it off then. The default is false."
}

variable "sentinelAutomationPrincipalId" {
  type        = string
  default     = ""
  description = "Takes the object ID of Azure Security Insights in your tenant, for grantSentinelAutomationRole. It is the service principal of app 98785600-1bb7-4fb9-b9fa-19afe2c8a360, and its object ID differs in every tenant. The portal form looks it up for you. From a shell, run az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv. A wrong ID grants the role to the wrong identity, or fails the deployment. The default is empty."
}

variable "automationRuleOrder" {
  type        = number
  default     = 900
  description = "Sets the run order of this solution's automation rules, 1 to 998: the label rule takes this number, Run ASTRO Verdict the next and Tune at source the one after. Microsoft Sentinel runs lower numbers before higher ones and does not stop two rules sharing a number, which then run in random order. Keep the default, 900, so your own automation rules run before ours. Pick a number above your highest rule if you already use numbers past 900. A rerun sets the order again. The default is 900."
  validation {
    condition     = var.automationRuleOrder >= 1 && var.automationRuleOrder <= 998
    error_message = "automationRuleOrder must be 1 to 998."
  }
}

variable "keepAbstractConnections" {
  type        = bool
  default     = false
  description = "Leaves each playbook's existing Abstract connection, and the API key on it, as it is. Use it on a rerun with keyVaultMode None, when the key was set on the connections by hand, so the rerun does not write the connections again without a key. To keep some of them and not others, use keepAbstractConnectionsFor, which the portal form fills in. With keyVaultMode Create or Existing it is ignored: the deployment writes the key from Key Vault. On a new install, keep it off, because the playbooks need the connections created. The default is false."
}

variable "keepAbstractConnectionsFor" {
  type        = list(string)
  default     = []
  description = "Names the playbooks whose existing Abstract connection, and the API key on it, is left as it is: any of Abstract-Enrich-Incident, Abstract-Verdict and Abstract-Tune-At-Source. The portal form fills it with the connections it finds, one by one, so a playbook installed earlier keeps its key and one installed now gets a connection. With keyVaultMode Create or Existing it is ignored, because the deployment writes the key from Key Vault. The default is none."
}

variable "abstractBaseUrl" {
  type        = string
  default     = "https://api.abstractsecurity.app"
  description = "Abstract API base URL the playbooks call. Change it only when Abstract gives you another address. The API key is sent there, so only an Abstract host is accepted: https:// and a host ending .abstractsecurity.app, with no path or port. Find it: the address of your Abstract API, as given by Abstract. Default: https://api.abstractsecurity.app. Example: https://api.abstractsecurity.app."
  validation {
    condition     = can(regex("^https://([a-z0-9-]+\\.)+abstractsecurity\\.app/?$", var.abstractBaseUrl))
    error_message = "abstractBaseUrl must be https:// and an Abstract host ending .abstractsecurity.app, with no path or port. The API key is sent there."
  }
}

variable "abstractVendorAccountId" {
  type        = string
  default     = ""
  description = "Abstract vendor account ID the playbooks send as x-as-vendor-account-id, which selects your tenant in Abstract. Find it: in Abstract, your account settings, or ask Abstract. Default: empty, to set later in each playbook's parameters; until then the playbooks' Abstract calls fail. Example: AbCdEf1234."
}

variable "keyVaultSecretUri" {
  type        = string
  default     = ""
  description = "URI of the Key Vault secret holding the Abstract API key, with ?api-version, as the playbooks GET it at run time. Used only when keyVaultMode is None, the default; with Create or Existing the deployment points the playbooks at the secret it stored. Find it: Key vaults > the vault > Secrets > the secret > Secret Identifier, then add ?api-version=7.4. Default: empty, to set later; until then the playbooks' Abstract calls fail. Example: https://myvault.vault.azure.net/secrets/abstract-api-key?api-version=7.4."
}

variable "lookbackHours" {
  type        = number
  default     = 24
  description = "How many hours of Abstract data the Abstract-Enrich-Incident playbook reads around an incident. Raise it for slow-moving investigations; a longer window makes each run slower. Default: 24. Example: 72."
}

variable "verdictConfidenceThreshold" {
  type        = number
  default     = 80
  description = "Least ASTRO confidence, 1 to 100, at which the Abstract-Verdict playbook records the verdict on the incident and acts on it. Below it the playbook only comments; a confidence of 0 is never acted on. Default: 80. Example: 90."
  validation {
    condition     = var.verdictConfidenceThreshold >= 1 && var.verdictConfidenceThreshold <= 100
    error_message = "verdictConfidenceThreshold must be 1 to 100."
  }
}

variable "verdictCloseBenign" {
  type        = bool
  default     = false
  description = "Let the Abstract-Verdict playbook close an incident whose ASTRO verdict is benign or a false positive at or above verdictConfidenceThreshold. Off: it only comments. Default: false. Example: true."
}

variable "keyVaultMode" {
  type        = string
  default     = "None"
  description = "Where this deployment stores the Abstract API key the playbooks call Abstract with. None, the default, stores nothing: the playbooks read the secret keyVaultSecretUri names, and you grant their roles yourself. Create makes a Key Vault in this resource group (RBAC authorization, soft delete with 7-day retention, purge protection on, public network access enabled, no network rules) and writes abstractApiKey into it. A rerun with Create applies those settings to the vault again, so a vault you locked down afterwards (firewall, private endpoint) is opened again: once the vault exists, rerun with Existing. Existing writes abstractApiKey into the vault keyVaultName names, which must be in this resource group and use RBAC authorization for the role grants to apply. With Create or Existing, keyVaultSecretUri is ignored. Find existing vaults: Azure portal > Key vaults, filtered to this resource group. Default: None. Example: Create."

  validation {
    condition     = contains(["None", "Create", "Existing"], var.keyVaultMode)
    error_message = "keyVaultMode must be None, Create or Existing."
  }
}

variable "abstractApiKey" {
  type        = string
  default     = ""
  sensitive   = true
  description = "The Abstract API key, written as a Key Vault secret when keyVaultMode is Create or Existing, and required then. A secure parameter: it never appears in the deployment's inputs, outputs or history. A rerun with Create or Existing needs the key again and writes it as a new version of the secret. Find it: the API key Abstract issued for your tenant, or ask Abstract. Default: empty. Terraform marks it sensitive, which hides it in plan output, but it is still written in plain text to the Terraform state through the deployment's parameters_content. From Terraform, prefer the existing-secret path: create the secret in Key Vault yourself and use keyVaultMode None with keyVaultSecretUri, so the key never enters Terraform; otherwise keep the state encrypted and access-controlled."
}

variable "keyVaultName" {
  type        = string
  default     = ""
  description = "Name of the Key Vault. Create: 3 to 24 letters, digits and hyphens, unique in Azure; empty generates abskvs-<hash> from this resource group and keyVaultNameSuffix. Existing: the exact name of a vault in this resource group. Used only when keyVaultMode is Create or Existing. Purge protection keeps a deleted vault's name reserved for its 7-day retention. Find it: Azure portal > Key vaults > Name. Default: empty. Example: abstract-sentinel-kv."
}

variable "keyVaultNameSuffix" {
  type        = string
  default     = ""
  description = "Text mixed into the generated Key Vault name (keyVaultMode Create with keyVaultName empty), so a redeploy gets a new name. Set it after you deleted the resource group or the vault: purge protection keeps the deleted vault, and its name, for 7 days, and the same generated name then fails with VaultAlreadyExists. Empty, the default, keeps the name earlier runs generated. Find deleted vaults: Azure portal > Key vaults > Manage deleted vaults. Default: empty. Example: 2."

  validation {
    condition     = length(var.keyVaultNameSuffix) <= 24
    error_message = "keyVaultNameSuffix is at most 24 characters."
  }
}

variable "keyVaultSecretName" {
  type        = string
  default     = "abstract-api-key"
  description = "Name of the secret that holds the Abstract API key, 1 to 127 letters, digits and hyphens. Used only when keyVaultMode is Create or Existing; a secret of that name already in the vault gets a new version. Find it: Key vaults > the vault > Objects > Secrets. Default: abstract-api-key. Example: abstract-api-key."
}

variable "grantPlaybookRoles" {
  type        = bool
  default     = true
  description = "Grant each playbook's managed identity Key Vault Secrets User on the stored secret (the secret only, not the vault) and Microsoft Sentinel Responder on the workspace, the two roles the playbooks need to run. Applies only when this deployment stores the key (keyVaultMode Create or Existing) and installs the playbooks; with keyVaultMode None nothing is granted. Needs Owner, or User Access Administrator, on this resource group. Find the grants: Key vaults > the vault > Objects > Secrets > the secret > Access control (IAM), and the workspace > Access control (IAM). It is the master switch: grantPlaybookResponder and grantPlaybookSecretsUser leave out one role each, for playbooks that already hold it. Default: true. Example: true."
}

variable "grantPlaybookResponder" {
  type        = bool
  default     = true
  description = "With grantPlaybookRoles, grant Microsoft Sentinel Responder on the workspace to each playbook. Turn it off when the playbooks already hold that role from an assignment made outside this deployment: Azure refuses a second assignment of the same role to the same identity on the same scope (RoleAssignmentExists), which fails the deployment. It applies to all three playbooks, so if only some hold the role, grant it to the others yourself and turn this off. Find the grants: the workspace > Access control (IAM) > Role assignments. Default: true. Example: false."
}

variable "grantPlaybookSecretsUser" {
  type        = bool
  default     = true
  description = "With grantPlaybookRoles, grant Key Vault Secrets User on the stored secret to each playbook. Turn it off when the playbooks already hold that role on the secret from an assignment made outside this deployment, which would otherwise fail with RoleAssignmentExists. It applies to all three playbooks, so if only some hold the role, grant it to the others yourself and turn this off. Find the grants: Key vaults > the vault > Objects > Secrets > the secret > Access control (IAM). Default: true. Example: false."
}

variable "deployDataPlane" {
  type        = bool
  default     = true
  description = "Deploy the Azure resources: the workspace (new or existing), Microsoft Sentinel on a new workspace, the Data Collection Endpoint, the AbstractEventLogs_CL table, the Data Collection Rule and its role for the Abstract app. Turn it off only to install content against a workspace that already has it, for example a second run after those resources were deployed once. Off needs createWorkspace false and workspaceName set to that workspace in this resource group, or the deployment fails. Find what exists: Azure portal > Monitor > Data Collection Rules. Default: true. Example: false."
}

variable "deployContent" {
  type        = bool
  default     = true
  description = "Install the Microsoft Sentinel content: the data connector page, the ASim_AbstractEvent parser, analytics rules, hunting queries, workbooks, automation rules and playbooks, each behind its own switch. Turn it off for a deployment of the Azure resources only. The analytics rules query AbstractEventLogs_CL, so content needs the Azure resources (endpoint, rule, tables) in the same workspace, from this deployment or an earlier one. Find it after deployment: Microsoft Sentinel > Content hub > Installed. Default: true. Example: false."
}

variable "appMode" {
  type        = string
  default     = "Existing"
  description = "Where the Abstract app comes from. Existing (the default) uses principalId: an app you registered, or one Abstract gave you; nothing is created in Microsoft Entra ID. CreateWithScript registers the app, its service principal and, with appKeyVaultMode Create or Existing, a client secret stored in Key Vault, by a deployment script that runs as the user-assigned identity appManagedIdentityResourceId (the script of the azure-destination-sentinel-app-by-script template, nested here); the new service principal then gets every Monitoring Metrics Publisher grant principalId would, and principalId is ignored. CreateWithScript needs that identity to hold the Microsoft Graph application permission Application.ReadWrite.OwnedBy with admin consent, which a Global Administrator grants once and which lets it manage only the apps it creates or owns (remove the permission after onboarding), and deployment scripts need Microsoft.ContainerInstance and a storage account in this resource group, which Azure Policy can block. Find the result: outputs abstractAppClientId and abstractClientSecretUri; Microsoft Entra ID > App registrations > appDisplayName. Default: Existing. Example: CreateWithScript."

  validation {
    condition     = contains(["Existing", "CreateWithScript"], var.appMode)
    error_message = "appMode must be Existing or CreateWithScript."
  }
}

variable "appManagedIdentityResourceId" {
  type        = string
  default     = ""
  description = "Resource ID of the user-assigned managed identity the app-creation script runs as. Used only when appMode is CreateWithScript, and required then. It must already hold the Microsoft Graph application permission Application.ReadWrite.OwnedBy with admin consent. Find it: Azure portal > Managed Identities > the identity > Properties > Resource ID. Default: empty. Example: /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.ManagedIdentity/userAssignedIdentities/abstract-app-creator."
}

variable "appDisplayName" {
  type        = string
  default     = "Abstract-Sentinel-App"
  description = "Display name of the Entra app registration appMode CreateWithScript creates. It is also how a rerun finds the app again: an app of that name that this script created (tag abstract:sentinel-destination) is reused, and an app of that name it did not create stops the deployment. Used only when appMode is CreateWithScript. Find it: Microsoft Entra ID > App registrations. Default: Abstract-Sentinel-App. Example: Abstract-Sentinel-Prod."
}

variable "appKeyVaultMode" {
  type        = string
  default     = "Create"
  description = "Where appMode CreateWithScript keeps the app's client secret. Create makes a Key Vault in this resource group (RBAC authorization, soft delete, purge protection), Existing uses the vault appKeyVaultName names in this resource group, and the script stores the secret there; the deployment outputs only its URI, never the value. None creates no secret: add one in Microsoft Entra ID > App registrations > the app > Certificates & secrets and copy it into Abstract. A rerun reuses a stored secret that is valid for more than 30 days. Used only when appMode is CreateWithScript. Default: Create. Example: None."

  validation {
    condition     = contains(["Create", "Existing", "None"], var.appKeyVaultMode)
    error_message = "appKeyVaultMode must be Create or Existing or None."
  }
}

variable "appKeyVaultName" {
  type        = string
  default     = ""
  description = "Key Vault for the app's client secret. Create: the new vault's name, 3 to 24 letters, digits and hyphens, unique in Azure; empty generates abskv-<hash of this resource group>, the name the azure-destination-sentinel-app-by-script template uses. Existing: a vault in this resource group with RBAC authorization. Used only when appMode is CreateWithScript. Default: empty. Example: abstract-app-kv."
}

variable "appSecretName" {
  type        = string
  default     = "abstract-sentinel-client-secret"
  description = "Name of the Key Vault secret that holds the app's client secret. Used only when appMode is CreateWithScript and appKeyVaultMode is Create or Existing. Default: abstract-sentinel-client-secret. Example: abstract-sentinel-client-secret."
}

variable "installContentHubSolutions" {
  type        = bool
  default     = false
  description = "Also install, from Microsoft Sentinel Content hub, the Microsoft solution of every vendor in nativeVendors (for example Okta Single Sign-On for okta, Common Event Format for csl-cef), so its parsers, analytics rule templates, hunting queries and workbooks read the vendor tables Abstract fills. The install is the portal's own: a deployment script reads the solution from the workspace's Content hub catalog and deploys its package as hub-<package id>, as Content hub > Install does, after the tables exist. It installs connector pages, templates and parsers only: no Data Collection Rule, no table and no polling connector, so Microsoft's own collection for the vendor stays off and Abstract stays the one path for that data. A solution already installed at the catalog's version is left alone. Vendor tables with no recorded Content hub solution are skipped and listed in the output contentHubSkippedLanes. The script runs as a user-assigned identity this deployment creates with Microsoft Sentinel Contributor on this resource group; deployment scripts need Microsoft.ContainerInstance and a storage account in this resource group, which Azure Policy can block. Find the result: Microsoft Sentinel > Content hub > Installed; output contentHubSolutions. Default: false. Example: true."
}

variable "createAbstractDestination" {
  type        = bool
  default     = false
  description = "Also create the Abstract Azure Sentinel Destination configurations through the Abstract API: one for the main Data Collection Rule and one for each family rule (laneDataCollectionRules), each with the tenant ID, the app's client ID and secret, the endpoint, the rule ID and the stream. No routes are created: route sources to each destination in Abstract. An existing configuration with the exact name is updated in place and keeps its active state; a name that matches more than one configuration, or one that is not an Azure Sentinel Destination, stops the deployment. It uses the Abstract API key this deployment stores for the playbooks, so it needs keyVaultMode Create or Existing and abstractApiKey: one key serves the destinations, the playbooks and later automation. It also needs abstractVendorAccountId, the app (appMode CreateWithScript with an app Key Vault, or principalId with abstractClientSecret or abstractClientSecretUri) and deployDataPlane on. A deployment script does the calls as a user-assigned identity this deployment creates, with Key Vault Secrets User on those two secrets only; deployment scripts need Microsoft.ContainerInstance and a storage account in this resource group, which Azure Policy can block. Find the result: in Abstract, Pipelines > Integrations > Configured, and the output abstractDestinations. Default: false. Example: true."
}

variable "abstractDestinationName" {
  type        = string
  default     = ""
  description = "Name of the Abstract destination for the main rule; each family rule's destination is this name plus -<family> (for example -endpoint). The name is how a rerun finds the destination again, so keep it. Used only when createAbstractDestination is true. Default: empty, which gives sentinel-<workspace name>. Example: sentinel-prod."
}

variable "abstractDestinationActive" {
  type        = bool
  default     = true
  description = "Create new Abstract destinations switched on. Off creates them inactive, for an instance near its cap on active configurations or a staged roll-out; an existing destination keeps its state either way. Used only when createAbstractDestination is true. Default: true. Example: false."
}

variable "abstractIntegrationId" {
  type        = string
  default     = "default.azure_sentinel_destination.0_1_1"
  description = "Abstract integration version of the destinations: default.azure_sentinel_destination.<version>, pinned so a rerun is repeatable, or latest for the version the Abstract API marks as latest. An update never changes an existing destination's version. Used only when createAbstractDestination is true. Default: default.azure_sentinel_destination.0_1_1. Example: latest."
}

variable "abstractClientSecret" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Client secret of the Abstract app, for the destinations, when appMode is Existing. A secure parameter: never in the deployment's inputs, outputs or history, and never printed by the script. Give this or abstractClientSecretUri. Ignored when appMode is CreateWithScript (the script's Key Vault secret is used). Find it: Microsoft Entra ID > App registrations > the app > Certificates & secrets; Azure shows a value only when it is created. Default: empty. Terraform marks it sensitive, which hides it in plan output, but it is still written in plain text to the Terraform state through the deployment's parameters_content; from Terraform prefer abstractClientSecretUri."
}

variable "abstractClientSecretUri" {
  type        = string
  default     = ""
  description = "Key Vault secret that holds the Abstract app's client secret, when appMode is Existing: https://<vault>.vault.azure.net/secrets/<name>, for a vault in this resource group with RBAC authorization (the deployment grants its script identity Key Vault Secrets User on that secret). Used only when createAbstractDestination is true and abstractClientSecret is empty. Find it: Key vaults > the vault > Secrets > the secret > Secret Identifier, without the version. Default: empty. Example: https://abstract-kv.vault.azure.net/secrets/abstract-sentinel-client-secret."
}

variable "abstractClientId" {
  type        = string
  default     = ""
  description = "Application (client) ID of the Abstract app, when appMode is Existing: the client_id of every Abstract destination createAbstractDestination makes, and of the abstractDestination and laneDataCollectionRules outputs and abstractCommands. Not the service principal's Object ID (that is principalId). Required with createAbstractDestination and appMode Existing; ignored with CreateWithScript, which uses the app it creates. Find it: Microsoft Entra ID > App registrations > the app > Overview > Application (client) ID. Default: empty. Example: 00000000-0000-0000-0000-000000000000."
}
