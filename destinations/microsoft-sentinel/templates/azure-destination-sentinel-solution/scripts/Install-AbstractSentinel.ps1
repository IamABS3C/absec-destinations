#Requires -Version 7.2
<#
.SYNOPSIS
    Guided installer for Abstract Security for Microsoft Sentinel.

.DESCRIPTION
    Runs in Azure Cloud Shell (PowerShell) or on a workstation with the Azure CLI signed in. It deploys this folder's
    solution template (../azuredeploy.json) and carries no resource definition of its own: every parameter it offers is
    read from azuredeploy.json when it runs.

    Steps, in order: preflight, discover (read-only), recommend, choose, app, preview (what-if), deploy, verify, record.

    Levels:
      Quick     three questions (subscription, workspace, app); every other value is kept from the last deployment of
                this solution in the resource group, or is the template default.
      Standard  the main choices: ASIM, lake, vendors, lane families, content switches, Key Vault.
      Advanced  every parameter of the template, grouped by module, with its description and the recommended value.
      Answers   -AnswersFile replays a saved run (abstract-sentinel-answers.json).

    Before a deployment that installs content, the analytics rules and automation rules enabled in the workspace now are
    read and kept, because every deployment sets each rule on or off.

    Files written to the output folder (default ./abstract-sentinel-<workspace>-<UTC time>/):
      abstract-sentinel-settings.json     every value Abstract needs; no secret
      abstract-sentinel-summary.md        the same in plain words, to hand to Abstract
      abstract-sentinel-answers.json      every choice made, to replay with -AnswersFile
      abstract-sentinel-parameters.json   the parameters passed to the deployment, without secure values
    A secure parameter (abstractApiKey) is passed to the Azure CLI through a private file in
    the output folder that is removed as soon as the CLI call returns. Nothing prints a secret.

    Exit codes: 0 done, 1 a step failed, 2 bad arguments or answers file, 3 a lane family rule name is taken by a rule
    this solution did not make, 4 preflight failed, 5 stopped at the preview, 6 a verification check failed.

.EXAMPLE
    ./Install-AbstractSentinel.ps1

.EXAMPLE
    ./Install-AbstractSentinel.ps1 -Level Advanced

.EXAMPLE
    ./Install-AbstractSentinel.ps1 -AnswersFile ./abstract-sentinel-answers.json -NonInteractive -Yes
#>
[CmdletBinding()]
param(
    [ValidateSet('', 'Quick', 'Standard', 'Advanced')]
    [string]$Level = '',
    [string]$AnswersFile = '',
    [switch]$NonInteractive,
    [switch]$Yes,
    [string]$OutputFolder = '',
    [string]$TemplateFolder = '',
    [switch]$SkipVerify,
    [switch]$NoRun
)

$script:DeploymentName = 'azure-destination-sentinel-solution'
$script:MinimumAzVersion = [version]'2.60.0'
$script:RetryWaitSeconds = 180
$script:VerifyTimeoutSeconds = 600
$script:VerifyPollSeconds = 30
$script:Interactive = $true
$script:StopCode = 0
$script:ReadAnswer = { param([string]$Prompt) Read-Host -Prompt $Prompt }
$script:ReadSecret = { param([string]$Prompt) Read-Host -Prompt $Prompt -AsSecureString }

# ---------------------------------------------------------------------------------------------------------------------
# Data. Each table is JSON, so the tests read the same text the script runs on.
# ---------------------------------------------------------------------------------------------------------------------

# data:analytics-rules  enabledAnalyticsRules id -> the alert rule's resource name in the workspace (content/content.json)
$script:AnalyticsRules = @'
[
  {"id": "finding", "name": "39247486-937c-5d06-bb48-49211a154781", "displayName": "Abstract Security - Finding"},
  {"id": "high-or-critical", "name": "c0543ccb-b53d-5e56-917f-9210def2c413", "displayName": "Abstract Security - High or Critical event"},
  {"id": "repeated-auth-failures", "name": "7918c399-841e-5466-ade1-8dc5ac08a6c5", "displayName": "Abstract Security - Repeated auth failures followed by success"},
  {"id": "data-stopped", "name": "a8979ebf-506b-5961-8d6a-14d6c6d04cbb", "displayName": "Abstract Security - Data stopped arriving"},
  {"id": "new-source", "name": "6126efee-c110-5e32-9653-e66192fc6c77", "displayName": "Abstract Security - New source seen"},
  {"id": "ingestion-errors", "name": "8c0dfe7d-54e5-5356-8616-1709a3724040", "displayName": "Abstract Security - Ingestion errors"},
  {"id": "finding-multi-source", "name": "0a20c889-9dbd-5442-85a5-2b5b3e0108f9", "displayName": "Abstract Security - Findings from several sources on one entity"},
  {"id": "finding-severity-raised", "name": "7309f18b-001c-5cac-92da-e84bb7741456", "displayName": "Abstract Security - Finding severity raised"},
  {"id": "finding-no-incident", "name": "fb1bca66-a598-54fc-b772-bdbfdcd0cf2f", "displayName": "Abstract Security - Finding with no incident"},
  {"id": "tuned-source-returned", "name": "84a91e4a-ea84-577c-a36d-b30dc37c829e", "displayName": "Abstract Security - Closed finding returned"},
  {"id": "playbook-failures", "name": "6680682b-da30-5a9c-9d66-1ff2b3208d1f", "displayName": "Abstract Security - Playbook failed"},
  {"id": "verdict-not-run", "name": "eefcc398-d2dc-56f4-923d-7cb2a18125db", "displayName": "Abstract Security - ASTRO verdict missing"},
  {"id": "automation-blind", "name": "982de175-ff77-5c32-8d7c-f78abfac0c00", "displayName": "Abstract Security - Automation blind spot"},
  {"id": "rule-health", "name": "c6f0aa40-be74-5ccb-a773-b868c0e73d94", "displayName": "Abstract Security - Abstract analytics rule failing or changed"},
  {"id": "table-received-nothing", "name": "55524617-ba1e-57dd-b1df-26d92628f523", "displayName": "Abstract Security - Table received nothing"},
  {"id": "stored-twice", "name": "3abf8429-d62d-5147-bfc6-88420c0fb37c", "displayName": "Abstract Security - Event stored in two tables"},
  {"id": "finding-lag", "name": "ff99ebc5-d373-5a1b-8794-50292846aa2a", "displayName": "Abstract Security - Finding lag above threshold"},
  {"id": "finding-no-entity", "name": "b775509c-d3e4-53a3-87df-2fecdd3fe4bc", "displayName": "Abstract Security - Findings with no entity"}
]
'@ | ConvertFrom-Json

# data:automation-rules  the automation rules enableAutomationRules turns on or off (content/content.json)
$script:AutomationRules = @'
[
  {"name": "d3e4f5a6-7182-5c9d-0e1f-2a3b4c5d6e7f", "displayName": "Abstract Security - Label Abstract incidents"},
  {"name": "e4f5a6b7-8293-5daf-1f2a-3b4c5d6e7f80", "displayName": "Abstract Security - Run ASTRO Verdict on Abstract incidents"},
  {"name": "f5a6b7c8-93a4-5eb0-2a3b-4c5d6e7f8091", "displayName": "Abstract Security - Tune at source on closed Abstract incidents"}
]
'@ | ConvertFrom-Json

# data:parameter-groups  every parameter of azuredeploy.json, by the module it configures
$script:ParameterGroups = @'
[
  {"group": "Data plane", "parameters": ["location", "createWorkspace", "workspaceName", "workspaceRetentionDays",
    "existingWorkspaceLocation", "tags", "principalId", "dataCollectionEndpointName", "dataCollectionRuleName",
    "customTablePlan", "customTableRetentionDays", "enableDcrErrorLogs", "deployDataPlane", "appMode",
    "appManagedIdentityResourceId", "appDisplayName", "appKeyVaultMode", "appKeyVaultName", "appSecretName"]},
  {"group": "Routes and lane-family rules", "parameters": ["enableAsim", "asimSchemas", "excludeAsimFromAbstractTable", "fallbackTable", "unroutedEvents",
    "lakeTableName", "lakeCategories", "lakeRetentionDays", "nativeVendors", "laneFamilies", "matchLaneKey", "oktaDomain",
    "excludeNativeVendorsFromAsim", "installContentHubSolutions"]},
  {"group": "Content", "parameters": ["deployContent", "deployDataConnectors", "deployParsers", "deployAnalyticsRules",
    "enabledAnalyticsRules", "deployHuntingQueries", "deployWorkbooks", "deployAutomationRules",
    "enableAutomationRules", "automationRuleOrder", "deployApiConnector"]},
  {"group": "Playbooks, Key Vault and playbook grants", "parameters": ["deployPlaybooks", "deployPlaybookAutomationRules",
    "abstractBaseUrl", "abstractVendorAccountId", "keyVaultSecretUri", "lookbackHours", "verdictConfidenceThreshold",
    "verdictCloseBenign", "keyVaultMode", "abstractApiKey",
    "keyVaultName", "keyVaultNameSuffix", "keyVaultSecretName", "grantPlaybookRoles", "grantPlaybookResponder",
    "grantPlaybookSecretsUser", "createAbstractDestination", "abstractDestinationName", "abstractDestinationActive",
    "abstractIntegrationId", "abstractClientId", "abstractClientSecret", "abstractClientSecretUri",
    "grantSentinelAutomationRole", "sentinelAutomationPrincipalId", "keepAbstractConnections", "keepAbstractConnectionsFor"]}
]
'@ | ConvertFrom-Json

# data:standard-parameters  what Standard asks, in order; "when" asks it only when another value matches
$script:StandardParameters = @'
[
  {"name": "enableAsim"},
  {"name": "lakeTableName"},
  {"name": "lakeCategories", "when": {"parameter": "lakeTableName", "notEquals": ""}},
  {"name": "nativeVendors"},
  {"name": "oktaDomain", "when": {"parameter": "nativeVendors", "contains": "okta"}},
  {"name": "laneFamilies"},
  {"name": "excludeAsimFromAbstractTable"},
  {"name": "deployContent"},
  {"name": "deployAnalyticsRules", "when": {"parameter": "deployContent", "equals": true}},
  {"name": "enabledAnalyticsRules", "when": {"parameter": "deployContent", "equals": true}},
  {"name": "enableAutomationRules", "when": {"parameter": "deployContent", "equals": true}},
  {"name": "deployPlaybooks", "when": {"parameter": "deployContent", "equals": true}},
  {"name": "abstractVendorAccountId", "when": {"parameter": "deployPlaybooks", "equals": true}},
  {"name": "keyVaultMode", "when": {"parameter": "deployPlaybooks", "equals": true}},
  {"name": "keyVaultName", "when": {"parameter": "keyVaultMode", "notEquals": "None"}},
  {"name": "keyVaultSecretUri", "when": {"parameter": "keyVaultMode", "equals": "None"}}
]
'@ | ConvertFrom-Json

# data:recommendations  one row per rule: the condition it tests, what it suggests, and why. {name} is filled in from what
# the condition found. "warning" rows suggest no value; they say what would fail or what to check.
$script:Recommendations = @'
[
  {"id": "lane-families-for-filled-tables", "condition": "family-tables-hold-data", "warning": false,
   "reason": "{tables} already hold data in this workspace ({mb} MB in the last 30 days). The vendor lanes of {families} write to those tables; with the family in laneFamilies they run on a rule of their own ({rules}) and do not count against the main rule's 20 dataflows. Abstract then needs one Sentinel destination per rule. Usage does not say who wrote the rows: add a vendor to nativeVendors instead of, not as well as, Microsoft's own connector for it, or every event arrives twice."},
  {"id": "asim-on", "condition": "asim-off", "warning": false,
   "set": {"enableAsim": true, "excludeAsimFromAbstractTable": true},
   "reason": "Microsoft Sentinel's ASIM analytics rules, hunting queries and workbooks read the ASim tables. With enableAsim on, each Abstract event is also written to the ASim table for its schema, and with excludeAsimFromAbstractTable it is stored and billed once. Expect new alerts, and duplicates where a Microsoft connector already collects the same vendor."},
  {"id": "store-once", "condition": "asim-stored-twice", "warning": false,
   "set": {"excludeAsimFromAbstractTable": true},
   "reason": "excludeAsimFromAbstractTable is off while ASIM routes or vendor lanes on the main rule are on, so each event they store is stored and billed twice: in its ASim or vendor table and in AbstractEventLogs_CL. With it on, each such event is stored once, with or without ASIM. This solution's rules and parser already read the ASim and vendor tables; content of your own that reads only AbstractEventLogs_CL stops seeing those events."},
  {"id": "lake-for-network", "condition": "network-data-without-lake", "warning": false,
   "set": {"lakeTableName": "AbstractLake_CL", "lakeCategories": ["network"]},
   "reason": "Network tables hold {mb} MB in the last 30 days ({tables}). Network events Abstract sends can go to a lake table on the Auxiliary plan instead of AbstractEventLogs_CL, at the data lake rate. Analytics rules, ASIM parsers and this content do not run on lake rows, so leave out a category you alert on."},
  {"id": "family-only-lane", "condition": "family-only-lane-without-family", "warning": false,
   "reason": "{vendors} run only on their family's own rule, and the deployment fails without the family in laneFamilies."},
  {"id": "dataflow-limit", "condition": "rule-over-20-dataflows", "warning": true,
   "reason": "Azure allows 20 dataflows on one Data Collection Rule and the deployment fails above it. These choices would put {counts}. Move lanes to their family's rule with laneFamilies, or choose fewer ASIM schemas or vendors."},
  {"id": "family-rule-name-taken", "condition": "family-rule-not-ours", "warning": true,
   "reason": "{rules} already exist in this resource group without the tags abstract-lane-family and abstract-main-rule, so this solution did not make them. Deploying would replace their streams, destinations and dataflows, so the installer stops before the preview. Rename or remove them, choose another dataCollectionRuleName, or leave {families} out of laneFamilies."}
]
'@ | ConvertFrom-Json

$script:NetworkTables = @('CommonSecurityLog', 'ASimNetworkSessionLogs', 'AWSVPCFlow', 'AzureNetworkAnalytics_CL')
$script:FamilyOrder = @('csl', 'syslog', 'windows', 'cloud', 'endpoint', 'saas', 'apps', 'identity', 'security-tools')

# ---------------------------------------------------------------------------------------------------------------------
# Output and prompts
# ---------------------------------------------------------------------------------------------------------------------

function Stop-Installer {
    param([string]$Message, [int]$Code = 1)
    $script:StopCode = $Code
    throw $Message
}

function Write-Step {
    param([string]$Text)
    Write-Host ''
    Write-Host "== $Text" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Text)
    Write-Host "   $Text"
}

function Write-Status {
    param([string]$Status, [string]$Text)
    $colour = 'Yellow'
    if ($Status -eq 'pass') { $colour = 'Green' }
    if ($Status -eq 'fail') { $colour = 'Red' }
    Write-Host ('   {0,-8} {1}' -f $Status, $Text) -ForegroundColor $colour
}

function Read-Text {
    param([string]$Question, [string]$Default = '', [string]$Name = '')
    if (-not $script:Interactive) {
        Stop-Installer "No answer for $Name ($Question). Add it to the answers file, or run without -NonInteractive." 2
    }
    $suffix = ''
    if ($Default -ne '') { $suffix = " [$Default]" }
    $text = & $script:ReadAnswer "   $Question$suffix"
    if ([string]::IsNullOrWhiteSpace($text)) { return $Default }
    return $text.Trim()
}

function Read-YesNo {
    param([string]$Question, [bool]$Default = $false, [string]$Name = '')
    $hint = 'y/N'
    if ($Default) { $hint = 'Y/n' }
    while ($true) {
        $text = Read-Text -Question "$Question ($hint)" -Name $Name
        if ($text -eq '') { return $Default }
        if ($text -match '^(y|yes)$') { return $true }
        if ($text -match '^(n|no)$') { return $false }
        Write-Info 'Answer y or n.'
    }
}

function Read-Menu {
    param([string]$Question, [string[]]$Options, [int]$Default = 1, [string]$Name = '')
    Write-Info $Question
    for ($i = 0; $i -lt $Options.Count; $i++) {
        Write-Info ('  {0}. {1}' -f ($i + 1), $Options[$i])
    }
    while ($true) {
        $text = Read-Text -Question 'Number' -Default ([string]$Default) -Name $Name
        $n = 0
        if ([int]::TryParse($text, [ref]$n) -and $n -ge 1 -and $n -le $Options.Count) { return ($n - 1) }
        Write-Info ('Choose a number from 1 to {0}.' -f $Options.Count)
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# Azure CLI
# ---------------------------------------------------------------------------------------------------------------------

function Invoke-Az {
    # Runs az with the given arguments. stdout and stderr are kept apart: az writes warnings to stderr, and stdout is
    # parsed as JSON. On a failure the message carries stderr only, never stdout, which can hold a credential.
    param([string[]]$Arguments, [switch]$AllowFailure)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = & az @Arguments --only-show-errors 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    $out = [System.Collections.Generic.List[string]]::new()
    $err = [System.Collections.Generic.List[string]]::new()
    foreach ($line in @($lines)) {
        if ($line -is [System.Management.Automation.ErrorRecord]) { $err.Add($line.ToString()) }
        else { $out.Add([string]$line) }
    }
    $result = [pscustomobject]@{ ExitCode = $code; Text = ($out -join "`n"); Error = ($err -join "`n") }
    if ($code -ne 0 -and -not $AllowFailure) {
        Stop-Installer ('az {0} {1} failed: {2}' -f $Arguments[0], $Arguments[1], $result.Error.Trim()) 1
    }
    return $result
}

function ConvertFrom-AzJson {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    return (ConvertFrom-Json -InputObject $Text -AsHashtable)
}

function Invoke-AzJson {
    param([string[]]$Arguments, [switch]$AllowFailure)
    $r = Invoke-Az -Arguments ($Arguments + @('-o', 'json')) -AllowFailure:$AllowFailure
    if ($r.ExitCode -ne 0) { return $null }
    return (ConvertFrom-AzJson $r.Text)
}

function Get-ArmList {
    # GET an Azure Resource Manager list (a resource id path), following nextLink. Returns the items.
    param([string]$Path, [switch]$AllowFailure)
    $items = [System.Collections.Generic.List[object]]::new()
    $url = $Path
    for ($page = 0; $page -lt 50 -and $url; $page++) {
        $doc = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', $url) -AllowFailure:$AllowFailure
        if ($null -eq $doc) { break }
        foreach ($item in @($doc['value'])) { if ($null -ne $item) { $items.Add($item) } }
        $url = $doc['nextLink']
    }
    return $items.ToArray()
}

function Get-AzCliVersion {
    $doc = Invoke-AzJson -Arguments @('version') -AllowFailure
    if ($null -eq $doc -or -not $doc.ContainsKey('azure-cli')) { return $null }
    return [version]$doc['azure-cli']
}

# ---------------------------------------------------------------------------------------------------------------------
# Template
# ---------------------------------------------------------------------------------------------------------------------

function Get-ParameterGroupMap {
    $map = @{}
    foreach ($g in $script:ParameterGroups) {
        foreach ($name in $g.parameters) { $map[$name] = $g.group }
    }
    return $map
}

function Get-TemplateParameter {
    # Every parameter of azuredeploy.json, in file order: name, type, default, allowed values, description, group.
    param([string]$TemplatePath)
    $doc = Get-Content -Raw -Path $TemplatePath | ConvertFrom-Json
    $groups = Get-ParameterGroupMap
    foreach ($p in $doc.parameters.PSObject.Properties) {
        $def = $p.Value
        $type = ([string]$def.type).ToLowerInvariant()
        $hasDefault = $null -ne $def.PSObject.Properties['defaultValue']
        $default = $null
        if ($hasDefault) { $default = $def.defaultValue }
        $isExpression = $hasDefault -and ($default -is [string]) -and $default.StartsWith('[') -and $default.EndsWith(']')
        $allowed = @()
        if ($null -ne $def.PSObject.Properties['allowedValues']) { $allowed = @($def.allowedValues) }
        $description = ''
        if ($null -ne $def.PSObject.Properties['metadata'] -and $null -ne $def.metadata.PSObject.Properties['description']) {
            $description = [string]$def.metadata.description
        }
        $group = 'Other'
        if ($groups.ContainsKey($p.Name)) { $group = $groups[$p.Name] }
        [pscustomobject]@{
            Name = $p.Name; Type = $type; HasDefault = $hasDefault; Default = $default
            DefaultIsExpression = $isExpression; Allowed = $allowed; Description = $description; Group = $group
            Secure = ($type -eq 'securestring' -or $type -eq 'secureobject')
        }
    }
}

function Get-TemplateInfo {
    # The content package version (content/content.json) and the compiled template's hash.
    param([string]$Folder)
    $info = [ordered]@{ contentVersion = 'unknown'; templateHash = 'unknown'; release = 'unknown' }
    $arm = Get-Content -Raw -Path (Join-Path $Folder 'azuredeploy.json') | ConvertFrom-Json
    if ($arm.metadata -and $arm.metadata._generator) { $info.templateHash = [string]$arm.metadata._generator.templateHash }
    $contentPath = Join-Path (Join-Path $Folder 'content') 'content.json'
    if (Test-Path $contentPath) {
        $content = Get-Content -Raw -Path $contentPath | ConvertFrom-Json
        foreach ($r in @($content.resources)) {
            if ($r.type -like '*/contentPackages') { $info.contentVersion = [string]$r.properties.version; break }
        }
    }
    $info.release = Get-ReleaseTag -Folder $Folder
    return $info
}

function Get-ReleaseTag {
    # The git tag of this checkout when HEAD is exactly on one; otherwise the commit, said as such.
    param([string]$Folder)
    if ($null -eq (Get-Command git -ErrorAction SilentlyContinue)) { return 'unknown (not a git checkout)' }
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $tag = & git -C $Folder describe --tags --exact-match 2>$null
        if ($LASTEXITCODE -eq 0 -and $tag) { return [string]$tag }
        $commit = & git -C $Folder rev-parse --short HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $commit) { return "none (commit $commit)" }
    }
    finally { $ErrorActionPreference = $previous }
    return 'unknown (not a git checkout)'
}

function Get-LaneCatalog {
    # The vendor lanes the template knows, from the same two files main.bicep loads.
    param([string]$Folder)
    $content = Join-Path $Folder 'content'
    $vendors = Get-Content -Raw -Path (Join-Path $content 'native-vendors.json') | ConvertFrom-Json
    $lanes = Get-Content -Raw -Path (Join-Path $content 'native-lanes.generated.json') | ConvertFrom-Json
    foreach ($l in @($vendors.vendors) + @($lanes.lanes)) {
        $familyOnly = $false
        if ($null -ne $l.PSObject.Properties['familyOnly']) { $familyOnly = [bool]$l.familyOnly }
        $table = ([string]$l.outputStream) -replace '^[A-Za-z]+-', ''
        [pscustomobject]@{ Name = [string]$l.name; Option = [string]$l.option; Family = [string]$l.family; Table = $table; FamilyOnly = $familyOnly }
    }
}

function Get-AsimRouteCount {
    param([string]$Folder)
    $path = Join-Path (Join-Path (Join-Path (Split-Path -Parent $Folder) '_modules') 'sentinel') 'sentinel-asim-routes.generated.json'
    if (Test-Path $path) { return @((Get-Content -Raw -Path $path | ConvertFrom-Json).routes).Count }
    return 8
}

# ---------------------------------------------------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------------------------------------------------

function Get-EffectiveValue {
    # The value a parameter takes: the chosen one, else the template default (an expression default has none here).
    # The unary comma keeps a list a list: without it an empty list comes back as $null and a one-item list as its item.
    param($Parameters, [hashtable]$Values, [string]$Name)
    if ($Values.ContainsKey($Name)) { return , $Values[$Name] }
    foreach ($p in $Parameters) {
        if ($p.Name -eq $Name -and $p.HasDefault -and -not $p.DefaultIsExpression) { return , $p.Default }
    }
    return $null
}

function Test-ParameterValue {
    # '' when the value fits the parameter's type and allowed values; otherwise why it does not.
    param($Parameter, $Value)
    $t = $Parameter.Type
    if ($t -eq 'bool' -and -not ($Value -is [bool])) { return "$($Parameter.Name) takes true or false" }
    if ($t -eq 'int' -and -not ($Value -is [int] -or $Value -is [long])) { return "$($Parameter.Name) takes a whole number" }
    if (($t -eq 'string' -or $t -eq 'securestring') -and -not ($Value -is [string])) { return "$($Parameter.Name) takes text" }
    if ($t -eq 'array' -and -not ($Value -is [array])) { return "$($Parameter.Name) takes a list" }
    if ($t -eq 'object' -and -not ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject])) {
        return "$($Parameter.Name) takes an object"
    }
    if (@($Parameter.Allowed).Count -gt 0 -and -not (@($Parameter.Allowed) -contains $Value)) {
        return ('{0} takes one of {1}' -f $Parameter.Name, (@($Parameter.Allowed) -join ', '))
    }
    return ''
}

function ConvertFrom-AnswerText {
    # Text typed at a prompt, as the parameter's type. A list is comma-separated or a JSON array; none clears it.
    param($Parameter, [string]$Text)
    $t = $Parameter.Type
    if ($t -eq 'bool') {
        if ($Text -match '^(true|yes|y|on)$') { return $true }
        if ($Text -match '^(false|no|n|off)$') { return $false }
        throw "$($Parameter.Name) takes true or false"
    }
    if ($t -eq 'int') {
        $n = 0L
        if ([long]::TryParse($Text, [ref]$n)) { return $n }
        throw "$($Parameter.Name) takes a whole number"
    }
    if ($t -eq 'array') {
        if ($Text -eq 'none' -or $Text -eq '[]') { return , @() }
        if ($Text.StartsWith('[')) {
            $parsed = ConvertFrom-Json -InputObject $Text
            return , @($parsed)
        }
        $items = @($Text.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
        return , $items
    }
    if ($t -eq 'object') { return (ConvertFrom-Json -InputObject $Text -AsHashtable) }
    if ($Text -eq '""') { return '' }
    return $Text
}

function Format-Value {
    param($Value)
    if ($null -eq $Value) { return '(none)' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [array]) {
        if (@($Value).Count -eq 0) { return 'none' }
        return (@($Value) -join ', ')
    }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject]) {
        return (ConvertTo-Json -InputObject $Value -Depth 20 -Compress)
    }
    if ([string]$Value -eq '') { return '""' }
    return [string]$Value
}

function Get-PreviousValues {
    # The non-secure parameter values of the last deployment of this solution under the same name, as a hashtable.
    param($Deployment)
    $values = @{}
    if ($null -eq $Deployment) { return $values }
    $params = $Deployment['properties']['parameters']
    if ($null -eq $params) { return $values }
    foreach ($name in @($params.Keys)) {
        $entry = $params[$name]
        $type = ([string]$entry['type']).ToLowerInvariant()
        if ($type -like 'secure*') { continue }
        if ($entry.ContainsKey('value')) { $values[$name] = $entry['value'] }
    }
    return $values
}

function Get-RuleCarryOver {
    # Which of this solution's analytics and automation rules are enabled in the workspace now.
    param($AlertRules, $AutomationRules)
    $byName = @{}
    foreach ($r in @($AlertRules)) { if ($null -ne $r) { $byName[([string]$r['name']).ToLowerInvariant()] = $r } }
    $found = $false
    $enabled = [System.Collections.Generic.List[string]]::new()
    foreach ($rule in $script:AnalyticsRules) {
        $live = $byName[$rule.name.ToLowerInvariant()]
        if ($null -eq $live) { continue }
        $found = $true
        if ($live['properties']['enabled'] -eq $true) { $enabled.Add($rule.id) }
    }
    $autoByName = @{}
    foreach ($r in @($AutomationRules)) { if ($null -ne $r) { $autoByName[([string]$r['name']).ToLowerInvariant()] = $r } }
    $autoStates = [System.Collections.Generic.List[bool]]::new()
    foreach ($rule in $script:AutomationRules) {
        $live = $autoByName[$rule.name.ToLowerInvariant()]
        if ($null -eq $live) { continue }
        $autoStates.Add([bool]($live['properties']['triggeringLogic']['isEnabled'] -eq $true))
    }
    $automation = $null
    $note = ''
    if ($autoStates.Count -gt 0) {
        $on = @($autoStates | Where-Object { $_ }).Count
        $automation = $on -gt 0
        if ($on -gt 0 -and $on -lt $autoStates.Count) {
            $note = ('{0} of {1} of this solution''s automation rules are on now. enableAutomationRules is one switch for all of them, so it is kept on; the ones that are off will be turned on.' -f $on, $autoStates.Count)
        }
    }
    return [pscustomobject]@{
        AnalyticsFound = $found
        EnabledAnalyticsRules = $enabled.ToArray()
        AutomationFound = ($autoStates.Count -gt 0)
        EnableAutomationRules = $automation
        Note = $note
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# Discovery helpers and recommendations
# ---------------------------------------------------------------------------------------------------------------------

function ConvertTo-QueryRows {
    # A Log Analytics query response as a list of hashtables, column name -> value.
    param($Result)
    if ($null -eq $Result -or $null -eq $Result['tables']) { return }
    $table = @($Result['tables'])[0]
    $columns = @($table['columns'] | ForEach-Object { $_['name'] })
    foreach ($row in @($table['rows'])) {
        $item = @{}
        for ($i = 0; $i -lt $columns.Count; $i++) { $item[$columns[$i]] = @($row)[$i] }
        $item
    }
}

function Get-UsageByTable {
    # Table name -> MB billed in the window, from the Usage query rows.
    param($Rows)
    $usage = @{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $usage[[string]$r['DataType']] = [double]$r['MB']
    }
    return $usage
}

function Get-DataflowEstimate {
    # Dataflows per rule, as main.bicep counts them: the main rule holds the catch-all, the ASIM routes, the lake route
    # and every chosen lane whose family is not in laneFamilies; each listed family with a chosen lane gets its own rule.
    # A family-only lane whose family is not listed is left out: the template refuses it before it counts dataflows.
    param([hashtable]$Effective, $Lanes, [int]$AsimRouteCount = 8)
    $families = @($Effective['laneFamilies'])
    $vendors = @($Effective['nativeVendors'])
    $main = 1
    if ($Effective['enableAsim'] -eq $true) {
        $schemas = @($Effective['asimSchemas'])
        if ($schemas -contains '*') { $main += $AsimRouteCount } else { $main += $schemas.Count }
    }
    if ([string]$Effective['lakeTableName'] -ne '' -and @($Effective['lakeCategories']).Count -gt 0) { $main += 1 }
    $perFamily = [ordered]@{}
    foreach ($lane in @($Lanes)) {
        if (-not ($vendors -contains $lane.Option)) { continue }
        if ($families -contains $lane.Family) {
            if (-not $perFamily.Contains($lane.Family)) { $perFamily[$lane.Family] = 0 }
            $perFamily[$lane.Family] = $perFamily[$lane.Family] + 1
        }
        elseif (-not $lane.FamilyOnly) { $main += 1 }
    }
    $ordered = [ordered]@{}
    foreach ($f in $script:FamilyOrder) { if ($perFamily.Contains($f)) { $ordered[$f] = $perFamily[$f] } }
    return [pscustomobject]@{ Main = $main; Families = $ordered }
}

function Get-PlannedFamilyRules {
    # The family rules these values create, as deploy.sh lists them: <main rule>-<family> for each listed family with a
    # chosen lane.
    param([hashtable]$Effective, $Lanes)
    if ($Effective['deployDataPlane'] -eq $false) { return }
    $main = [string]$Effective['dataCollectionRuleName']
    $estimate = Get-DataflowEstimate -Effective $Effective -Lanes $Lanes
    foreach ($family in $estimate.Families.Keys) {
        [pscustomobject]@{ Name = "$main-$family"; Family = $family; MainRule = $main }
    }
}

function Get-FamilyRuleConflict {
    # Planned family rules whose name is taken by a rule without both of this solution's tags (the deploy.sh preflight).
    param($Planned, $ExistingRules)
    $byName = @{}
    foreach ($r in @($ExistingRules)) { if ($null -ne $r) { $byName[([string]$r['name']).ToLowerInvariant()] = $r } }
    foreach ($p in @($Planned)) {
        $existing = $byName[$p.Name.ToLowerInvariant()]
        if ($null -eq $existing) { continue }
        $tags = $existing['tags']
        if ($null -eq $tags) { $tags = @{} }
        $ours = ($tags['abstract-lane-family'] -eq $p.Family) -and ($tags['abstract-main-rule'] -eq $p.MainRule)
        if (-not $ours) {
            $shown = 'none'
            if ($tags.Count -gt 0) { $shown = (@($tags.Keys | Sort-Object | ForEach-Object { "$_=$($tags[$_])" }) -join ', ') }
            [pscustomobject]@{ Name = $p.Name; Family = $p.Family; Tags = $shown }
        }
    }
}

function Format-Megabytes {
    param([double]$Value)
    return ([math]::Round($Value, 1)).ToString([System.Globalization.CultureInfo]::InvariantCulture)
}

function Test-FamilyTablesHoldData {
    param([hashtable]$Context)
    $e = $Context.Effective
    $usage = $Context.Usage
    if ($e['deployDataPlane'] -eq $false) { return $null }
    $listed = @($e['laneFamilies'])
    $hits = [System.Collections.Generic.List[string]]::new()
    $tables = [System.Collections.Generic.List[string]]::new()
    $mb = 0.0
    foreach ($family in $script:FamilyOrder) {
        if (-not ($listed -contains $family)) {
            $familyTables = @($Context.Lanes | Where-Object { $_.Family -eq $family -and $_.Table -ne 'AbstractEventLogs_CL' -and -not $_.Table.StartsWith('ASim') } |
                    ForEach-Object { $_.Table } | Select-Object -Unique)
            $filled = @($familyTables | Where-Object { $usage.ContainsKey($_) -and $usage[$_] -gt 0 })
            if ($filled.Count -gt 0) {
                $hits.Add($family)
                foreach ($t in $filled) {
                    if (-not $tables.Contains($t)) { $tables.Add($t); $mb += $usage[$t] }
                }
            }
        }
    }
    if ($hits.Count -eq 0) { return $null }
    $main = [string]$e['dataCollectionRuleName']
    $rules = @($hits | ForEach-Object { "$main-$_" }) -join ', '
    return @{
        Fill = @{ tables = ($tables -join ', '); mb = (Format-Megabytes $mb); families = ($hits -join ', '); rules = $rules }
        Set = @{ laneFamilies = @(@($listed) + @($hits)) }
    }
}

function Test-NetworkDataWithoutLake {
    param([hashtable]$Context)
    $e = $Context.Effective
    $usage = $Context.Usage
    if ($e['deployDataPlane'] -eq $false -or [string]$e['lakeTableName'] -ne '') { return $null }
    $filled = @($script:NetworkTables | Where-Object { $usage.ContainsKey($_) -and $usage[$_] -gt 0 })
    if ($filled.Count -eq 0) { return $null }
    $mb = 0.0
    foreach ($t in $filled) { $mb += $usage[$t] }
    return @{ Fill = @{ tables = ($filled -join ', '); mb = (Format-Megabytes $mb) }; Set = @{} }
}

function Test-FamilyOnlyLaneWithoutFamily {
    param([hashtable]$Context)
    $e = $Context.Effective
    $vendors = @($e['nativeVendors'])
    $listed = @($e['laneFamilies'])
    $missing = @($Context.Lanes | Where-Object { $_.FamilyOnly -and ($vendors -contains $_.Option) -and -not ($listed -contains $_.Family) })
    if ($missing.Count -eq 0) { return $null }
    $families = @($missing | ForEach-Object { $_.Family } | Select-Object -Unique)
    $names = @($missing | ForEach-Object { "$($_.Option) (family $($_.Family))" } | Select-Object -Unique)
    return @{ Fill = @{ vendors = ($names -join ', ') }; Set = @{ laneFamilies = @(@($listed) + @($families)) } }
}

function Test-RuleOver20Dataflows {
    param([hashtable]$Context)
    $e = $Context.Effective
    $estimate = Get-DataflowEstimate -Effective $e -Lanes $Context.Lanes -AsimRouteCount $Context.AsimRouteCount
    $over = [System.Collections.Generic.List[string]]::new()
    $main = [string]$e['dataCollectionRuleName']
    if ($estimate.Main -gt 20) { $over.Add(('{0} dataflows on {1}' -f $estimate.Main, $main)) }
    foreach ($f in $estimate.Families.Keys) {
        if ($estimate.Families[$f] -gt 20) { $over.Add(('{0} dataflows on {1}-{2}' -f $estimate.Families[$f], $main, $f)) }
    }
    if ($over.Count -eq 0) { return $null }
    return @{ Fill = @{ counts = ($over -join '; ') }; Set = @{} }
}

function Test-FamilyRuleNotOurs {
    param([hashtable]$Context)
    $planned = @(Get-PlannedFamilyRules -Effective $Context.Effective -Lanes $Context.Lanes)
    $conflicts = @(Get-FamilyRuleConflict -Planned $planned -ExistingRules $Context.DataCollectionRules)
    if ($conflicts.Count -eq 0) { return $null }
    $rules = @($conflicts | ForEach-Object { $_.Name }) -join ', '
    $families = @($conflicts | ForEach-Object { $_.Family }) -join ', '
    return @{ Fill = @{ rules = $rules; families = $families }; Set = @{} }
}

function Test-RecommendationCondition {
    # $null when the condition does not hold; otherwise a hashtable: Fill (values for the reason's {names}) and Set
    # (values to suggest, on top of the row's own "set").
    param([string]$Condition, [hashtable]$Context)
    $e = $Context.Effective
    if ($Condition -eq 'family-tables-hold-data') { return (Test-FamilyTablesHoldData -Context $Context) }
    if ($Condition -eq 'asim-off') {
        if ($e['deployDataPlane'] -eq $false -or $e['enableAsim'] -eq $true) { return $null }
        return @{ Fill = @{}; Set = @{} }
    }
    if ($Condition -eq 'asim-stored-twice') {
        if ($e['excludeAsimFromAbstractTable'] -eq $true) { return $null }
        if ($e['enableAsim'] -eq $true) { return @{ Fill = @{}; Set = @{} } }
        # Store-once also keeps a main-rule vendor lane's events out of AbstractEventLogs_CL, with no ASIM route, when
        # excludeNativeVendorsFromAsim is on (main.bicep excludeLane). A lane on its family's rule is stored once already.
        if ($e['deployDataPlane'] -eq $false -or $e['excludeNativeVendorsFromAsim'] -eq $false) { return $null }
        $vendors = @($e['nativeVendors']); $families = @($e['laneFamilies'])
        $mainLane = @($Context.Lanes | Where-Object { ($vendors -contains $_.Option) -and -not $_.FamilyOnly -and -not ($families -contains $_.Family) })
        if ($mainLane.Count -gt 0) { return @{ Fill = @{}; Set = @{} } }
        return $null
    }
    if ($Condition -eq 'network-data-without-lake') { return (Test-NetworkDataWithoutLake -Context $Context) }
    if ($Condition -eq 'family-only-lane-without-family') { return (Test-FamilyOnlyLaneWithoutFamily -Context $Context) }
    if ($Condition -eq 'rule-over-20-dataflows') { return (Test-RuleOver20Dataflows -Context $Context) }
    if ($Condition -eq 'family-rule-not-ours') { return (Test-FamilyRuleNotOurs -Context $Context) }
    throw "Unknown recommendation condition $Condition"
}

function Get-Recommendation {
    # Every recommendation row whose condition holds, with its reason filled in and the values it suggests.
    param([hashtable]$Context)
    foreach ($row in $script:Recommendations) {
        $hit = Test-RecommendationCondition -Condition $row.condition -Context $Context
        if ($null -eq $hit) { continue }
        $set = [ordered]@{}
        if ($null -ne $row.PSObject.Properties['set']) {
            foreach ($p in $row.set.PSObject.Properties) { $set[$p.Name] = $p.Value }
        }
        foreach ($k in $hit.Set.Keys) { $set[$k] = $hit.Set[$k] }
        $reason = [string]$row.reason
        foreach ($k in $hit.Fill.Keys) { $reason = $reason.Replace('{' + $k + '}', [string]$hit.Fill[$k]) }
        [pscustomobject]@{ Id = $row.id; Warning = [bool]$row.warning; Set = $set; Reason = $reason }
    }
}

function Test-AskWhen {
    param($Row, [hashtable]$Effective)
    if ($null -eq $Row.PSObject.Properties['when']) { return $true }
    $w = $Row.when
    $value = $Effective[$w.parameter]
    if ($null -ne $w.PSObject.Properties['equals']) { return ($value -eq $w.equals) }
    if ($null -ne $w.PSObject.Properties['notEquals']) { return ([string]$value -ne [string]$w.notEquals) }
    if ($null -ne $w.PSObject.Properties['contains']) { return (@($value) -contains $w.contains) }
    return $true
}

# ---------------------------------------------------------------------------------------------------------------------
# Answers, settings and summary
# ---------------------------------------------------------------------------------------------------------------------

function Read-AnswersFile {
    # Loads and checks an answers file. Refuses a secure parameter, an unknown parameter or a value of the wrong type.
    param([string]$Path, $Parameters)
    if (-not (Test-Path -LiteralPath $Path)) { Stop-Installer "Answers file not found: $Path" 2 }
    try { $answers = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable }
    catch { Stop-Installer "Answers file is not valid JSON: $Path" 2 }
    if ($answers['answersVersion'] -ne 1) { Stop-Installer 'Answers file: answersVersion must be 1.' 2 }
    if ($answers['level'] -and -not (@('Quick', 'Standard', 'Advanced') -contains $answers['level'])) {
        Stop-Installer 'Answers file: level must be Quick, Standard or Advanced.' 2
    }
    $byName = @{}
    foreach ($p in $Parameters) { $byName[$p.Name] = $p }
    $values = $answers['parameters']
    if ($null -eq $values) { $values = @{} }
    foreach ($name in @($values.Keys)) {
        if (-not $byName.ContainsKey($name)) { Stop-Installer "Answers file: $name is not a parameter of azuredeploy.json." 2 }
        if ($byName[$name].Secure) { Stop-Installer "Answers file: $name is a secure parameter and is never stored in an answers file; set it in the environment." 2 }
        $why = Test-ParameterValue -Parameter $byName[$name] -Value $values[$name]
        if ($why -ne '') { Stop-Installer "Answers file: $why." 2 }
    }
    $answers['parameters'] = $values
    return $answers
}

function New-AnswersObject {
    # The answers file content: every choice, never a secure value.
    param([hashtable]$State, $Parameters)
    $secure = @{}
    foreach ($p in $Parameters) { if ($p.Secure) { $secure[$p.Name] = $true } }
    $values = [ordered]@{}
    foreach ($name in @($State.Values.Keys | Sort-Object)) {
        if ($secure.ContainsKey($name)) { continue }
        if ($name -eq 'enabledAnalyticsRules' -and $State.CarryOverAnalyticsRules) { continue }
        if ($name -eq 'enableAutomationRules' -and $State.CarryOverAutomationRules) { continue }
        $values[$name] = $State.Values[$name]
    }
    return [ordered]@{
        answersVersion = 1
        level = $State.Level
        subscriptionId = $State.SubscriptionId
        resourceGroup = $State.ResourceGroup
        location = $State.Location
        createResourceGroup = [bool]$State.CreateResourceGroup
        registerProviders = [bool]$State.RegisterProviders
        carryOverAnalyticsRules = [bool]$State.CarryOverAnalyticsRules
        carryOverAutomationRules = [bool]$State.CarryOverAutomationRules
        parameters = $values
        app = $State.App
        verify = [bool]$State.Verify
        connectAbstract = $State.Connect
    }
}

function Get-OutputValue {
    param($Outputs, [string]$Name)
    if ($null -eq $Outputs) { return $null }
    $o = $Outputs[$Name]
    if ($null -eq $o) { return $null }
    return $o['value']
}

function Get-SettingsObject {
    # Every value Abstract needs, from the deployment outputs and what the run chose. No secret: the client secret and
    # the Abstract API key appear only as the Key Vault URIs that hold them.
    param($Outputs, [hashtable]$Effective, [hashtable]$Context)
    $destination = Get-OutputValue -Outputs $Outputs -Name 'abstractDestination'
    if ($null -eq $destination) { $destination = @{} }
    $tenant = $destination['tenant_id']
    if (-not $tenant) { $tenant = $Context.TenantId }
    $endpoint = $destination['data_collection_endpoint']
    if (-not $endpoint) { $endpoint = Get-OutputValue -Outputs $Outputs -Name 'dataCollectionEndpointUrl' }
    $ruleId = $destination['data_collection_rule_id']
    if (-not $ruleId) { $ruleId = Get-OutputValue -Outputs $Outputs -Name 'dataCollectionRuleImmutableId' }
    $stream = $destination['log_stream_name']
    if (-not $stream) { $stream = Get-OutputValue -Outputs $Outputs -Name 'logStreamName' }
    $families = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @(Get-OutputValue -Outputs $Outputs -Name 'laneDataCollectionRules')) {
        if ($null -eq $r -or $r.Count -eq 0) { continue }
        $families.Add([ordered]@{
                family = $r['family']; name = $r['data_collection_rule_name']; immutableId = $r['data_collection_rule_id']
                streamName = $r['log_stream_name']; dataFlowCount = $r['dataFlowCount']
            })
    }
    return [ordered]@{
        settingsVersion = 1
        generatedAt = $Context.GeneratedAt
        tenantId = $tenant
        subscriptionId = $Context.SubscriptionId
        resourceGroup = $Context.ResourceGroup
        deploymentName = $script:DeploymentName
        clientId = $Context.ClientId
        servicePrincipalObjectId = [string]$Effective['principalId']
        clientSecretKeyVaultUri = $Context.ClientSecretUri
        abstractApiKeySecretUri = [string](Get-OutputValue -Outputs $Outputs -Name 'abstractApiKeySecretUri')
        dataCollectionEndpointUrl = $endpoint
        mainRule = [ordered]@{
            name = [string]$Effective['dataCollectionRuleName']; immutableId = $ruleId; streamName = $stream
            dataFlowCount = (Get-OutputValue -Outputs $Outputs -Name 'dataFlowCount')
        }
        laneFamilyRules = $families.ToArray()
        workspace = [ordered]@{ name = [string](Get-OutputValue -Outputs $Outputs -Name 'workspaceName'); id = $Context.WorkspaceId; resourceId = [string](Get-OutputValue -Outputs $Outputs -Name 'workspaceResourceId') }
        template = [ordered]@{ contentVersion = $Context.Template.contentVersion; templateHash = $Context.Template.templateHash; release = $Context.Template.release }
    }
}

function Get-SummaryText {
    # The settings in plain words, one page, to hand to Abstract.
    param($Settings, $Checks, [string[]]$Files)
    $s = $Settings
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('# Abstract Security for Microsoft Sentinel: deployment summary')
    $lines.Add('')
    $lines.Add(('Written {0} by Install-AbstractSentinel.ps1. It holds no secret.' -f $s.generatedAt))
    $lines.Add('')
    $lines.Add('## Values for the Abstract Azure Sentinel Destination')
    $lines.Add('')
    $lines.Add(('- Application Tenant ID: {0}' -f $s.tenantId))
    $lines.Add(('- Client ID: {0}' -f $(if ($s.clientId) { $s.clientId } else { 'not set by this run; use the Abstract app''s Application (client) ID' })))
    if ($s.clientSecretKeyVaultUri) { $lines.Add(('- Client Secret Value: in Key Vault, secret {0}' -f $s.clientSecretKeyVaultUri)) }
    else { $lines.Add('- Client Secret Value: not stored by this run; use the secret you created for the Abstract app') }
    $lines.Add(('- Data Collection Endpoint: {0}' -f $s.dataCollectionEndpointUrl))
    $lines.Add(('- Data Collection Rule ID: {0} (rule {1})' -f $s.mainRule.immutableId, $s.mainRule.name))
    $lines.Add(('- Log Stream Name: {0}' -f $s.mainRule.streamName))
    $lines.Add('')
    if (@($s.laneFamilyRules).Count -gt 0) {
        $lines.Add('## Lane family rules')
        $lines.Add('')
        $lines.Add('Each rule needs its own Abstract Sentinel destination, with the same tenant, client and endpoint, routing only that family''s sources to it.')
        $lines.Add('')
        foreach ($r in $s.laneFamilyRules) {
            $lines.Add(('- {0}: rule {1}, Data Collection Rule ID {2}, stream {3}' -f $r.family, $r.name, $r.immutableId, $r.streamName))
        }
        $lines.Add('')
    }
    $lines.Add('## Where it is')
    $lines.Add('')
    $lines.Add(('- Subscription {0}, resource group {1}, deployment {2}' -f $s.subscriptionId, $s.resourceGroup, $s.deploymentName))
    $lines.Add(('- Workspace {0} (workspace ID {1})' -f $s.workspace.name, $s.workspace.id))
    if ($s.abstractApiKeySecretUri) { $lines.Add(('- The playbooks read the Abstract API key from {0}' -f $s.abstractApiKeySecretUri)) }
    $lines.Add(('- Template: content version {0}, template hash {1}, release {2}' -f $s.template.contentVersion, $s.template.templateHash, $s.template.release))
    $lines.Add('')
    if (@($Checks).Count -gt 0) {
        $lines.Add('## Checks')
        $lines.Add('')
        foreach ($c in $Checks) { $lines.Add(('- {0}: {1}. {2}' -f $c.Check, $c.Status, $c.Reason)) }
        $lines.Add('')
    }
    $lines.Add('## Files')
    $lines.Add('')
    foreach ($f in $Files) { $lines.Add("- $f") }
    return ($lines -join "`n") + "`n"
}

function Write-JsonFile {
    param([string]$Path, $Value)
    [System.IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Value -Depth 20) + "`n")
}

function New-ParametersDocument {
    # An ARM parameters file for the given values.
    param([hashtable]$Values)
    $params = [ordered]@{}
    foreach ($name in @($Values.Keys | Sort-Object)) { $params[$name] = [ordered]@{ value = $Values[$name] } }
    return [ordered]@{
        '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'
        contentVersion = '1.0.0.0'
        parameters = $params
    }
}

function New-PrivateFolder {
    # A folder only the current user can read, inside the output folder.
    param([string]$Parent)
    $path = Join-Path $Parent ('.private-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $path | Out-Null
    if (-not $IsWindows) { & chmod 700 $path | Out-Null }
    return $path
}

# ---------------------------------------------------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------------------------------------------------

function Invoke-Preflight {
    param([hashtable]$State)
    Write-Step '1. Preflight'
    if ($null -eq (Get-Command az -ErrorAction SilentlyContinue)) {
        Stop-Installer 'The Azure CLI (az) is not on PATH. Run this in Azure Cloud Shell, or install the Azure CLI 2.60 or later.' 4
    }
    $version = Get-AzCliVersion
    if ($null -eq $version) { Write-Status 'warn' 'Could not read the Azure CLI version.' }
    elseif ($version -lt $script:MinimumAzVersion) { Stop-Installer "Azure CLI $version is older than $($script:MinimumAzVersion). Run az upgrade." 4 }
    else { Write-Status 'pass' "Azure CLI $version" }

    $account = Invoke-AzJson -Arguments @('account', 'show') -AllowFailure
    if ($null -eq $account) { Stop-Installer 'The Azure CLI is not signed in. Run az login, then run this again.' 4 }
    Write-Status 'pass' ('Signed in as {0} ({1})' -f $account['user']['name'], $account['user']['type'])
    $State.SignedInType = [string]$account['user']['type']
    $State.SignedInName = [string]$account['user']['name']

    $subs = @(Invoke-AzJson -Arguments @('account', 'list') | Where-Object { $_['state'] -eq 'Enabled' })
    if ($State.Answers -and $State.Answers['subscriptionId']) {
        $State.SubscriptionId = [string]$State.Answers['subscriptionId']
    }
    elseif ($script:Interactive -and $subs.Count -gt 1) {
        $current = 0
        for ($i = 0; $i -lt $subs.Count; $i++) { if ($subs[$i]['isDefault']) { $current = $i } }
        $pick = Read-Menu -Question 'Subscription:' -Options @($subs | ForEach-Object { '{0} ({1})' -f $_['name'], $_['id'] }) -Default ($current + 1) -Name 'subscriptionId'
        $State.SubscriptionId = [string]$subs[$pick]['id']
    }
    else { $State.SubscriptionId = [string]$account['id'] }
    $sub = @($subs | Where-Object { $_['id'] -eq $State.SubscriptionId })
    if ($sub.Count -eq 0) { Stop-Installer "Subscription $($State.SubscriptionId) is not one this sign-in can use." 4 }
    $State.TenantId = [string]$sub[0]['tenantId']
    Write-Status 'pass' ('Subscription {0} ({1}), tenant {2}' -f $sub[0]['name'], $State.SubscriptionId, $State.TenantId)

    $State.SignedInObjectId = Get-SignedInObjectId -Account $account
    foreach ($ns in @('Microsoft.Insights', 'Microsoft.OperationalInsights', 'Microsoft.SecurityInsights', 'Microsoft.OperationsManagement')) {
        $p = Invoke-AzJson -Arguments @('provider', 'show', '--namespace', $ns, '--subscription', $State.SubscriptionId) -AllowFailure
        $stateText = 'unknown'
        if ($null -ne $p) { $stateText = [string]$p['registrationState'] }
        if ($stateText -eq 'Registered') { Write-Status 'pass' "$ns registered"; continue }
        Write-Status 'warn' "$ns is $stateText in this subscription."
        $register = $false
        if ($State.Answers) { $register = [bool]$State.Answers['registerProviders'] }
        elseif ($script:Interactive) { $register = Read-YesNo -Question "Register $ns now (a subscription-level change)?" -Default $true -Name 'registerProviders' }
        if (-not $register) { Stop-Installer "$ns must be registered before the deployment. Run: az provider register --namespace $ns" 4 }
        $State.RegisterProviders = $true
        Invoke-Az -Arguments @('provider', 'register', '--namespace', $ns, '--subscription', $State.SubscriptionId, '--wait') | Out-Null
        Write-Status 'pass' "$ns registered"
    }
}

function Get-SignedInObjectId {
    param($Account)
    if ($Account['user']['type'] -eq 'servicePrincipal') {
        $r = Invoke-Az -Arguments @('ad', 'sp', 'show', '--id', [string]$Account['user']['name'], '--query', 'id', '-o', 'tsv') -AllowFailure
    }
    else {
        $r = Invoke-Az -Arguments @('ad', 'signed-in-user', 'show', '--query', 'id', '-o', 'tsv') -AllowFailure
    }
    if ($r.ExitCode -ne 0) { return '' }
    return $r.Text.Trim()
}

function Show-RoleCheck {
    # Reports whether the signed-in identity's roles cover each step. Roles held through a group count; a role that
    # needs activation (Privileged Identity Management) and is not active does not show here.
    param([hashtable]$State, [string]$Scope)
    if (-not $State.SignedInObjectId) { Write-Status 'warn' 'Could not read the signed-in identity''s object ID, so its roles were not checked.'; return }
    $assignments = Invoke-AzJson -Arguments @('role', 'assignment', 'list', '--assignee', $State.SignedInObjectId, '--scope', $Scope,
        '--include-inherited', '--include-groups', '--subscription', $State.SubscriptionId) -AllowFailure
    $roles = @(@($assignments) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_['roleDefinitionName'] } | Select-Object -Unique)
    $State.Roles = $roles
    $resources = ($roles -contains 'Owner') -or ($roles -contains 'Contributor')
    $grants = ($roles -contains 'Owner') -or ($roles -contains 'User Access Administrator') -or ($roles -contains 'Role Based Access Control Administrator')
    if ($resources) { Write-Status 'pass' 'Create the resources: Owner or Contributor held.' }
    else { Write-Status 'warn' 'Create the resources needs Contributor or Owner on the resource group; neither was found.' }
    if ($grants) { Write-Status 'pass' 'Role assignments (the Abstract app on the rule, the playbooks): Owner or User Access Administrator held.' }
    else { Write-Status 'warn' 'Role assignments need Owner or User Access Administrator; neither was found. The deployment fails when principalId is set or playbook roles are granted.' }
    $dirRoles = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', 'https://graph.microsoft.com/v1.0/me/memberOf/microsoft.graph.directoryRole') -AllowFailure
    $names = @()
    if ($null -ne $dirRoles) { $names = @(@($dirRoles['value']) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_['displayName'] }) }
    $appRoles = @('Global Administrator', 'Application Administrator', 'Cloud Application Administrator', 'Application Developer')
    if (@($names | Where-Object { $appRoles -contains $_ }).Count -gt 0) { Write-Status 'pass' 'Create the app: an Entra role that can register apps is held.' }
    else { Write-Status 'warn' 'Create the app: no Entra role that registers apps was found. Creating it still works when your tenant lets users register applications; otherwise use an existing app.' }
}

function Invoke-Discovery {
    param([hashtable]$State)
    Write-Step '2. Discover (read-only)'
    $sub = $State.SubscriptionId
    $workspaces = @(Get-ArmList -Path "/subscriptions/$sub/providers/Microsoft.OperationalInsights/workspaces?api-version=2023-09-01")
    $sentinel = [System.Collections.Generic.List[object]]::new()
    foreach ($w in $workspaces) {
        $states = @(Get-ArmList -Path ('{0}/providers/Microsoft.SecurityInsights/onboardingStates?api-version=2024-09-01' -f $w['id']) -AllowFailure)
        if ($states.Count -gt 0) { $sentinel.Add($w) }
    }
    $State.SentinelWorkspaces = $sentinel.ToArray()
    Write-Info ('{0} Log Analytics workspaces in the subscription, {1} with Microsoft Sentinel.' -f $workspaces.Count, $sentinel.Count)
    Select-Workspace -State $State
    Initialize-OutputFolder -State $State

    $rgPath = "/subscriptions/$sub/resourceGroups/$($State.ResourceGroup)"
    $group = Invoke-AzJson -Arguments @('group', 'show', '--name', $State.ResourceGroup, '--subscription', $sub) -AllowFailure
    $State.ResourceGroupExists = $null -ne $group
    if ($null -ne $group) { $State.ResourceGroupLocation = [string]$group['location'] }
    $scope = "/subscriptions/$sub"
    if ($State.ResourceGroupExists) { $scope = $rgPath }
    Show-RoleCheck -State $State -Scope $scope
    $State.Previous = $null
    $State.DataCollectionRules = @()
    $State.Usage = @{}
    $State.AlertRules = @()
    $State.AutomationRuleList = @()
    if ($State.ResourceGroupExists) {
        $State.Previous = Invoke-AzJson -Arguments @('deployment', 'group', 'show', '--resource-group', $State.ResourceGroup, '--name', $script:DeploymentName, '--subscription', $sub) -AllowFailure
        if ($null -ne $State.Previous) { Write-Info ('A previous deployment of this solution is in {0}; its values are the starting point.' -f $State.ResourceGroup) }
        $State.DataCollectionRules = @(Get-ArmList -Path "$rgPath/providers/Microsoft.Insights/dataCollectionRules?api-version=2023-03-11" -AllowFailure)
        $endpoints = @(Get-ArmList -Path "$rgPath/providers/Microsoft.Insights/dataCollectionEndpoints?api-version=2023-03-11" -AllowFailure)
        Write-Info ('{0} Data Collection Endpoints and {1} Data Collection Rules in the resource group.' -f $endpoints.Count, $State.DataCollectionRules.Count)
    }
    if ($State.WorkspaceResourceId) { Read-WorkspaceState -State $State }
}

function Read-WorkspaceState {
    # Read-only: what the chosen workspace holds now (Usage over 30 days, Content hub solutions, analytics and
    # automation rules).
    param([hashtable]$State)
    $ws = $State.WorkspaceResourceId
    if (-not $State.WorkspaceId) {
        $doc = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', "$($ws)?api-version=2023-09-01") -AllowFailure
        if ($null -ne $doc) { $State.WorkspaceId = [string]$doc['properties']['customerId'] }
    }
    if ($State.WorkspaceId) {
        $rows = @(Invoke-LogQuery -State $State -Query 'Usage | where TimeGenerated > ago(30d) | summarize MB = sum(Quantity) by DataType | order by MB desc')
        $State.Usage = Get-UsageByTable -Rows $rows
        Write-Info ('{0} tables received data in the last 30 days.' -f $State.Usage.Count)
    }
    $packages = @(Get-ArmList -Path "$ws/providers/Microsoft.SecurityInsights/contentPackages?api-version=2024-09-01" -AllowFailure)
    Write-Info ('{0} Content hub solutions installed.' -f $packages.Count)
    $State.AlertRules = @(Get-ArmList -Path "$ws/providers/Microsoft.SecurityInsights/alertRules?api-version=2024-09-01" -AllowFailure)
    $State.AutomationRuleList = @(Get-ArmList -Path "$ws/providers/Microsoft.SecurityInsights/automationRules?api-version=2024-09-01" -AllowFailure)
    $enabled = @($State.AlertRules | Where-Object { $_['properties']['enabled'] -eq $true }).Count
    Write-Info ('{0} analytics rules ({1} enabled) and {2} automation rules.' -f $State.AlertRules.Count, $enabled, $State.AutomationRuleList.Count)
}

function Select-Workspace {
    param([hashtable]$State)
    $a = $State.Answers
    $State.Workspace = $null
    $State.WorkspaceResourceId = ''
    if ($a) {
        $State.ResourceGroup = [string]$a['resourceGroup']
        $State.Location = [string]$a['location']
        $State.CreateResourceGroup = [bool]$a['createResourceGroup']
        $p = $a['parameters']
        if ($p.ContainsKey('workspaceName')) { $State.Values['workspaceName'] = [string]$p['workspaceName'] }
        if ($p['createWorkspace'] -eq $false) {
            $match = @($State.SentinelWorkspaces | Where-Object { $_['name'] -eq $p['workspaceName'] -and ($_['id'] -split '/')[4] -eq $State.ResourceGroup })
            if ($match.Count -eq 0) { Stop-Installer "Answers file: no workspace $($p['workspaceName']) with Microsoft Sentinel in resource group $($State.ResourceGroup)." 2 }
            Set-ChosenWorkspace -State $State -Workspace $match[0]
        }
        if (-not $State.ResourceGroup) { Stop-Installer 'Answers file: resourceGroup is required.' 2 }
        return
    }
    $options = @($State.SentinelWorkspaces | ForEach-Object { '{0} (resource group {1}, {2})' -f $_['name'], ($_['id'] -split '/')[4], $_['location'] })
    $options += 'Create a new workspace with Microsoft Sentinel'
    $pick = Read-Menu -Question 'Workspace:' -Options $options -Default 1 -Name 'workspaceName'
    if ($pick -lt $State.SentinelWorkspaces.Count) {
        Set-ChosenWorkspace -State $State -Workspace $State.SentinelWorkspaces[$pick]
        return
    }
    $State.ResourceGroup = Read-Text -Question 'Resource group for the new workspace' -Default 'abstract-sentinel' -Name 'resourceGroup'
    $State.Location = Read-Text -Question 'Region' -Default 'eastus' -Name 'location'
    $State.Values['createWorkspace'] = $true
    $State.Values['workspaceName'] = Read-Text -Question 'Workspace name (empty generates abstract-sentinel-<hash>)' -Default '' -Name 'workspaceName'
}

function Set-ChosenWorkspace {
    param([hashtable]$State, $Workspace)
    $State.Workspace = $Workspace
    $State.WorkspaceResourceId = [string]$Workspace['id']
    $State.ResourceGroup = ($Workspace['id'] -split '/')[4]
    $State.Location = [string]$Workspace['location']
    $State.WorkspaceId = [string]$Workspace['properties']['customerId']
    $State.Values['createWorkspace'] = $false
    $State.Values['workspaceName'] = [string]$Workspace['name']
    Write-Info ('Workspace {0} in resource group {1}, {2}.' -f $Workspace['name'], $State.ResourceGroup, $State.Location)
}

function Initialize-OutputFolder {
    param([hashtable]$State)
    if (-not $State.OutputFolder) {
        $name = [string]$State.Values['workspaceName']
        if (-not $name) { $name = 'new-workspace' }
        $State.OutputFolder = Join-Path (Get-Location) ('abstract-sentinel-{0}-{1}' -f $name, (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
    }
    if (-not (Test-Path -LiteralPath $State.OutputFolder)) { New-Item -ItemType Directory -Path $State.OutputFolder | Out-Null }
    $State.OutputFolder = (Resolve-Path -LiteralPath $State.OutputFolder).Path
    Write-Info "Output folder: $($State.OutputFolder)"
}

function Invoke-LogQuery {
    # A KQL query through the Log Analytics API. The body goes in a file because PowerShell 7.2 mangles a JSON argument.
    param([hashtable]$State, [string]$Query)
    $file = Join-Path $State.OutputFolder ('.query-' + [guid]::NewGuid().ToString('N') + '.json')
    [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject @{ query = $Query } -Compress))
    try {
        $r = Invoke-AzJson -Arguments @('rest', '--method', 'post', '--resource', 'https://api.loganalytics.io',
            '--url', "https://api.loganalytics.io/v1/workspaces/$($State.WorkspaceId)/query", '--body', "@$file") -AllowFailure
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    return (ConvertTo-QueryRows $r)
}

function Get-RecommendationContext {
    param([hashtable]$State)
    $effective = @{}
    foreach ($p in $State.Parameters) { $effective[$p.Name] = Get-EffectiveValue -Parameters $State.Parameters -Values $State.Values -Name $p.Name }
    return @{
        Effective = $effective; Usage = $State.Usage; Lanes = $State.Lanes; AsimRouteCount = $State.AsimRouteCount
        DataCollectionRules = $State.DataCollectionRules
    }
}

function Set-StartingValues {
    # Starting point: the previous deployment's values, then the rules enabled in the workspace now, then the answers file.
    param([hashtable]$State)
    $previous = Get-PreviousValues -Deployment $State.Previous
    foreach ($k in $previous.Keys) {
        if ($k -eq 'createWorkspace' -or $k -eq 'workspaceName') { continue }
        if (-not $State.Values.ContainsKey($k)) { $State.Values[$k] = $previous[$k] }
    }
    if ($null -ne $State.Previous -and $State.Values['createWorkspace'] -eq $true) {
        # A redeploy over a workspace this solution created: keep the generated name, or a new one would be made.
        $State.Values['createWorkspace'] = $false
        $State.Values['workspaceName'] = [string]$State.Previous['properties']['outputs']['workspaceName']['value']
        $State.WorkspaceResourceId = [string]$State.Previous['properties']['outputs']['workspaceResourceId']['value']
        Write-Info ('The previous deployment created workspace {0}; it is used again.' -f $State.Values['workspaceName'])
        Read-WorkspaceState -State $State
    }
    if ($State.Values['createWorkspace'] -eq $false -and $State.Workspace -and $State.ResourceGroupLocation -and
        -not $State.Values.ContainsKey('existingWorkspaceLocation') -and [string]$State.Workspace['location'] -ne $State.ResourceGroupLocation) {
        # The rule must be in the workspace's region; the template's default is the resource group's.
        $State.Values['existingWorkspaceLocation'] = [string]$State.Workspace['location']
        Write-Info ('The workspace is in {0} and the resource group in {1}: existingWorkspaceLocation = {0}.' -f $State.Workspace['location'], $State.ResourceGroupLocation)
    }
    $carry = Get-RuleCarryOver -AlertRules $State.AlertRules -AutomationRules $State.AutomationRuleList
    $State.CarryOverAnalyticsRules = $carry.AnalyticsFound
    $State.CarryOverAutomationRules = $carry.AutomationFound
    $a = $State.Answers
    if ($a) {
        foreach ($k in @($a['parameters'].Keys)) { $State.Values[$k] = $a['parameters'][$k] }
        if ($a.ContainsKey('carryOverAnalyticsRules') -and -not $a['carryOverAnalyticsRules']) { $State.CarryOverAnalyticsRules = $false }
        if ($a.ContainsKey('carryOverAutomationRules') -and -not $a['carryOverAutomationRules']) { $State.CarryOverAutomationRules = $false }
    }
    if ($State.CarryOverAnalyticsRules) {
        $State.Values['enabledAnalyticsRules'] = @($carry.EnabledAnalyticsRules)
        Write-Info ('Analytics rules enabled now, kept: {0}.' -f (Format-Value @($carry.EnabledAnalyticsRules)))
    }
    if ($State.CarryOverAutomationRules) {
        $State.Values['enableAutomationRules'] = [bool]$carry.EnableAutomationRules
        Write-Info ('Automation rules on now, kept: enableAutomationRules = {0}.' -f (Format-Value ([bool]$carry.EnableAutomationRules)))
        if ($carry.Note) { Write-Status 'warn' $carry.Note }
    }
}

function Show-Recommendation {
    param($Recommendations)
    Write-Step '3. Recommend'
    if (@($Recommendations).Count -eq 0) { Write-Info 'Nothing to suggest for these values.'; return }
    foreach ($r in $Recommendations) {
        $kind = 'suggest'
        if ($r.Warning) { $kind = 'warn' }
        $set = @($r.Set.Keys | ForEach-Object { '{0} = {1}' -f $_, (Format-Value $r.Set[$_]) }) -join '; '
        if ($set) { Write-Status $kind ('{0}: {1}' -f $r.Id, $set) } else { Write-Status $kind $r.Id }
        Write-Info ('         ' + $r.Reason)
    }
}

function Get-RecommendedValue {
    param($Recommendations, [string]$Name)
    foreach ($r in $Recommendations) { if (-not $r.Warning -and $r.Set.Contains($Name)) { return @{ Value = $r.Set[$Name]; Id = $r.Id } } }
    return $null
}

function Read-ParameterValue {
    # One prompt: the description, the current value and the recommended one. Enter takes the recommended value, or the
    # current one when nothing is recommended.
    param([hashtable]$State, $Parameter, $Recommendations)
    $current = Get-EffectiveValue -Parameters $State.Parameters -Values $State.Values -Name $Parameter.Name
    $rec = Get-RecommendedValue -Recommendations $Recommendations -Name $Parameter.Name
    Write-Host ''
    Write-Host ('   {0} ({1})' -f $Parameter.Name, $Parameter.Type) -ForegroundColor White
    Write-Info $Parameter.Description
    if (@($Parameter.Allowed).Count -gt 0) { Write-Info ('Allowed: {0}' -f (@($Parameter.Allowed) -join ', ')) }
    $currentText = Format-Value $current
    if ($Parameter.DefaultIsExpression -and -not $State.Values.ContainsKey($Parameter.Name)) { $currentText = 'computed by the template' }
    Write-Info ('Current: {0}' -f $currentText)
    $default = $currentText
    if ($null -ne $rec) {
        Write-Info ('Recommended ({0}): {1}' -f $rec.Id, (Format-Value $rec.Value))
        $default = Format-Value $rec.Value
    }
    while ($true) {
        $text = Read-Text -Question 'Value (Enter keeps the value in brackets)' -Default $default -Name $Parameter.Name
        if ($text -eq $default) {
            if ($null -ne $rec) { $State.Values[$Parameter.Name] = $rec.Value }
            return
        }
        try {
            $value = ConvertFrom-AnswerText -Parameter $Parameter -Text $text
            $why = Test-ParameterValue -Parameter $Parameter -Value $value
            if ($why -eq '') { $State.Values[$Parameter.Name] = $value; $State.Chosen[$Parameter.Name] = $true; return }
            Write-Info $why
        }
        catch { Write-Info $_.Exception.Message }
    }
}

function Invoke-Choose {
    param([hashtable]$State)
    Write-Step '4. Choose'
    if (-not $State.Level) {
        if ($State.Answers -and $State.Answers['level']) { $State.Level = [string]$State.Answers['level'] }
        elseif ($script:Interactive) {
            $levels = @('Quick: three questions; everything else as last deployed, or the template default', 'Standard: the main choices', 'Advanced: every parameter of the template')
            $State.Level = @('Quick', 'Standard', 'Advanced')[(Read-Menu -Question 'How much do you want to choose?' -Options $levels -Default 1 -Name 'level')]
        }
        else { $State.Level = 'Quick' }
    }
    Write-Info "Level: $($State.Level)"
    if ($State.Answers) { Write-Info 'Values come from the answers file.'; return }
    $byName = @{}
    foreach ($p in $State.Parameters) { $byName[$p.Name] = $p }
    if ($State.Level -eq 'Standard') {
        foreach ($row in $script:StandardParameters) {
            $context = Get-RecommendationContext -State $State
            if (-not (Test-AskWhen -Row $row -Effective $context.Effective)) { continue }
            $recs = @(Get-Recommendation -Context $context)
            Read-ParameterValue -State $State -Parameter $byName[$row.name] -Recommendations $recs
        }
    }
    if ($State.Level -eq 'Advanced') {
        $skip = @('createWorkspace', 'workspaceName', 'principalId')
        foreach ($group in @($State.Parameters | ForEach-Object { $_.Group } | Select-Object -Unique)) {
            Write-Host ''
            Write-Host "   -- $group --" -ForegroundColor Cyan
            foreach ($p in @($State.Parameters | Where-Object { $_.Group -eq $group -and -not $_.Secure -and -not ($skip -contains $_.Name) })) {
                $recs = @(Get-Recommendation -Context (Get-RecommendationContext -State $State))
                Read-ParameterValue -State $State -Parameter $p -Recommendations $recs
            }
        }
    }
    if ($State.Chosen.ContainsKey('enabledAnalyticsRules')) { $State.CarryOverAnalyticsRules = $false }
    if ($State.Chosen.ContainsKey('enableAutomationRules')) { $State.CarryOverAutomationRules = $false }
}

function Invoke-AppStep {
    # The Entra app Abstract signs in as: an existing one (client ID), or a new one with a client secret stored in Key
    # Vault. The secret is held in a variable, written to Key Vault over HTTPS, and never printed or written to a file.
    param([hashtable]$State)
    Write-Step '5. App'
    $app = $null
    if ($State.Answers) { $app = $State.Answers['app'] }
    if ($null -eq $app) {
        $choice = Read-Menu -Question 'The Entra app Abstract signs in as:' -Options @(
            'Use an existing app (I have its client ID)', 'Create one now (needs rights to register an app)',
            'Skip: keep principalId as it is and grant the role myself') -Default 1 -Name 'app.mode'
        $app = @{ mode = @('existing', 'create', 'none')[$choice] }
        if ($app.mode -eq 'existing') {
            $app.clientId = Read-Text -Question 'Application (client) ID' -Name 'app.clientId'
            $app.clientSecretUri = Read-Text -Question 'Key Vault URI of its client secret, for the test event (Enter to skip)' -Default '' -Name 'app.clientSecretUri'
        }
        if ($app.mode -eq 'create') {
            $app.displayName = Read-Text -Question 'App display name' -Default 'Abstract-Sentinel-App' -Name 'app.displayName'
            $kv = Read-Menu -Question 'Key Vault for its client secret:' -Options @('An existing vault', 'A new vault in the target resource group') -Default 1 -Name 'app.keyVaultMode'
            $app.keyVaultMode = @('existing', 'create')[$kv]
            $defaultVault = ''
            if ($app.keyVaultMode -eq 'create') { $defaultVault = 'abstract-app-' + ([guid]::NewGuid().ToString('N').Substring(0, 6)) }
            $app.keyVaultName = Read-Text -Question 'Key Vault name' -Default $defaultVault -Name 'app.keyVaultName'
            $app.secretName = Read-Text -Question 'Secret name' -Default 'abstract-sentinel-client-secret' -Name 'app.secretName'
        }
    }
    $State.App = $app
    $State.ClientId = ''
    $State.ClientSecretUri = [string]$app['clientSecretUri']
    switch ([string]$app['mode']) {
        'existing' {
            $State.ClientId = [string]$app['clientId']
            $sp = Invoke-Az -Arguments @('ad', 'sp', 'show', '--id', $State.ClientId, '--query', 'id', '-o', 'tsv') -AllowFailure
            if ($sp.ExitCode -ne 0) { Stop-Installer "No service principal for client ID $($State.ClientId) in this tenant." 1 }
            $State.Values['principalId'] = $sp.Text.Trim()
            Write-Status 'pass' ('App {0}, service principal {1}' -f $State.ClientId, $State.Values['principalId'])
        }
        'create' { New-AbstractApp -State $State -App $app }
        'none' {
            Write-Status 'skipped' 'App step skipped. Without principalId the Abstract app gets HTTP 403 until you grant Monitoring Metrics Publisher on the rule.'
        }
        default { Stop-Installer "Answers file: app.mode must be existing, create or none." 2 }
    }
}

function New-AbstractApp {
    param([hashtable]$State, $App)
    $name = [string]$App['displayName']
    $found = @(Invoke-AzJson -Arguments @('ad', 'app', 'list', '--display-name', $name) -AllowFailure)
    $found = @($found | Where-Object { $null -ne $_ })
    if ($found.Count -gt 1) { Stop-Installer "$($found.Count) apps are named '$name'; give a client ID instead." 1 }
    if ($found.Count -eq 1) {
        $State.ClientId = [string]$found[0]['appId']
        Write-Info "An app named '$name' exists ($($State.ClientId)); using it."
    }
    else {
        $State.ClientId = (Invoke-Az -Arguments @('ad', 'app', 'create', '--display-name', $name, '--sign-in-audience', 'AzureADMyOrg', '--query', 'appId', '-o', 'tsv')).Text.Trim()
        Write-Status 'pass' "App '$name' created, client ID $($State.ClientId)"
    }
    $sp = Invoke-Az -Arguments @('ad', 'sp', 'show', '--id', $State.ClientId, '--query', 'id', '-o', 'tsv') -AllowFailure
    if ($sp.ExitCode -ne 0) { $sp = Invoke-Az -Arguments @('ad', 'sp', 'create', '--id', $State.ClientId, '--query', 'id', '-o', 'tsv') }
    $State.Values['principalId'] = $sp.Text.Trim()
    Write-Status 'pass' "Service principal $($State.Values['principalId'])"
    $vault = Get-AppKeyVault -State $State -App $App
    $secret = (Invoke-Az -Arguments @('ad', 'app', 'credential', 'reset', '--id', $State.ClientId, '--append', '--display-name', 'abstract-sentinel-installer', '--years', '1', '--query', 'password', '-o', 'tsv')).Text.Trim()
    $State.ClientSecret = $secret
    $State.ClientSecretUri = Set-KeyVaultSecret -VaultUri $vault -Name ([string]$App['secretName']) -Value $secret
    Write-Status 'pass' "Client secret created and stored in Key Vault as $($State.ClientSecretUri)"
}

function Get-AppKeyVault {
    param([hashtable]$State, $App)
    $name = [string]$App['keyVaultName']
    if ($App['keyVaultMode'] -eq 'create') {
        if (-not $State.ResourceGroupExists) { New-TargetResourceGroup -State $State }
        $kv = Invoke-AzJson -Arguments @('keyvault', 'create', '--name', $name, '--resource-group', $State.ResourceGroup, '--location', $State.Location,
            '--enable-rbac-authorization', 'true', '--subscription', $State.SubscriptionId)
        Write-Status 'pass' "Key Vault $name created"
        if ($State.SignedInObjectId) {
            $type = 'User'
            if ($State.SignedInType -eq 'servicePrincipal') { $type = 'ServicePrincipal' }
            Invoke-Az -Arguments @('role', 'assignment', 'create', '--assignee-object-id', $State.SignedInObjectId, '--assignee-principal-type', $type,
                '--role', 'Key Vault Secrets Officer', '--scope', [string]$kv['id'], '--subscription', $State.SubscriptionId, '-o', 'none') | Out-Null
            Write-Info 'You hold Key Vault Secrets Officer on the new vault, to write the secret.'
        }
        return [string]$kv['properties']['vaultUri']
    }
    $kv = Invoke-AzJson -Arguments @('keyvault', 'show', '--name', $name, '--subscription', $State.SubscriptionId) -AllowFailure
    if ($null -eq $kv) { Stop-Installer "Key Vault $name was not found in this subscription." 1 }
    return [string]$kv['properties']['vaultUri']
}

function Set-KeyVaultSecret {
    # PUT the secret through the Key Vault REST API with a token from az, so the value is never on a command line or in a
    # file. A new role assignment can take a few minutes to apply, so a 403 is retried for up to five minutes.
    param([string]$VaultUri, [string]$Name, [string]$Value)
    $token = (Invoke-Az -Arguments @('account', 'get-access-token', '--resource', 'https://vault.azure.net', '--query', 'accessToken', '-o', 'tsv')).Text.Trim()
    $base = $VaultUri.TrimEnd('/')
    $uri = "$base/secrets/$($Name)?api-version=7.4"
    $body = ConvertTo-Json -InputObject @{ value = $Value; contentType = 'Entra client secret for the Abstract app' } -Compress
    for ($i = 0; $i -lt 10; $i++) {
        $r = Invoke-WebRequest -Method Put -Uri $uri -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' -Body $body -SkipHttpErrorCheck
        if ([int]$r.StatusCode -eq 200) { return [string](ConvertFrom-Json -InputObject $r.Content).id }
        if ([int]$r.StatusCode -ne 403) { Stop-Installer "Key Vault refused the secret: HTTP $($r.StatusCode)." 1 }
        Write-Info 'Key Vault answered 403; waiting 30 seconds for the role assignment to apply.'
        Start-Sleep -Seconds 30
    }
    Stop-Installer 'Key Vault still answers 403. You need Key Vault Secrets Officer on the vault.' 1
}

function New-TargetResourceGroup {
    param([hashtable]$State)
    $create = $false
    if ($State.Answers) { $create = [bool]$State.Answers['createResourceGroup'] }
    else { $create = Read-YesNo -Question "Resource group $($State.ResourceGroup) does not exist. Create it in $($State.Location) now (the preview needs it)?" -Default $true -Name 'createResourceGroup' }
    if (-not $create) { Stop-Installer "Resource group $($State.ResourceGroup) does not exist." 1 }
    Invoke-Az -Arguments @('group', 'create', '--name', $State.ResourceGroup, '--location', $State.Location, '--subscription', $State.SubscriptionId, '-o', 'none') | Out-Null
    $State.ResourceGroupExists = $true
    $State.CreateResourceGroup = $true
    Write-Status 'pass' "Resource group $($State.ResourceGroup) created"
}

function Get-SecureValues {
    # Secure parameters the chosen values need, from the environment or a hidden prompt. Never stored in a file the run keeps.
    param([hashtable]$State)
    $secure = @{}
    $mode = [string](Get-EffectiveValue -Parameters $State.Parameters -Values $State.Values -Name 'keyVaultMode')
    if ($mode -eq 'Create' -or $mode -eq 'Existing') {
        $secure['abstractApiKey'] = Get-SecretInput -EnvName 'ABSTRACT_API_KEY' -Prompt 'Abstract API key (keyVaultMode stores it in Key Vault)'
    }
    return $secure
}

function Get-SecretInput {
    param([string]$EnvName, [string]$Prompt)
    $value = [Environment]::GetEnvironmentVariable($EnvName)
    if ($value) { return $value }
    if (-not $script:Interactive) { Stop-Installer "$EnvName is not set; it is needed for these choices." 2 }
    $s = & $script:ReadSecret "   $Prompt"
    return [System.Net.NetworkCredential]::new('', $s).Password
}

function Invoke-DeploymentCommand {
    # az deployment group what-if or create, with the non-secure parameters file and, when needed, a private file for the
    # secure values that is removed as soon as az returns.
    param([hashtable]$State, [string]$Verb, [hashtable]$Secure, [string[]]$Extra = @(), [switch]$AllowFailure)
    $arguments = @('deployment', 'group', $Verb, '--resource-group', $State.ResourceGroup, '--name', $script:DeploymentName,
        '--subscription', $State.SubscriptionId, '--template-file', $State.TemplatePath, '--parameters', "@$($State.ParametersFile)")
    $private = ''
    try {
        if ($Secure.Count -gt 0) {
            $private = New-PrivateFolder -Parent $State.OutputFolder
            $file = Join-Path $private 'secure.parameters.json'
            [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject (New-ParametersDocument -Values $Secure) -Depth 20))
            if (-not $IsWindows) { & chmod 600 $file | Out-Null }
            $arguments += @('--parameters', "@$file")
        }
        return (Invoke-Az -Arguments ($arguments + $Extra) -AllowFailure:$AllowFailure)
    }
    finally {
        if ($private) { Remove-Item -LiteralPath $private -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Get-WhatIfSummary {
    # Counts of the what-if changes by type (Create, Modify, Delete, NoChange, Ignore, Deploy, Unsupported).
    param($WhatIf)
    $counts = [ordered]@{}
    foreach ($c in @($WhatIf['changes'])) {
        if ($null -eq $c) { continue }
        $t = [string]$c['changeType']
        if (-not $counts.Contains($t)) { $counts[$t] = 0 }
        $counts[$t] = $counts[$t] + 1
    }
    return $counts
}

function Invoke-Preview {
    param([hashtable]$State, [hashtable]$Secure)
    Write-Step '6. Preview (what-if)'
    $r = Invoke-DeploymentCommand -State $State -Verb 'what-if' -Secure $Secure -Extra @('--no-pretty-print', '-o', 'json')
    $whatIf = ConvertFrom-AzJson $r.Text
    $counts = Get-WhatIfSummary -WhatIf $whatIf
    foreach ($k in $counts.Keys) { Write-Info ('{0,-12} {1}' -f $k, $counts[$k]) }
    foreach ($c in @($whatIf['changes'])) {
        if ($null -ne $c -and $c['changeType'] -eq 'Delete') { Write-Status 'warn' ('Delete: {0}' -f $c['resourceId']) }
    }
    if ($Yes) { return }
    if (-not $script:Interactive) { Stop-Installer 'Stopped after the preview: add -Yes to deploy without a prompt.' 5 }
    if (-not (Read-YesNo -Question 'Deploy these changes?' -Default $false -Name 'confirm')) { Stop-Installer 'Stopped after the preview; nothing was deployed.' 5 }
}

function Invoke-TemplateDeployment {
    # Deploys once; on the first-deploy InvalidOutputTable refusal (the ASim tables of a new workspace are not there yet)
    # waits and deploys once more, as deploy.sh does.
    param([hashtable]$State, [hashtable]$Secure)
    Write-Step '7. Deploy'
    $r = Invoke-DeploymentCommand -State $State -Verb 'create' -Secure $Secure -Extra @('-o', 'json') -AllowFailure
    if ($r.ExitCode -ne 0 -and $r.Error -match 'InvalidOutputTable') {
        Write-Info ('InvalidOutputTable: the ASim tables are not there yet on this new workspace. Waiting {0} seconds, then deploying again.' -f $script:RetryWaitSeconds)
        Start-Sleep -Seconds $script:RetryWaitSeconds
        $r = Invoke-DeploymentCommand -State $State -Verb 'create' -Secure $Secure -Extra @('-o', 'json') -AllowFailure
    }
    if ($r.ExitCode -ne 0) { Stop-Installer ('The deployment failed: {0}' -f $r.Error.Trim()) 1 }
    $deployment = ConvertFrom-AzJson $r.Text
    Write-Status 'pass' ('Deployment {0}: {1}' -f $script:DeploymentName, $deployment['properties']['provisioningState'])
    return $deployment
}

function Invoke-Verify {
    # One test event through the Logs Ingestion API, then the table and DCRLogErrors. Each check is pass, fail or skipped.
    param([hashtable]$State, $Settings)
    Write-Step '8. Verify'
    $checks = [System.Collections.Generic.List[object]]::new()
    $token = ''
    $who = ''
    $secret = $State.ClientSecret
    if (-not $secret -and $State.ClientSecretUri) {
        $r = Invoke-Az -Arguments @('keyvault', 'secret', 'show', '--id', $State.ClientSecretUri, '--query', 'value', '-o', 'tsv') -AllowFailure
        if ($r.ExitCode -eq 0) { $secret = $r.Text.Trim() }
    }
    if ($secret -and $State.ClientId) {
        $tokenResponse = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$($Settings.tenantId)/oauth2/v2.0/token" -Body @{
            grant_type = 'client_credentials'; client_id = $State.ClientId; client_secret = $secret; scope = 'https://monitor.azure.com/.default'
        } -SkipHttpErrorCheck
        if ($tokenResponse.access_token) { $token = $tokenResponse.access_token; $who = 'the Abstract app' }
    }
    if (-not $token) {
        $r = Invoke-Az -Arguments @('account', 'get-access-token', '--resource', 'https://monitor.azure.com', '--query', 'accessToken', '-o', 'tsv') -AllowFailure
        if ($r.ExitCode -eq 0) { $token = $r.Text.Trim(); $who = 'the signed-in user' }
    }
    $marker = 'Abstract installer test ' + [guid]::NewGuid().ToString('N')
    $sent = $false
    if (-not $token) {
        $checks.Add([pscustomobject]@{ Check = 'Send a test event'; Status = 'skipped'; Reason = 'No token: no client secret for the app and no token for the signed-in user.' })
    }
    else {
        $url = '{0}/dataCollectionRules/{1}/streams/{2}?api-version=2023-01-01' -f $Settings.dataCollectionEndpointUrl.TrimEnd('/'), $Settings.mainRule.immutableId, $Settings.mainRule.streamName
        $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $body = ConvertTo-Json -InputObject @(@{ timestamp = $now; acs_type = 'event'; vendor = 'abstract'; product = 'test'; message = $marker }) -Depth 5
        $deadline = (Get-Date).AddSeconds($script:VerifyTimeoutSeconds)
        $status = 0
        while ($true) {
            $resp = Invoke-WebRequest -Method Post -Uri $url -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' -Body $body -SkipHttpErrorCheck
            $status = [int]$resp.StatusCode
            if ($status -ne 403 -or $who -ne 'the Abstract app' -or (Get-Date) -gt $deadline) { break }
            Write-Info 'HTTP 403: the new role assignment is not in effect yet. Trying again in 30 seconds.'
            Start-Sleep -Seconds $script:VerifyPollSeconds
        }
        if ($status -eq 204) {
            $sent = $true
            $checks.Add([pscustomobject]@{ Check = 'Send a test event'; Status = 'pass'; Reason = "HTTP 204, sent as $who." })
        }
        elseif ($status -eq 403 -and $who -eq 'the signed-in user') {
            $checks.Add([pscustomobject]@{ Check = 'Send a test event'; Status = 'skipped'; Reason = 'HTTP 403: the signed-in user does not hold Monitoring Metrics Publisher on the rule, and no app secret was available.' })
        }
        else {
            $checks.Add([pscustomobject]@{ Check = 'Send a test event'; Status = 'fail'; Reason = "HTTP $status, sent as $who." })
        }
    }
    if ($sent) {
        $query = "AbstractEventLogs_CL | where TimeGenerated > ago(1h) and message == '$marker' | count"
        $deadline = (Get-Date).AddSeconds($script:VerifyTimeoutSeconds)
        $count = 0
        while ($true) {
            $rows = @(Invoke-LogQuery -State $State -Query $query)
            if ($rows.Count -gt 0) { $count = [int]$rows[0]['Count'] }
            if ($count -gt 0 -or (Get-Date) -gt $deadline) { break }
            Start-Sleep -Seconds $script:VerifyPollSeconds
        }
        if ($count -gt 0) { $checks.Add([pscustomobject]@{ Check = 'The event is in AbstractEventLogs_CL'; Status = 'pass'; Reason = 'Found by its message.' }) }
        else { $checks.Add([pscustomobject]@{ Check = 'The event is in AbstractEventLogs_CL'; Status = 'fail'; Reason = ('Not found within {0} seconds; ingestion can take longer on a new table.' -f $script:VerifyTimeoutSeconds) }) }
    }
    else {
        $checks.Add([pscustomobject]@{ Check = 'The event is in AbstractEventLogs_CL'; Status = 'skipped'; Reason = 'No test event was sent.' })
    }
    $errors = @(Invoke-LogQuery -State $State -Query 'DCRLogErrors | where TimeGenerated > ago(1h) | count')
    if ($errors.Count -eq 0) { $checks.Add([pscustomobject]@{ Check = 'DCRLogErrors'; Status = 'skipped'; Reason = 'The table could not be read; it appears after the first error.' }) }
    elseif ([int]$errors[0]['Count'] -eq 0) { $checks.Add([pscustomobject]@{ Check = 'DCRLogErrors'; Status = 'pass'; Reason = 'No ingestion errors in the last hour.' }) }
    else { $checks.Add([pscustomobject]@{ Check = 'DCRLogErrors'; Status = 'fail'; Reason = ('{0} ingestion errors in the last hour: DCRLogErrors | where TimeGenerated > ago(1h)' -f $errors[0]['Count']) }) }
    foreach ($c in $checks) { Write-Status $c.Status ('{0}: {1}' -f $c.Check, $c.Reason) }
    return $checks.ToArray()
}

function Invoke-Connect {
    # Optional: create or update the Abstract destination with connect-abstract.sh, from the deployment just made.
    param([hashtable]$State)
    $c = $State.Connect
    if ($null -eq $c -or -not $c['enabled']) { return }
    Write-Step 'Connect Abstract'
    $connectScript = Join-Path $PSScriptRoot 'connect-abstract.sh'
    $arguments = @($connectScript, '--resource-group', $State.ResourceGroup, '--deployment', $script:DeploymentName, '--name', [string]$c['name'],
        '--vendor-account', [string]$c['vendorAccountId'])
    if ($c['api']) { $arguments += @('--api', [string]$c['api']) }
    if ($State.ClientId) { $arguments += @('--client-id', $State.ClientId) }
    if ($State.ClientSecretUri) { $arguments += @('--client-secret-uri', $State.ClientSecretUri) }
    if ($c['apiKeySecretUri']) { $arguments += @('--api-key-uri', [string]$c['apiKeySecretUri']) }
    $line = 'bash ' + ($arguments -join ' ')
    if ($null -eq (Get-Command bash -ErrorAction SilentlyContinue)) { Write-Status 'skipped' "bash is not available here. Run in Cloud Shell: $line"; return }
    if (-not $State.ClientSecretUri) { Write-Status 'skipped' "No Key Vault URI for the client secret. Run it with --client-secret-uri: $line"; return }
    if (-not $c['apiKeySecretUri'] -and -not $env:ABSTRACT_API_KEY) { Write-Status 'skipped' "No Abstract API key: set ABSTRACT_API_KEY or connectAbstract.apiKeySecretUri. $line"; return }
    & bash @arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { Write-Status 'fail' "connect-abstract.sh exited $LASTEXITCODE" }
    else { Write-Status 'pass' 'Abstract destination created or updated' }
}

function Read-ConnectChoice {
    # Interactive only: whether to create or update the Abstract destination now. The API key is never asked for here:
    # it comes from a Key Vault URI or from ABSTRACT_API_KEY in the environment.
    param([hashtable]$State)
    if (-not $script:Interactive -or $State.Answers) { return }
    if (-not (Read-YesNo -Question 'Create or update the Abstract destination now with connect-abstract.sh?' -Default $false -Name 'connectAbstract')) {
        $State.Connect = @{ enabled = $false }
        return
    }
    $State.Connect = @{
        enabled = $true
        name = Read-Text -Question 'Destination name in Abstract' -Default 'Microsoft Sentinel' -Name 'connectAbstract.name'
        vendorAccountId = Read-Text -Question 'Abstract vendor account ID' -Name 'connectAbstract.vendorAccountId'
        api = Read-Text -Question 'Abstract API address' -Default 'https://api.abstractsecurity.app' -Name 'connectAbstract.api'
        apiKeySecretUri = Read-Text -Question 'Key Vault URI of the Abstract API key (Enter to use ABSTRACT_API_KEY from the environment)' -Default '' -Name 'connectAbstract.apiKeySecretUri'
    }
}

function Save-Record {
    param([hashtable]$State, $Settings, $Checks)
    Write-Step '9. Record'
    $settingsPath = Join-Path $State.OutputFolder 'abstract-sentinel-settings.json'
    $summaryPath = Join-Path $State.OutputFolder 'abstract-sentinel-summary.md'
    $answersPath = Join-Path $State.OutputFolder 'abstract-sentinel-answers.json'
    Write-JsonFile -Path $settingsPath -Value $Settings
    Write-JsonFile -Path $answersPath -Value (New-AnswersObject -State $State -Parameters $State.Parameters)
    $files = @('abstract-sentinel-settings.json: every value Abstract needs, no secret',
        'abstract-sentinel-summary.md: this page',
        'abstract-sentinel-answers.json: the choices, to replay with -AnswersFile',
        'abstract-sentinel-parameters.json: the deployment parameters, without secure values')
    [System.IO.File]::WriteAllText($summaryPath, (Get-SummaryText -Settings $Settings -Checks $Checks -Files $files))
    Write-Info "Settings: $settingsPath"
    Write-Info "Summary:  $summaryPath"
    Write-Info "Answers:  $answersPath"
}

function New-InstallerState {
    param([string]$Folder)
    $templatePath = Join-Path $Folder 'azuredeploy.json'
    return @{
        TemplateFolder = $Folder; TemplatePath = $templatePath
        Parameters = @(Get-TemplateParameter -TemplatePath $templatePath)
        Lanes = @(Get-LaneCatalog -Folder $Folder); AsimRouteCount = (Get-AsimRouteCount -Folder $Folder)
        Values = @{}; Chosen = @{}; Answers = $null; Level = ''; Verify = $true; Connect = $null; App = $null
        OutputFolder = ''; SubscriptionId = ''; TenantId = ''; ResourceGroup = ''; Location = ''
        CreateResourceGroup = $false; RegisterProviders = $false; ResourceGroupExists = $false
        CarryOverAnalyticsRules = $false; CarryOverAutomationRules = $false
        Usage = @{}; DataCollectionRules = @(); AlertRules = @(); AutomationRuleList = @(); Previous = $null
        ClientId = ''; ClientSecret = ''; ClientSecretUri = ''; WorkspaceId = ''; WorkspaceResourceId = ''; Workspace = $null
        ResourceGroupLocation = ''; ParametersFile = ''
    }
}

function Invoke-Installer {
    $script:Interactive = -not $NonInteractive
    if ($NonInteractive -and -not $AnswersFile) { Write-Host 'error: -NonInteractive needs -AnswersFile.'; return 2 }
    try {
        $folder = $TemplateFolder
        if (-not $folder) { $folder = Split-Path -Parent $PSScriptRoot }
        $State = New-InstallerState -Folder $folder
        $State.Level = $Level
        $State.OutputFolder = $OutputFolder
        if ($AnswersFile) {
            $State.Answers = Read-AnswersFile -Path $AnswersFile -Parameters $State.Parameters
            $State.Verify = $State.Answers['verify'] -ne $false
            $State.Connect = $State.Answers['connectAbstract']
        }
        if ($SkipVerify) { $State.Verify = $false }
        Invoke-Preflight -State $State
        Invoke-Discovery -State $State
        Set-StartingValues -State $State
        $recs = @(Get-Recommendation -Context (Get-RecommendationContext -State $State))
        Show-Recommendation -Recommendations $recs
        Invoke-Choose -State $State
        if (-not $State.ResourceGroupExists) { New-TargetResourceGroup -State $State }
        Invoke-AppStep -State $State
        if ($State.Values['createWorkspace'] -eq $true -and -not $State.Values.ContainsKey('location')) { $State.Values['location'] = $State.Location }
        $secure = Get-SecureValues -State $State

        $context = Get-RecommendationContext -State $State
        $conflicts = @(Get-FamilyRuleConflict -Planned @(Get-PlannedFamilyRules -Effective $context.Effective -Lanes $State.Lanes) -ExistingRules $State.DataCollectionRules)
        foreach ($c in $conflicts) {
            Write-Status 'fail' ('Family rule {0}: a Data Collection Rule of this name is already in {1} and was not made by this deployment (its tags: {2}). Rename or remove it, choose another dataCollectionRuleName, or leave family {3} out of laneFamilies.' -f $c.Name, $State.ResourceGroup, $c.Tags, $c.Family)
        }
        $State.ParametersFile = Join-Path $State.OutputFolder 'abstract-sentinel-parameters.json'
        Write-JsonFile -Path $State.ParametersFile -Value (New-ParametersDocument -Values $State.Values)
        Write-JsonFile -Path (Join-Path $State.OutputFolder 'abstract-sentinel-answers.json') -Value (New-AnswersObject -State $State -Parameters $State.Parameters)
        if ($conflicts.Count -gt 0) { Stop-Installer 'A lane family rule name is taken; nothing was deployed.' 3 }

        Invoke-Preview -State $State -Secure $secure
        $deployment = Invoke-TemplateDeployment -State $State -Secure $secure
        $outputs = $deployment['properties']['outputs']
        $effective = (Get-RecommendationContext -State $State).Effective
        if (-not $State.WorkspaceId) {
            $ws = Invoke-AzJson -Arguments @('rest', '--method', 'get', '--url', ('{0}?api-version=2023-09-01' -f $outputs['workspaceResourceId']['value'])) -AllowFailure
            if ($null -ne $ws) { $State.WorkspaceId = [string]$ws['properties']['customerId'] }
        }
        $settings = Get-SettingsObject -Outputs $outputs -Effective $effective -Context @{
            TenantId = $State.TenantId; SubscriptionId = $State.SubscriptionId; ResourceGroup = $State.ResourceGroup
            ClientId = $State.ClientId; ClientSecretUri = $State.ClientSecretUri; WorkspaceId = $State.WorkspaceId
            GeneratedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Template = (Get-TemplateInfo -Folder $State.TemplateFolder)
        }
        $checks = @()
        if ($State.Verify) { $checks = @(Invoke-Verify -State $State -Settings $settings) }
        else { Write-Step '8. Verify'; Write-Status 'skipped' 'Verification was turned off for this run.' }
        Read-ConnectChoice -State $State
        Save-Record -State $State -Settings $settings -Checks $checks
        Invoke-Connect -State $State
        if (@($checks | Where-Object { $_.Status -eq 'fail' }).Count -gt 0) { return 6 }
        return 0
    }
    catch {
        $code = 1
        if ($script:StopCode) { $code = $script:StopCode }
        Write-Host ''
        Write-Host ('error: {0}' -f $_.Exception.Message) -ForegroundColor Red
        return $code
    }
}

if (-not $NoRun) {
    $exitCode = @(Invoke-Installer)
    exit ([int]$exitCode[-1])
}
