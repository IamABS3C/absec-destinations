#Requires -Version 7.0
<#
.SYNOPSIS
    Read-only inventory of one Microsoft Sentinel workspace. Writes flat CSVs, summary.json and one zip.

.DESCRIPTION
    Uses only the Azure CLI (az) core command "az rest". No PowerShell modules and no az extensions.
    Every request goes through one wrapper (Invoke-AzRead) that allows exactly:
      GET  https://management.azure.com/...                                   (ARM reads)
      POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=...   (Resource Graph query)
      POST https://api.loganalytics.io/v1/workspaces/<workspace id>/query     (Log Analytics query)
      GET  https://graph.microsoft.com/v1.0/subscribedSkus?$select=...         (licence counts; skipped with -SkipEntra)
      GET  https://graph.microsoft.com/v1.0/policies/authorizationPolicy?$select=...   (app-registration setting; skipped with -SkipEntra)
    Anything else is refused before az is called. Nothing is created, changed or deleted.

    Areas that cannot be read (permissions, feature not enabled, timeout) are recorded in
    read_errors.csv and summary.json with the role that would grant them. The run continues.

.PARAMETER SubscriptionId
    Subscription that holds the Sentinel workspace.
.PARAMETER ResourceGroup
    Resource group that holds the Sentinel workspace.
.PARAMETER WorkspaceName
    Log Analytics workspace name (the Sentinel workspace).
.PARAMETER Days
    Look-back window for volume, health, agents and rules (default 30, max 90).
.PARAMETER DeviceDays
    Look-back window, in whole days, for the per-device CommonSecurityLog and Syslog breakdowns
    (default 1). These scan the raw tables and get expensive quickly; keep it at 1 unless asked.
.PARAMETER OutDir
    Output folder. Default: .\sentinel-inventory-<workspace>-<UTC timestamp>
.PARAMETER GraphSubscriptionId
    Subscriptions to search for data collection rules, endpoints and associations.
    Default: every subscription this identity can list.
.PARAMETER SkipRuleQueryText
    Leave the KQL text of analytics rules out of analytic_rules.csv (the table mapping is still produced).
.PARAMETER SkipContentQueryText
    Leave the KQL text of workspace functions, hunting queries and saved searches out of workspace_functions.csv
    (content_table_map.csv is still produced).
.PARAMETER ProfileTopTables
    How many of the largest Analytics-plan tables to break down by two columns each in table_profile.csv
    (default 15, 0 turns it off). Basic, Auxiliary and unknown-plan tables are never profiled.
.PARAMETER SkipEntra
    Do not read the two Microsoft Entra settings (licence counts for the Microsoft Sentinel data grant, and whether
    users can register apps). They need the Global Reader role in Entra ID.
.PARAMETER ProfileDays
    Window, in whole days, for table_profile.csv (default 1).

.EXAMPLE
    ./Get-SentinelInventory.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000 -ResourceGroup rg-sentinel -WorkspaceName law-sentinel
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')][string]$SubscriptionId,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ResourceGroup,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$WorkspaceName,
    [ValidateRange(1, 90)][int]$Days = 30,
    [ValidateRange(1, 7)][int]$DeviceDays = 1,
    [string]$OutDir,
    [string[]]$GraphSubscriptionId,
    [switch]$SkipRuleQueryText,
    [switch]$SkipContentQueryText,
    [ValidateRange(0, 50)][int]$ProfileTopTables = 15,
    [ValidateRange(1, 7)][int]$ProfileDays = 1,
    [switch]$SkipEntra
)

Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$KitVersion = '1.3.1 (2026-11-27)'

# ---------------------------------------------------------------------------------------------
# Pinned API versions. Each one was checked on Microsoft Learn on 2026-10-25 (see SOURCES.md).
# ---------------------------------------------------------------------------------------------
$Api = [ordered]@{
    OperationalInsights     = '2025-07-01'          # workspaces, tables, linkedServices
    SecurityInsights        = '2025-09-01'          # Sentinel GA
    SecurityInsightsPreview = '2025-07-01-preview'  # Sentinel preview: adds NRT/ML/TI rule kinds and GenericUI/APIPolling/... connector kinds
    ResourceGraph           = '2024-04-01'
    Authorization           = '2022-04-01'          # Microsoft.Authorization/permissions (the caller's own rights)
    Locks                   = '2020-05-01'          # Microsoft.Authorization/locks
    Policy                  = '2023-04-01'          # Microsoft.Authorization/policyDefinitions
    Security                = '2024-01-01'          # Microsoft.Security/pricings (Defender for Cloud plans)
    PrivateLinkScopes       = '2021-07-01-preview'  # Microsoft.Insights/privateLinkScopes/scopedResources
    Workbooks               = '2023-06-01'          # Microsoft.Insights/workbooks (canFetchContent)
    Subscriptions           = '2022-12-01'
    # Kit 1.3 (SOURCES.md, "Kit 1.3 coverage reads")
    DiagnosticSettings      = '2021-05-01-preview'  # Microsoft.Insights/diagnosticSettings on a DCR and on Microsoft Sentinel
    Clusters                = '2022-10-01'          # Microsoft.OperationalInsights/clusters
    ManagedServices         = '2022-10-01'          # Microsoft.ManagedServices/registrationAssignments (Azure Lighthouse)
    WorkspaceManager        = '2023-05-01-preview'  # Microsoft.SecurityInsights/workspaceManagerConfigurations and Members
}
$LaHost = 'https://api.loganalytics.io'

$RoleHint = @{
    Workspace = 'Log Analytics Reader (or Reader) on the workspace resource group'
    Sentinel  = 'Microsoft Sentinel Reader on the workspace resource group'
    Logs      = 'Log Analytics Reader or Microsoft Sentinel Reader on the workspace resource group'
    Graph     = 'Reader (or Monitoring Reader) on every subscription that holds data collection rules, endpoints and the machines that send data'
    Subs      = 'Reader on the subscriptions to search, or pass -GraphSubscriptionId'
    Entra     = 'Global Reader in Microsoft Entra ID (or pass -SkipEntra)'
}

# ---------------------------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------------------------
$script:Errors   = [System.Collections.Generic.List[object]]::new()
$script:Areas    = [ordered]@{}
$script:Calls    = 0
$script:tableRows = @()
$script:ruleItems = @()
$script:summaryRuleItems = @()
$script:tableItems = @()
$script:tablesListStatus = 'skipped'
$script:dcrErrorRows = @()
$script:dcrErrorStatus = 'skipped'
$script:TempDir  = Join-Path ([System.IO.Path]::GetTempPath()) ('sentinv-' + [guid]::NewGuid().ToString('N'))
$script:UseUrlParamFile = [bool]$IsWindows -or ($env:SENTINV_FORCE_URLPARAMS -eq '1')
$script:HasDateKind = (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')
New-Item -ItemType Directory -Path $script:TempDir -Force | Out-Null

# ---------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------
function Get-Prop {
    param($Object, [string]$Path)
    $cur = $Object
    foreach ($seg in $Path.Split('.')) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) { $cur = $cur[$seg]; continue }
        $p = $cur.PSObject.Properties[$seg]
        if ($null -eq $p) { return $null }
        $cur = $p.Value
    }
    return $cur
}

function New-TempFile([string]$Prefix) {
    return (Join-Path $script:TempDir ($Prefix + '-' + [guid]::NewGuid().ToString('N') + '.json'))
}

function ConvertFrom-JsonSafe([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    if ($script:HasDateKind) { return ($Text | ConvertFrom-Json -Depth 100 -DateKind String) }
    return ($Text | ConvertFrom-Json -Depth 100)
}

function Format-Cell($v) {
    if ($null -eq $v) { return '' }
    if ($v -is [string]) { return $v }
    if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture) }
    if ($v -is [datetimeoffset]) { return $v.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture) }
    if ($v -is [bool]) { return $v.ToString().ToLowerInvariant() }
    if ($v -is [double] -or $v -is [single] -or $v -is [decimal]) { return $v.ToString('0.##########', [cultureinfo]::InvariantCulture) }
    if ($v -is [System.ValueType]) { return [string]::Format([cultureinfo]::InvariantCulture, '{0}', $v) }
    if ($v -is [System.Collections.IDictionary] -or $v -is [System.Management.Automation.PSCustomObject]) {
        return ($v | ConvertTo-Json -Depth 20 -Compress)
    }
    if ($v -is [System.Collections.IEnumerable]) {
        $parts = foreach ($x in $v) { Format-Cell $x }
        return (@($parts) -join ';')
    }
    return [string]$v
}

function ConvertTo-CsvField([string]$s) { return '"' + $s.Replace('"', '""') + '"' }

function Write-InventoryCsv {
    param([string]$FileName, [string[]]$Columns, $Rows)
    $path = Join-Path $script:OutDir $FileName
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append((($Columns | ForEach-Object { ConvertTo-CsvField $_ }) -join ',')).Append("`r`n")
    $n = 0
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $vals = foreach ($c in $Columns) { ConvertTo-CsvField (Format-Cell (Get-Prop $r $c)) }
        [void]$sb.Append((@($vals) -join ',')).Append("`r`n")
        $n++
    }
    [System.IO.File]::WriteAllText($path, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))
    return $n
}

function Set-Area {
    param([string]$Name, [string]$Status, [int]$Rows = 0, [string]$File = '', [string]$Note = '')
    $script:Areas[$Name] = [ordered]@{ status = $Status; rows = $Rows; file = $File; note = $Note }
}

# One row that says why a file has no data rows (none / not enabled / not readable), so an empty file never stands for "none".
function New-StateRow([string[]]$Columns, [string]$State, [string]$Note) {
    $o = [ordered]@{}
    foreach ($c in $Columns) { $o[$c] = $null }
    $o['State'] = $State
    $o['Note'] = $Note
    return [pscustomobject]$o
}

# Where an enabled diagnostic log category goes, over every diagnostic setting of one resource. A category counts when it is
# enabled by name or through the allLogs category group.
function Get-DiagRoute($Settings, [string[]]$Categories) {
    $names = @(); $other = @(); $here = $false
    foreach ($s in @($Settings)) {
        if ($null -eq $s) { continue }
        $on = @(@(Get-Prop $s 'properties.logs') | Where-Object { $null -ne $_ -and (Get-Prop $_ 'enabled') -eq $true -and ((Get-Prop $_ 'category') -in $Categories -or (Get-Prop $_ 'categoryGroup') -eq 'allLogs') })
        if ($on.Count -eq 0) { continue }
        $names += [string](Get-Prop $s 'name')
        $w = [string](Get-Prop $s 'properties.workspaceId')
        if ($w -and $w.ToLowerInvariant() -eq $WsId.ToLowerInvariant()) { $here = $true } elseif ($w) { $other += "workspace $w" }
        foreach ($f in 'storageAccountId', 'eventHubAuthorizationRuleId', 'marketplacePartnerId') { $v = [string](Get-Prop $s "properties.$f"); if ($v) { $other += "$f $v" } }
    }
    return [pscustomobject]@{ Names = $names; ToThisWorkspace = $here; Elsewhere = $other }
}

function Get-FailureClass([string]$Text) {
    if ($Text -match "Failed to resolve table") { return 'table-absent' }
    if ($Text -match "Failed to resolve (column|scalar)") { return 'column-absent' }
    if ($Text -match 'AuthorizationFailed|Forbidden|\b403\b|InsufficientAccess|does not have authorization|not authorized') { return '403' }
    if ($Text -match 'az login|AADSTS|No subscription found|refresh token|expired|InvalidAuthenticationToken') { return 'auth' }
    if ($Text -match 'TooManyRequests|\b429\b|[Tt]hrottl') { return 'throttled' }
    if ($Text -match 'timed out|[Tt]imeout|\b504\b|\b408\b') { return 'timeout' }
    if ($Text -match 'ResourceNotFound|ResourceGroupNotFound|WorkspaceNotFound|SubscriptionNotFound|Not Found|NotFound|\b404\b') { return '404' }
    if ($Text -match 'Bad Request|BadRequest|BadArgument|\b400\b|InvalidQuery|SyntaxError|SemanticError') { return '400' }
    if ($Text -match '\b50[0-3]\b|InternalServerError|ServiceUnavailable|BadGateway') { return '5xx' }
    return 'error'
}

function Add-ReadError {
    param([string]$Area, [string]$Method, [string]$Url, [string]$Class, [string]$Message, [string]$Role)
    $msg = ($Message -replace '\s+', ' ').Trim()
    if ($msg.Length -gt 600) { $msg = $msg.Substring(0, 600) + '...' }
    $script:Errors.Add([pscustomobject][ordered]@{
        Area = $Area; Method = $Method; Url = $Url; FailureClass = $Class; Message = $msg
        SuggestedRole = $(if ($Class -eq '403') { $Role } else { '' })
        Meaning = switch ($Class) {
            '403'           { 'Permission missing for this identity.' }
            'auth'          { 'Not signed in or token expired. Run az login and rerun.' }
            'table-absent'  { 'Table does not exist in this workspace (feature not enabled or no data ever ingested).' }
            'column-absent' { 'A column the kit expects is missing. Send this file to Abstract; it is a kit or schema mismatch.' }
            '404'           { 'Not found. The resource or feature is not present at this path.' }
            '400'           { 'Request rejected. Send this file to Abstract; it is likely a kit bug.' }
            'timeout'       { 'Query timed out. Rerun later or with a smaller window.' }
            'throttled'     { 'Throttled after retries. Rerun later.' }
            '5xx'           { 'Service error after retries. Rerun later.' }
            'partial'       { 'The query returned rows and an error, so the result may be incomplete. Rerun later or with a smaller window.' }
            'kit-error'     { 'The kit itself failed on this area. Send this file to Abstract.' }
            default         { 'Unclassified error.' }
        }
    })
}

function Test-AllowedRequest([string]$Method, [string]$Url) {
    if ($Method -ceq 'GET') {
        if ($Url -match '^https://management\.azure\.com/') { return $true }
        # Microsoft Graph: exactly two tenant reads (licence counts, the app-registration setting). Nothing else.
        return ($Url -match '^https://graph\.microsoft\.com/v1\.0/(subscribedSkus|policies/authorizationPolicy)\?\$select=[A-Za-z,]+$')
    }
    if ($Method -ceq 'POST') {
        if ($Url -match '^https://management\.azure\.com/providers/Microsoft\.ResourceGraph/resources\?api-version=[0-9A-Za-z-]+$') { return $true }
        if ($Url -match '^https://api\.loganalytics\.io/v1/workspaces/[0-9a-fA-F-]{36}/query$') { return $true }
    }
    return $false
}

function Split-Url([string]$Url) {
    $q = $Url.IndexOf('?')
    if ($q -lt 0) { return @{ Base = $Url; Params = [ordered]@{} } }
    $base = $Url.Substring(0, $q)
    $params = [ordered]@{}
    foreach ($pair in $Url.Substring($q + 1).Split('&')) {
        if (-not $pair) { continue }
        $kv = $pair.Split('=', 2)
        $k = [System.Uri]::UnescapeDataString($kv[0])
        $v = if ($kv.Count -gt 1) { [System.Uri]::UnescapeDataString($kv[1]) } else { '' }
        $params[$k] = $v
    }
    return @{ Base = $base; Params = $params }
}

# The only function in this script that runs az against Azure.
function Invoke-AzRead {
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST')][string]$Method,
        [Parameter(Mandatory)][string]$Url,
        $Body,
        [string]$Resource,
        [hashtable]$Headers,
        [string]$Area,
        [string]$Role
    )
    if (-not (Test-AllowedRequest $Method $Url)) {
        throw "Safety check refused $Method $Url. This kit only reads."
    }
    $azArgs = [System.Collections.Generic.List[string]]::new()
    $azArgs.AddRange([string[]]@('rest', '--method', $Method.ToLowerInvariant()))
    if ($script:UseUrlParamFile -and $Url.Contains('?')) {
        # On Windows az is az.cmd, and cmd.exe would split a URL at '&'. Pass the query string as a JSON file instead.
        $s = Split-Url $Url
        $pf = New-TempFile 'params'
        [System.IO.File]::WriteAllText($pf, ($s.Params | ConvertTo-Json -Depth 5 -Compress), [System.Text.UTF8Encoding]::new($false))
        $azArgs.AddRange([string[]]@('--url', $s.Base, '--url-parameters', "@$pf"))
    } else {
        $azArgs.AddRange([string[]]@('--url', $Url))
    }
    if ($Resource) { $azArgs.AddRange([string[]]@('--resource', $Resource)) }
    if ($null -ne $Body) {
        $bf = New-TempFile 'body'
        [System.IO.File]::WriteAllText($bf, ($Body | ConvertTo-Json -Depth 20 -Compress), [System.Text.UTF8Encoding]::new($false))
        $azArgs.AddRange([string[]]@('--body', "@$bf"))
    }
    if ($Headers -and $Headers.Count -gt 0) {
        $hf = New-TempFile 'headers'
        [System.IO.File]::WriteAllText($hf, ($Headers | ConvertTo-Json -Compress), [System.Text.UTF8Encoding]::new($false))
        $azArgs.AddRange([string[]]@('--headers', "@$hf"))
    }
    $outFile = New-TempFile 'out'
    $errFile = New-TempFile 'err'
    $azArgs.AddRange([string[]]@('--output-file', $outFile, '--only-show-errors'))

    $attempt = 0
    while ($true) {
        $attempt++
        $script:Calls++
        if (Test-Path $outFile) { Remove-Item $outFile -Force }
        $argArray = $azArgs.ToArray()
        & az @argArray 2> $errFile | Out-Null
        $code = $LASTEXITCODE
        if ($code -eq 0) {
            $text = if (Test-Path $outFile) { [System.IO.File]::ReadAllText($outFile) } else { '' }
            return [pscustomobject]@{ Ok = $true; Data = (ConvertFrom-JsonSafe $text); Class = 'ok'; Message = '' }
        }
        $err = if (Test-Path $errFile) { [System.IO.File]::ReadAllText($errFile) } else { "az exited $code" }
        $class = Get-FailureClass $err
        if ($class -in @('throttled', '5xx') -and $attempt -lt 3) {
            Start-Sleep -Seconds (10 * $attempt)
            continue
        }
        Add-ReadError -Area $Area -Method $Method -Url $Url -Class $class -Message $err -Role $Role
        return [pscustomobject]@{ Ok = $false; Data = $null; Class = $class; Message = $err }
    }
}

# GET a list endpoint and follow nextLink until it runs out.
function Get-ArmList {
    param([string]$Url, [string]$Area, [string]$Role)
    $items = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $next = $Url
    $pages = 0
    $status = 'ok'
    $class = 'ok'
    while ($next) {
        $pages++
        if ($pages -gt 1000) { $status = 'partial'; Add-ReadError -Area $Area -Method GET -Url $next -Class 'error' -Message 'Stopped after 1000 pages.' -Role $Role; break }
        $r = Invoke-AzRead -Method GET -Url $next -Area $Area -Role $Role
        if (-not $r.Ok) { $class = $r.Class; $status = $(if ($pages -gt 1) { 'partial' } else { 'failed' }); break }
        foreach ($v in @(Get-Prop $r.Data 'value')) {
            if ($null -eq $v) { continue }
            $id = Get-Prop $v 'id'
            if ($id) { $k = $id.ToLowerInvariant(); if ($seen.ContainsKey($k)) { continue }; $seen[$k] = $true }
            $items.Add($v)
        }
        $next = Get-Prop $r.Data 'nextLink'
        if (-not $next -and $r.Data -and $r.Data.PSObject.Properties['@odata.nextLink']) { $next = $r.Data.'@odata.nextLink' }
        if ($next -and -not (Test-AllowedRequest 'GET' $next)) {
            Add-ReadError -Area $Area -Method GET -Url $next -Class 'error' -Message 'nextLink pointed outside management.azure.com; not followed.' -Role $Role
            $status = 'partial'; break
        }
    }
    return [pscustomobject]@{ Status = $status; Class = $class; Items = $items; Pages = $pages }
}

function Get-ArmObject {
    param([string]$Url, [string]$Area, [string]$Role)
    $r = Invoke-AzRead -Method GET -Url $Url -Area $Area -Role $Role
    return [pscustomobject]@{ Status = $(if ($r.Ok) { 'ok' } else { 'failed' }); Class = $r.Class; Item = $r.Data }
}

# Resource Graph query with explicit $skipToken paging.
function Invoke-Graph {
    param([string]$Area, [string]$Query, [string[]]$Subscriptions, [string]$ScopeFilter)
    $url = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=$($Api.ResourceGraph)"
    $rows = [System.Collections.Generic.List[object]]::new()
    $status = 'ok'; $class = 'ok'; $note = ''
    $chunks = @()
    if ($Subscriptions -and $Subscriptions.Count -gt 0) {
        for ($i = 0; $i -lt $Subscriptions.Count; $i += 300) { $chunks += , @($Subscriptions[$i..([Math]::Min($i + 299, $Subscriptions.Count - 1))]) }
    } else { $chunks += , @() }
    foreach ($chunk in $chunks) {
        $skip = $null
        $page = 0
        do {
            $page++
            $opts = [ordered]@{ '$top' = 1000; resultFormat = 'objectArray' }
            if ($skip) { $opts['$skipToken'] = $skip }
            if ($ScopeFilter) { $opts['authorizationScopeFilter'] = $ScopeFilter }
            $body = [ordered]@{ query = $Query; options = $opts }
            if ($chunk.Count -gt 0) { $body['subscriptions'] = $chunk }
            $r = Invoke-AzRead -Method POST -Url $url -Body $body -Area $Area -Role $RoleHint.Graph
            if (-not $r.Ok) { $class = $r.Class; $status = $(if ($rows.Count -gt 0) { 'partial' } else { 'failed' }); $skip = $null; break }
            foreach ($row in @(Get-Prop $r.Data 'data')) { if ($null -ne $row) { $rows.Add($row) } }
            $skip = Get-Prop $r.Data '$skipToken'
            $trunc = [string](Get-Prop $r.Data 'resultTruncated')
            if ($trunc -eq 'true' -and -not $skip) { $status = 'partial'; $note = 'Resource Graph reported resultTruncated=true without a skip token.' }
        } while ($skip -and $page -lt 500)
    }
    return [pscustomobject]@{ Status = $status; Class = $class; Rows = $rows; Note = $note }
}

# Log Analytics query. A 200 response can still carry an "error" (partial result): that is reported as partial.
function Invoke-LaQuery {
    param([string]$Area, [string]$Kql, [int]$TimespanDays)
    if (-not $script:WorkspaceCustomerId) {
        return [pscustomobject]@{ Status = 'skipped'; Class = 'skipped'; Rows = @(); Note = 'Workspace ID unknown (workspace could not be read).' }
    }
    $url = "$LaHost/v1/workspaces/$($script:WorkspaceCustomerId)/query"
    $body = [ordered]@{ query = $Kql; timespan = "P$($TimespanDays)D" }
    $r = Invoke-AzRead -Method POST -Url $url -Body $body -Resource $LaHost -Headers @{ Prefer = 'wait=600' } -Area $Area -Role $RoleHint.Logs
    if (-not $r.Ok) {
        $st = $(if ($r.Class -eq 'table-absent') { 'table-absent' } else { 'failed' })
        return [pscustomobject]@{ Status = $st; Class = $r.Class; Rows = @(); Note = '' }
    }
    $t = @(Get-Prop $r.Data 'tables')[0]
    $cols = @(foreach ($c in @(Get-Prop $t 'columns')) { Get-Prop $c 'name' })
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @(Get-Prop $t 'rows')) {
        if ($null -eq $row) { continue }
        $o = [ordered]@{}
        for ($i = 0; $i -lt $cols.Count; $i++) { $o[$cols[$i]] = $row[$i] }
        $rows.Add([pscustomobject]$o)
    }
    $err = Get-Prop $r.Data 'error'
    if ($err) {
        $msg = Format-Cell $err
        Add-ReadError -Area $Area -Method POST -Url $url -Class 'partial' -Message ("Query returned a partial result: " + $msg) -Role $RoleHint.Logs
        return [pscustomobject]@{ Status = 'partial'; Class = 'partial'; Rows = $rows; Note = 'Partial result: the service returned rows and an error.' }
    }
    return [pscustomobject]@{ Status = 'ok'; Class = 'ok'; Rows = $rows; Note = '' }
}

function Invoke-Area {
    param([string]$Name, [scriptblock]$Block)
    Write-Host ("  - {0}" -f $Name)
    try { & $Block }
    catch {
        Set-Area -Name $Name -Status 'failed' -Note ("Kit error: " + $_.Exception.Message)
        Add-ReadError -Area $Name -Method '' -Url '' -Class 'kit-error' -Message $_.Exception.Message -Role ''
    }
}

function Get-TableFromStream([string]$Stream) {
    if (-not $Stream) { return '' }
    if ($Stream -like 'Microsoft-Table-*') { return $Stream.Substring(16) }   # workspace transformation DCR streams
    if ($Stream -like 'Microsoft-*') { return $Stream.Substring(10) }
    if ($Stream -like 'Custom-*') { return $Stream.Substring(7) }
    return $Stream
}

function Compare-Version([string]$A, [string]$B) {
    # returns -1 if A<B, 0 if equal, 1 if A>B, $null if not comparable
    if (-not $A -or -not $B) { return $null }
    $va = $null; $vb = $null
    if ([version]::TryParse($A, [ref]$va) -and [version]::TryParse($B, [ref]$vb)) { return $va.CompareTo($vb) }
    if ($A -eq $B) { return 0 }
    return $null
}

# ---------------------------------------------------------------------------------------------
# KQL (identical text is in queries.kql). {DAYS}, {DAYS1}, {DEVDAYS} are replaced at run time.
# ---------------------------------------------------------------------------------------------
$Kql = [ordered]@{}
$Kql.UsageByTable = @'
Usage
| where TimeGenerated > ago({DAYS1}d)
| where StartTime >= startofday(ago({DAYS}d)) and EndTime < startofday(now())
| summarize BillableGB = sumif(Quantity, IsBillable == true) / 1000.,
            FreeGB = sumif(Quantity, IsBillable == false) / 1000.,
            FirstRecordUtc = min(StartTime), LastCompleteDayRecordUtc = max(EndTime),
            Solutions = make_set(Solution, 20)
            by DataType
'@
$Kql.UsageLastSeen = @'
Usage
| where TimeGenerated > ago({DAYS}d)
| summarize LastUsageRecordUtc = max(EndTime) by DataType
'@
$Kql.UsageDaily = @'
Usage
| where TimeGenerated > ago({DAYS1}d)
| where StartTime >= startofday(ago({DAYS}d)) and EndTime < startofday(now())
| summarize GB = sum(Quantity) / 1000. by Day = startofday(StartTime), DataType, IsBillable
| order by Day asc, DataType asc
'@
$Kql.ConnectorHealth = @'
let window = {DAYS}d;
SentinelHealth
| where TimeGenerated > ago(window)
| where SentinelResourceType == "Data connector"
| summarize arg_max(TimeGenerated, Status, Description, OperationName, SentinelResourceKind, Reason) by SentinelResourceName, SentinelResourceId
| join kind=leftouter (
    SentinelHealth
    | where TimeGenerated > ago(window)
    | where SentinelResourceType == "Data connector"
    | summarize Failures = countif(Status == "Failure"), Successes = countif(Status == "Success"), Events = count() by SentinelResourceId
  ) on SentinelResourceId
| project ConnectorName = SentinelResourceName, ConnectorKind = SentinelResourceKind, LastStatus = Status, LastOperation = OperationName,
          LastReason = Reason, LastDescription = Description, LastEventUtc = TimeGenerated, Failures, Successes, Events, SentinelResourceId
'@
$Kql.RuleHealth = @'
SentinelHealth
| where TimeGenerated > ago({DAYS}d)
| where SentinelResourceType == "Analytics rule"
| summarize Runs = count(), Failures = countif(Status == "Failure"), LastRunUtc = max(TimeGenerated)
            by RuleName = SentinelResourceName, RuleKind = SentinelResourceKind, SentinelResourceId
'@
$Kql.Agents = @'
Heartbeat
| where TimeGenerated > ago({DAYS}d)
| summarize arg_max(TimeGenerated, OSType, OSName, OSMajorVersion, OSMinorVersion, Version, ComputerEnvironment, ResourceId, ResourceType, ComputerIP, SourceSystem, Solutions) by Computer, Category
| extend AgentType = case(Category == "Azure Monitor Agent", "AMA",
                          Category == "Direct Agent", "Direct Agent (legacy Log Analytics agent, MMA/OMS)",
                          Category startswith "SCOM", "SCOM",
                          "Other")
| project Computer, AgentType, Category, OSType, OSName, OSMajorVersion, OSMinorVersion, AgentVersion = Version,
          ComputerEnvironment, ResourceId, ResourceType, ComputerIP, SourceSystem, Solutions, LastHeartbeatUtc = TimeGenerated
| order by Computer asc
'@
$Kql.CefSenders = @'
CommonSecurityLog
| where TimeGenerated between (startofday(ago({DEVDAYS}d)) .. startofday(now()))
| summarize Events = count(), BilledGB = sum(_BilledSize) / 1e9, FirstSeenUtc = min(TimeGenerated), LastSeenUtc = max(TimeGenerated)
            by DeviceVendor, DeviceProduct, DeviceVersion, Computer, CollectorHostName, IsBillable = _IsBillable
| order by BilledGB desc
'@
$Kql.SyslogSenders = @'
Syslog
| where TimeGenerated between (startofday(ago({DEVDAYS}d)) .. startofday(now()))
| summarize Events = count(), BilledGB = sum(_BilledSize) / 1e9, FirstSeenUtc = min(TimeGenerated), LastSeenUtc = max(TimeGenerated),
            ProcessNames = make_set(ProcessName, 10)
            by Computer, HostName, CollectorHostName, Facility, IsBillable = _IsBillable
| order by BilledGB desc
'@

$Kql.BenefitsUsed = @'
Operation
| where TimeGenerated > ago({DAYS}d)
| where Detail startswith "Benefit amount used"
| parse Detail with "Benefit amount used: " BenefitUsedGB " GB"
| parse OperationKey with "Benefit type used: " BenefitType
| summarize BenefitGB = sum(todouble(BenefitUsedGB)), DaysWithBenefit = dcount(startofday(TimeGenerated)), LastUtc = max(TimeGenerated) by BenefitType
'@
$Kql.SentinelAudit = @'
SentinelAudit
| where TimeGenerated > ago(7d)
| summarize Events = count(), Resources = dcount(SentinelResourceId), FirstEventUtc = min(TimeGenerated), LastEventUtc = max(TimeGenerated)
            by OperationName, SentinelResourceType, Status
| order by Events desc
'@
$Kql.DcrLogErrors = @'
DCRLogErrors
| where TimeGenerated > ago(7d)
| summarize Errors = count(), FirstErrorUtc = min(TimeGenerated), LastErrorUtc = max(TimeGenerated)
            by DcrResourceId = tolower(_ResourceId), InputStreamId, OperationName
| order by Errors desc
'@

function Expand-Kql([string]$Text) {
    return $Text.Replace('{DAYS1}', [string]($Days + 1)).Replace('{DAYS}', [string]$Days).Replace('{DEVDAYS}', [string]$DeviceDays)
}

# ---------------------------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------------------------
$started = [datetime]::UtcNow
Write-Host "Sentinel inventory kit $KitVersion (read-only)"
if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    Write-Error 'Azure CLI (az) was not found. Use Azure Cloud Shell (PowerShell), or install the Azure CLI.'
    exit 2
}
$acctText = (& az account show --output json --only-show-errors 2>$null) -join "`n"
if ($LASTEXITCODE -ne 0 -or -not $acctText) {
    Write-Error 'Not signed in to Azure CLI. Run: az login   (then rerun this script)'
    exit 2
}
$acct = ConvertFrom-JsonSafe $acctText
$azVersionText = (& az version --output json 2>$null) -join "`n"
$azVersion = Get-Prop (ConvertFrom-JsonSafe $azVersionText) 'azure-cli'

if (-not $OutDir) {
    $stamp = $started.ToString('yyyyMMdd-HHmmss')
    $OutDir = Join-Path (Get-Location) ("sentinel-inventory-{0}-{1}" -f ($WorkspaceName -replace '[^A-Za-z0-9._-]', '_'), $stamp)
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$script:OutDir = (Resolve-Path $OutDir).Path

$WsPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
$WsId = $WsPath
$Arm = 'https://management.azure.com'
$SiPath = "$Arm$WsPath/providers/Microsoft.SecurityInsights"
$script:WorkspaceCustomerId = $null

Write-Host "Workspace: $WsPath"
Write-Host "Output:    $($script:OutDir)"
Write-Host "Window:    $Days days (per-device breakdowns: $DeviceDays day)"
Write-Host 'Reading:'

# ---------------------------------------------------------------------------------------------
# 1. Workspace settings
# ---------------------------------------------------------------------------------------------
$ws = $null
Invoke-Area 'workspace' {
    $r = Get-ArmObject -Url "$Arm$($WsPath)?api-version=$($Api.OperationalInsights)" -Area 'workspace' -Role $RoleHint.Workspace
    $script:wsStatus = $r.Status
    if ($r.Status -eq 'ok') {
        $script:ws = $r.Item
        $script:WorkspaceCustomerId = Get-Prop $r.Item 'properties.customerId'
    }
}
$ws = $script:ws

# ---------------------------------------------------------------------------------------------
# 2. Subscriptions in scope for Resource Graph
# ---------------------------------------------------------------------------------------------
$graphSubs = @()
Invoke-Area 'subscriptions' {
    if ($GraphSubscriptionId) {
        $script:graphSubs = @($GraphSubscriptionId)
        $rows = foreach ($s in $GraphSubscriptionId) { [pscustomobject]@{ SubscriptionId = $s; DisplayName = ''; State = ''; Source = 'parameter' } }
        $n = Write-InventoryCsv 'subscriptions_in_scope.csv' @('SubscriptionId', 'DisplayName', 'State', 'Source') $rows
        Set-Area 'subscriptions' 'ok' $n 'subscriptions_in_scope.csv' 'From -GraphSubscriptionId.'
        return
    }
    $l = Get-ArmList -Url "$Arm/subscriptions?api-version=$($Api.Subscriptions)" -Area 'subscriptions' -Role $RoleHint.Subs
    $rows = foreach ($s in $l.Items) {
        [pscustomobject]@{ SubscriptionId = Get-Prop $s 'subscriptionId'; DisplayName = Get-Prop $s 'displayName'; State = Get-Prop $s 'state'; Source = 'Subscriptions - List' }
    }
    $script:graphSubs = @($rows | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object { $_.SubscriptionId })
    if ($script:graphSubs -notcontains $SubscriptionId) { $script:graphSubs += $SubscriptionId }
    $n = Write-InventoryCsv 'subscriptions_in_scope.csv' @('SubscriptionId', 'DisplayName', 'State', 'Source') $rows
    Set-Area 'subscriptions' $l.Status $n 'subscriptions_in_scope.csv' 'Subscriptions this identity can list. Resource Graph results are limited to these.'
}
$graphSubs = @($script:graphSubs)

# ---------------------------------------------------------------------------------------------
# 3. Workspaces visible + Sentinel solution resources (pricing tier) via Resource Graph
# ---------------------------------------------------------------------------------------------
$solutionsByWs = @{}
Invoke-Area 'sentinel_solutions' {
    $q = @'
resources
| where type =~ 'microsoft.operationsmanagement/solutions'
| where name startswith 'SecurityInsights'
| project id, name, subscriptionId, resourceGroup, location,
          workspaceResourceId = tostring(properties.workspaceResourceId),
          solutionSkuName = tostring(properties.sku.name),
          solutionCapacityReservationLevel = tostring(properties.sku.capacityReservationLevel),
          planProduct = tostring(plan.product)
'@
    $g = Invoke-Graph -Area 'sentinel_solutions' -Query $q -Subscriptions $graphSubs
    foreach ($s in $g.Rows) {
        $k = ([string](Get-Prop $s 'workspaceResourceId')).ToLowerInvariant()
        if ($k) { $script:solutionsByWs[$k] = $s }
    }
    Set-Area 'sentinel_solutions' $g.Status $g.Rows.Count '' 'Used for workspace.csv and workspaces_visible.csv.'
}

Invoke-Area 'workspaces_visible' {
    $q = @'
resources
| where type =~ 'microsoft.operationalinsights/workspaces'
| project id, name, subscriptionId, resourceGroup, location,
          customerId = tostring(properties.customerId),
          skuName = tostring(properties.sku.name),
          capacityReservationLevel = tostring(properties.sku.capacityReservationLevel),
          retentionInDays = tostring(properties.retentionInDays),
          dailyQuotaGb = tostring(properties.workspaceCapping.dailyQuotaGb)
'@
    $g = Invoke-Graph -Area 'workspaces_visible' -Query $q -Subscriptions $graphSubs
    $rows = foreach ($w in $g.Rows) {
        $sol = $script:solutionsByWs[([string](Get-Prop $w 'id')).ToLowerInvariant()]
        [pscustomobject][ordered]@{
            WorkspaceResourceId = Get-Prop $w 'id'; WorkspaceName = Get-Prop $w 'name'; SubscriptionId = Get-Prop $w 'subscriptionId'
            ResourceGroup = Get-Prop $w 'resourceGroup'; Location = Get-Prop $w 'location'; WorkspaceCustomerId = Get-Prop $w 'customerId'
            SkuName = Get-Prop $w 'skuName'; CapacityReservationLevelGB = Get-Prop $w 'capacityReservationLevel'
            RetentionInDays = Get-Prop $w 'retentionInDays'; DailyQuotaGb = Get-Prop $w 'dailyQuotaGb'
            SentinelSolutionPresent = [bool]$sol; SentinelSolutionSku = Get-Prop $sol 'solutionSkuName'
            IsTargetWorkspace = (([string](Get-Prop $w 'id')).ToLowerInvariant() -eq $WsId.ToLowerInvariant())
        }
        if (-not $script:WorkspaceCustomerId -and (([string](Get-Prop $w 'id')).ToLowerInvariant() -eq $WsId.ToLowerInvariant())) {
            $script:WorkspaceCustomerId = Get-Prop $w 'customerId'
        }
    }
    $cols = 'WorkspaceResourceId', 'WorkspaceName', 'SubscriptionId', 'ResourceGroup', 'Location', 'WorkspaceCustomerId', 'SkuName', 'CapacityReservationLevelGB', 'RetentionInDays', 'DailyQuotaGb', 'SentinelSolutionPresent', 'SentinelSolutionSku', 'IsTargetWorkspace'
    $n = Write-InventoryCsv 'workspaces_visible.csv' $cols $rows
    Set-Area 'workspaces_visible' $g.Status $n 'workspaces_visible.csv' "Every Log Analytics workspace visible to this identity in the searched subscriptions. $($g.Note)"
}

# ---------------------------------------------------------------------------------------------
# 4. Linked services, Sentinel onboarding state
# ---------------------------------------------------------------------------------------------
Invoke-Area 'linked_services' {
    $l = Get-ArmList -Url "$Arm$WsPath/linkedServices?api-version=$($Api.OperationalInsights)" -Area 'linked_services' -Role $RoleHint.Workspace
    $rows = foreach ($x in $l.Items) {
        [pscustomobject][ordered]@{ Name = Get-Prop $x 'name'; Id = Get-Prop $x 'id'; ResourceId = Get-Prop $x 'properties.resourceId'
            WriteAccessResourceId = Get-Prop $x 'properties.writeAccessResourceId'; ProvisioningState = Get-Prop $x 'properties.provisioningState' }
    }
    $n = Write-InventoryCsv 'linked_services.csv' @('Name', 'Id', 'ResourceId', 'WriteAccessResourceId', 'ProvisioningState') $rows
    Set-Area 'linked_services' $l.Status $n 'linked_services.csv'
}

$onboarding = @()
Invoke-Area 'sentinel_onboarding' {
    $l = Get-ArmList -Url "$SiPath/onboardingStates?api-version=$($Api.SecurityInsights)" -Area 'sentinel_onboarding' -Role $RoleHint.Sentinel
    $script:onboarding = @($l.Items)
    $script:onboardingStatus = $l.Status
    Set-Area 'sentinel_onboarding' $l.Status $l.Items.Count '' 'Used for workspace.csv.'
}

# ---------------------------------------------------------------------------------------------
# 5. Tables (plan, retention, classic vs DCR-based) + Usage (billable / free volume)
# ---------------------------------------------------------------------------------------------
$tableNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$usageLastSeen = @{}
Invoke-Area 'tables' {
    $l = Get-ArmList -Url "$Arm$WsPath/tables?api-version=$($Api.OperationalInsights)" -Area 'tables' -Role $RoleHint.Workspace
    # Kept whole for kit 1.3: the list response carries each table's schema columns (Sentinel scoping) as well as its plan.
    $script:tableItems = @($l.Items); $script:tablesListStatus = $l.Status
    $u = Invoke-LaQuery -Area 'usage_by_table' -Kql (Expand-Kql $Kql.UsageByTable) -TimespanDays ($Days + 2)
    $ls = Invoke-LaQuery -Area 'usage_last_seen' -Kql (Expand-Kql $Kql.UsageLastSeen) -TimespanDays ($Days + 1)
    foreach ($row in $ls.Rows) { $script:usageLastSeen[[string]$row.DataType] = $row.LastUsageRecordUtc }
    $usage = @{}
    foreach ($row in $u.Rows) { $usage[[string]$row.DataType] = $row }

    $rows = [System.Collections.Generic.List[object]]::new()
    $done = @{}
    foreach ($t in $l.Items) {
        $name = [string](Get-Prop $t 'name')
        [void]$script:tableNames.Add($name)
        $ur = $usage[$name]
        $billable = [double](Get-Prop $ur 'BillableGB'); $free = [double](Get-Prop $ur 'FreeGB')
        $sub = [string](Get-Prop $t 'properties.schema.tableSubType')
        $rows.Add([pscustomobject][ordered]@{
            TableName = $name
            HasDataInWindow = [bool]$ur
            BillableGB = $(if ($ur) { [math]::Round($billable, 4) } else { $null })
            FreeGB = $(if ($ur) { [math]::Round($free, 4) } else { $null })
            BillableGBPerDay = $(if ($ur) { [math]::Round($billable / $Days, 4) } else { $null })
            LastUsageRecordUtc = $script:usageLastSeen[$name]
            Solutions = Get-Prop $ur 'Solutions'
            Plan = Get-Prop $t 'properties.plan'
            TableType = Get-Prop $t 'properties.schema.tableType'
            TableSubType = $sub
            IngestionPath = switch ($sub) { 'Classic' { 'Classic (Data Collector API / MMA custom log / custom fields)' } 'DataCollectionRuleBased' { 'DCR-based' } 'Any' { 'Any (built-in default)' } default { $sub } }
            RetentionInDays = Get-Prop $t 'properties.retentionInDays'
            TotalRetentionInDays = Get-Prop $t 'properties.totalRetentionInDays'
            ArchiveRetentionInDays = Get-Prop $t 'properties.archiveRetentionInDays'
            RetentionInDaysAsDefault = Get-Prop $t 'properties.retentionInDaysAsDefault'
            LastPlanModifiedDate = Get-Prop $t 'properties.lastPlanModifiedDate'
            Source = 'Tables API'
        })
        $done[$name] = $true
    }
    # DataTypes that have Usage rows but did not come back from the Tables API (for example when the Tables call failed).
    foreach ($k in $usage.Keys) {
        if ($done.ContainsKey($k)) { continue }
        [void]$script:tableNames.Add($k)
        $ur = $usage[$k]
        $billable = [double](Get-Prop $ur 'BillableGB'); $free = [double](Get-Prop $ur 'FreeGB')
        $rows.Add([pscustomobject][ordered]@{
            TableName = $k; HasDataInWindow = $true; BillableGB = [math]::Round($billable, 4); FreeGB = [math]::Round($free, 4)
            BillableGBPerDay = [math]::Round($billable / $Days, 4); LastUsageRecordUtc = $script:usageLastSeen[$k]; Solutions = Get-Prop $ur 'Solutions'
            Plan = $null; TableType = $null; TableSubType = $null; IngestionPath = $null; RetentionInDays = $null; TotalRetentionInDays = $null
            ArchiveRetentionInDays = $null; RetentionInDaysAsDefault = $null; LastPlanModifiedDate = $null; Source = 'Usage only'
        })
    }
    $cols = 'TableName', 'HasDataInWindow', 'BillableGB', 'FreeGB', 'BillableGBPerDay', 'LastUsageRecordUtc', 'Solutions', 'Plan', 'TableType', 'TableSubType', 'IngestionPath', 'RetentionInDays', 'TotalRetentionInDays', 'ArchiveRetentionInDays', 'RetentionInDaysAsDefault', 'LastPlanModifiedDate', 'Source'
    $sorted = $rows | Sort-Object @{ Expression = { [double]($_.BillableGB) }; Descending = $true }, TableName
    $script:tableRows = @($sorted)
    $n = Write-InventoryCsv 'tables.csv' $cols $sorted
    $st = @($l.Status, $u.Status, $ls.Status)
    $agg = $(if ($st -contains 'failed' -or $st -contains 'skipped') { 'partial' } elseif ($st -contains 'partial') { 'partial' } else { 'ok' })
    if ($l.Status -ne 'ok' -and $u.Status -ne 'ok') { $agg = 'failed' }
    Set-Area 'tables' $agg $n 'tables.csv' ("Tables API: {0}; Usage: {1}; last-seen: {2}." -f $l.Status, $u.Status, $ls.Status)
    $script:usageTotals = [ordered]@{
        billableGB = [math]::Round((($u.Rows | ForEach-Object { [double]$_.BillableGB }) | Measure-Object -Sum).Sum, 3)
        freeGB     = [math]::Round((($u.Rows | ForEach-Object { [double]$_.FreeGB }) | Measure-Object -Sum).Sum, 3)
        tablesWithData = $u.Rows.Count
        tablesDefined  = $l.Items.Count
    }
}

Invoke-Area 'usage_daily' {
    $u = Invoke-LaQuery -Area 'usage_daily' -Kql (Expand-Kql $Kql.UsageDaily) -TimespanDays ($Days + 2)
    $n = Write-InventoryCsv 'usage_daily.csv' @('Day', 'DataType', 'IsBillable', 'GB') $u.Rows
    Set-Area 'usage_daily' $u.Status $n 'usage_daily.csv' $u.Note
}

# ---------------------------------------------------------------------------------------------
# 6. Data connectors (GA + preview API, union by id), connector definitions (CCF), connector templates
# ---------------------------------------------------------------------------------------------
function Get-UnionList([string]$RelPath, [string]$Area) {
    $all = [ordered]@{}
    $statuses = @()
    foreach ($v in @($Api.SecurityInsights, $Api.SecurityInsightsPreview)) {
        $l = Get-ArmList -Url "$SiPath/$($RelPath)?api-version=$v" -Area "$Area ($v)" -Role $RoleHint.Sentinel
        $statuses += $l.Status
        foreach ($x in $l.Items) {
            # Key on the resource name: every item lives under this one workspace, so the name is unique.
            $k = ([string](Get-Prop $x 'name')).ToLowerInvariant()
            if (-not $k) { $k = ([string](Get-Prop $x 'id')).ToLowerInvariant() }
            if (-not $k) { $k = [guid]::NewGuid().ToString() }
            if ($all.Contains($k)) { $all[$k].ApiVersions += ";$v" }
            else { $all[$k] = [pscustomobject]@{ Item = $x; ApiVersions = $v } }
        }
    }
    $status = $(if ($statuses -notcontains 'ok') { 'failed' } elseif ($statuses -contains 'failed' -or $statuses -contains 'partial') { 'partial' } else { 'ok' })
    return [pscustomobject]@{ Status = $status; Entries = @($all.Values); Statuses = ($statuses -join ',') }
}

Invoke-Area 'data_connectors' {
    $u = Get-UnionList 'dataConnectors' 'data_connectors'
    $rows = foreach ($e in $u.Entries) {
        $x = $e.Item
        $dt = Get-Prop $x 'properties.dataTypes'
        $dtFlat = @()
        if ($dt -and $dt -is [System.Management.Automation.PSCustomObject]) {
            foreach ($p in $dt.PSObject.Properties) { $dtFlat += ('{0}={1}' -f $p.Name, (Get-Prop $p.Value 'state')) }
        }
        $uiTypes = @(foreach ($d in @(Get-Prop $x 'properties.connectorUiConfig.dataTypes')) { Get-Prop $d 'name' })
        $tablesForStatus = @($uiTypes | Where-Object { $_ })
        $dest = Get-Prop $x 'properties.dcrConfig.streamName'
        $last = $null
        foreach ($tn in $tablesForStatus) { $c = $script:usageLastSeen[[string]$tn]; if ($c -and (-not $last -or [string]$c -gt [string]$last)) { $last = $c } }
        [pscustomobject][ordered]@{
            Name = Get-Prop $x 'name'; Kind = Get-Prop $x 'kind'
            Title = Get-Prop $x 'properties.connectorUiConfig.title'
            Publisher = Get-Prop $x 'properties.connectorUiConfig.publisher'
            DataTypeStates = ($dtFlat -join ';')
            DataType = Get-Prop $x 'properties.dataType'
            ConnectorDefinitionName = Get-Prop $x 'properties.connectorDefinitionName'
            IsActive = Get-Prop $x 'properties.isActive'
            DcrImmutableId = Get-Prop $x 'properties.dcrConfig.dataCollectionRuleImmutableId'
            DcrStreamName = $dest
            DcrIngestionEndpoint = Get-Prop $x 'properties.dcrConfig.dataCollectionEndpoint'
            UiDataTypeNames = ($uiTypes -join ';')
            LastUsageRecordUtcForUiDataTypes = $last
            AwsRoleArn = $(if (Get-Prop $x 'properties.awsRoleArn') { Get-Prop $x 'properties.awsRoleArn' } else { Get-Prop $x 'properties.roleArn' })
            DestinationTable = Get-Prop $x 'properties.destinationTable'
            ApiVersions = $e.ApiVersions
            Id = Get-Prop $x 'id'
        }
    }
    $cols = 'Name', 'Kind', 'Title', 'Publisher', 'DataTypeStates', 'DataType', 'ConnectorDefinitionName', 'IsActive', 'DcrImmutableId', 'DcrStreamName', 'DcrIngestionEndpoint', 'UiDataTypeNames', 'LastUsageRecordUtcForUiDataTypes', 'AwsRoleArn', 'DestinationTable', 'ApiVersions', 'Id'
    $n = Write-InventoryCsv 'data_connectors.csv' $cols $rows
    Set-Area 'data_connectors' $u.Status $n 'data_connectors.csv' "Connector instances (dataConnectors API). GA+preview statuses: $($u.Statuses). Secrets and auth blocks are never exported."
}

Invoke-Area 'data_connector_definitions' {
    $u = Get-UnionList 'dataConnectorDefinitions' 'data_connector_definitions'
    $rows = foreach ($e in $u.Entries) {
        $x = $e.Item
        $ui = Get-Prop $x 'properties.connectorUiConfig'
        $names = @(@(foreach ($d in @(Get-Prop $ui 'dataTypes')) { Get-Prop $d 'name' }) | Where-Object { $_ })
        $last = $null; $seenAny = $false
        foreach ($tn in $names) { $c = $script:usageLastSeen[[string]$tn]; if ($c) { $seenAny = $true; if (-not $last -or [string]$c -gt [string]$last) { $last = $c } } }
        $crit = @(foreach ($c in @(Get-Prop $ui 'connectivityCriteria')) { '{0}: {1}' -f (Get-Prop $c 'type'), (Format-Cell (Get-Prop $c 'value')) })
        $ldq = @(foreach ($d in @(Get-Prop $ui 'dataTypes')) { Get-Prop $d 'lastDataReceivedQuery' })
        [pscustomobject][ordered]@{
            Name = Get-Prop $x 'name'; Kind = Get-Prop $x 'kind'; Title = Get-Prop $ui 'title'; Publisher = Get-Prop $ui 'publisher'
            IsPreview = Get-Prop $ui 'availability.isPreview'; DataTypeNames = ($names -join ';')
            HasUsageInWindow = $seenAny; LastUsageRecordUtc = $last
            ConnectivityCriteria = ($crit -join ' || '); LastDataReceivedQueries = ($ldq -join ' || ')
            CreatedTimeUtc = Get-Prop $x 'properties.createdTimeUtc'; LastModifiedUtc = Get-Prop $x 'properties.lastModifiedUtc'
            ApiVersions = $e.ApiVersions; Id = Get-Prop $x 'id'
        }
    }
    $cols = 'Name', 'Kind', 'Title', 'Publisher', 'IsPreview', 'DataTypeNames', 'HasUsageInWindow', 'LastUsageRecordUtc', 'ConnectivityCriteria', 'LastDataReceivedQueries', 'CreatedTimeUtc', 'LastModifiedUtc', 'ApiVersions', 'Id'
    $n = Write-InventoryCsv 'data_connector_definitions.csv' $cols $rows
    Set-Area 'data_connector_definitions' $u.Status $n 'data_connector_definitions.csv' 'Codeless Connector Framework definitions. Status = Usage of the named tables; the embedded queries are listed, not run.'
}

$contentTemplates = @()
Invoke-Area 'data_connector_templates' {
    $l = Get-ArmList -Url "$SiPath/contentTemplates?api-version=$($Api.SecurityInsights)" -Area 'content_templates' -Role $RoleHint.Sentinel
    $kinds = @{}
    foreach ($t in $l.Items) { $k = [string](Get-Prop $t 'properties.contentKind'); $kinds[$k] = 1 + [int]$kinds[$k] }
    $script:templateKinds = $kinds
    $rows = foreach ($t in ($l.Items | Where-Object { (Get-Prop $_ 'properties.contentKind') -eq 'DataConnector' })) {
        [pscustomobject][ordered]@{
            DisplayName = Get-Prop $t 'properties.displayName'; ContentId = Get-Prop $t 'properties.contentId'; Version = Get-Prop $t 'properties.version'
            PackageName = Get-Prop $t 'properties.packageName'; PackageId = Get-Prop $t 'properties.packageId'; PackageVersion = Get-Prop $t 'properties.packageVersion'
            PackageKind = Get-Prop $t 'properties.packageKind'; SourceKind = Get-Prop $t 'properties.source.kind'; SourceName = Get-Prop $t 'properties.source.name'
            IsDeprecated = Get-Prop $t 'properties.isDeprecated'; Name = Get-Prop $t 'name'; Id = Get-Prop $t 'id'
        }
    }
    $cols = 'DisplayName', 'ContentId', 'Version', 'PackageName', 'PackageId', 'PackageVersion', 'PackageKind', 'SourceKind', 'SourceName', 'IsDeprecated', 'Name', 'Id'
    $n = Write-InventoryCsv 'data_connector_templates.csv' $cols $rows
    Set-Area 'data_connector_templates' $l.Status $n 'data_connector_templates.csv' 'Installed Content Hub connector templates (the connector gallery entries, connected or not).'
}

Invoke-Area 'connector_health' {
    $q = Invoke-LaQuery -Area 'connector_health' -Kql (Expand-Kql $Kql.ConnectorHealth) -TimespanDays ($Days + 1)
    $cols = 'ConnectorName', 'ConnectorKind', 'LastStatus', 'LastOperation', 'LastReason', 'LastDescription', 'LastEventUtc', 'Failures', 'Successes', 'Events', 'SentinelResourceId'
    $n = Write-InventoryCsv 'connector_health.csv' $cols $q.Rows
    $note = $(if ($q.Status -eq 'table-absent') { 'SentinelHealth table is absent: health monitoring is not enabled in Sentinel settings. Not an error.' } else { 'SentinelHealth covers selected connectors only.' })
    Set-Area 'connector_health' $q.Status $n 'connector_health.csv' $note
}

# ---------------------------------------------------------------------------------------------
# 7. Content Hub: installed packages vs catalog version
# ---------------------------------------------------------------------------------------------
Invoke-Area 'content_hub' {
    $inst = Get-ArmList -Url "$SiPath/contentPackages?api-version=$($Api.SecurityInsights)" -Area 'content_packages' -Role $RoleHint.Sentinel
    $cat = Get-ArmList -Url "$SiPath/contentProductPackages?api-version=$($Api.SecurityInsights)" -Area 'content_product_packages' -Role $RoleHint.Sentinel
    $latest = @{}
    foreach ($p in $cat.Items) { $cid = [string](Get-Prop $p 'properties.contentId'); if ($cid) { $latest[$cid] = $p } }
    $rows = foreach ($p in $inst.Items) {
        $cid = [string](Get-Prop $p 'properties.contentId')
        $c = $latest[$cid]
        $iv = [string](Get-Prop $p 'properties.version')
        $lv = [string](Get-Prop $c 'properties.version')
        $cmp = Compare-Version $iv $lv
        [pscustomobject][ordered]@{
            DisplayName = Get-Prop $p 'properties.displayName'; ContentId = $cid; ContentKind = Get-Prop $p 'properties.contentKind'
            InstalledVersion = $iv; LatestCatalogVersion = $lv
            UpdateAvailable = $(if ($null -eq $cmp) { $(if ($c) { 'unknown' } else { 'not-in-catalog' }) } elseif ($cmp -lt 0) { 'true' } else { 'false' })
            PublisherDisplayName = Get-Prop $p 'properties.publisherDisplayName'; SourceKind = Get-Prop $p 'properties.source.kind'
            IsPreview = Get-Prop $p 'properties.isPreview'; IsDeprecated = Get-Prop $p 'properties.isDeprecated'
            LastPublishDate = Get-Prop $p 'properties.lastPublishDate'; Categories = Format-Cell (Get-Prop $p 'properties.categories')
            Name = Get-Prop $p 'name'; Id = Get-Prop $p 'id'
        }
    }
    $cols = 'DisplayName', 'ContentId', 'ContentKind', 'InstalledVersion', 'LatestCatalogVersion', 'UpdateAvailable', 'PublisherDisplayName', 'SourceKind', 'IsPreview', 'IsDeprecated', 'LastPublishDate', 'Categories', 'Name', 'Id'
    $n = Write-InventoryCsv 'content_hub_solutions.csv' $cols ($rows | Sort-Object DisplayName)
    $st = $(if ($inst.Status -ne 'ok') { $inst.Status } elseif ($cat.Status -ne 'ok') { 'partial' } else { 'ok' })
    Set-Area 'content_hub' $st $n 'content_hub_solutions.csv' "Installed: $($inst.Status); catalog: $($cat.Status) ($($cat.Items.Count) catalog items)."
}

# ---------------------------------------------------------------------------------------------
# 8. Data collection rules, endpoints, associations (Resource Graph, all searched subscriptions)
# ---------------------------------------------------------------------------------------------
$dcrById = @{}
Invoke-Area 'dcrs' {
    $q = @'
resources
| where type =~ 'microsoft.insights/datacollectionrules'
| project id, name, subscriptionId, resourceGroup, location, kind, properties
'@
    $g = Invoke-Graph -Area 'dcrs' -Query $q -Subscriptions $graphSubs
    $flowRows = [System.Collections.Generic.List[object]]::new()
    $srcRows = [System.Collections.Generic.List[object]]::new()
    $wsLower = $WsId.ToLowerInvariant()
    foreach ($d in $g.Rows) {
        $id = [string](Get-Prop $d 'id')
        $script:dcrById[$id.ToLowerInvariant()] = $d
        $p = Get-Prop $d 'properties'
        $la = @{}
        foreach ($dst in @(Get-Prop $p 'destinations.logAnalytics')) { if ($dst) { $la[[string](Get-Prop $dst 'name')] = [string](Get-Prop $dst 'workspaceResourceId') } }
        # data sources, keyed by stream for the flow rows
        $srcByStream = @{}
        $ds = Get-Prop $p 'dataSources'
        if ($ds) {
            foreach ($sp in $ds.PSObject.Properties) {
                foreach ($s in @($sp.Value)) {
                    if ($null -eq $s) { continue }
                    $streams = @(Get-Prop $s 'streams')
                    $detail = [ordered]@{}
                    foreach ($f in 'facilityNames', 'logLevels', 'xPathQueries', 'filePatterns', 'format', 'extensionName', 'counterSpecifiers', 'samplingFrequencyInSeconds', 'consumerGroup') {
                        $val = Get-Prop $s $f
                        if ($null -ne $val) { $detail[$f] = $val }
                    }
                    $srcRows.Add([pscustomobject][ordered]@{
                        DcrName = Get-Prop $d 'name'; DcrId = $id; SourceType = $sp.Name; SourceName = Get-Prop $s 'name'
                        Streams = ($streams -join ';')
                        FacilityNames = Format-Cell $detail['facilityNames']; LogLevels = Format-Cell $detail['logLevels']
                        XPathQueries = Format-Cell $detail['xPathQueries']; FilePatterns = Format-Cell $detail['filePatterns']
                        Format = Format-Cell $detail['format']; ExtensionName = Format-Cell $detail['extensionName']
                        OtherSettings = Format-Cell ([ordered]@{ counterSpecifiers = $detail['counterSpecifiers']; samplingFrequencyInSeconds = $detail['samplingFrequencyInSeconds']; consumerGroup = $detail['consumerGroup'] })
                    })
                    foreach ($st in $streams) {
                        if (-not $srcByStream.ContainsKey([string]$st)) { $srcByStream[[string]$st] = @() }
                        $srcByStream[[string]$st] += $sp.Name
                    }
                }
            }
        }
        $flows = @(Get-Prop $p 'dataFlows')
        $fi = 0
        foreach ($f in $flows) {
            if ($null -eq $f) { continue }
            $fi++
            $dests = @(Get-Prop $f 'destinations')
            $destWs = @(@(foreach ($dn in $dests) { $la[[string]$dn] }) | Where-Object { $_ })
            $out = [string](Get-Prop $f 'outputStream')
            foreach ($st in @(Get-Prop $f 'streams')) {
                $outTable = $(if ($out) { Get-TableFromStream $out } elseif ($st -like 'Microsoft-*') { Get-TableFromStream $st } else { '' })
                $flowRows.Add([pscustomobject][ordered]@{
                    DcrName = Get-Prop $d 'name'; DcrKind = Get-Prop $d 'kind'; SubscriptionId = Get-Prop $d 'subscriptionId'; ResourceGroup = Get-Prop $d 'resourceGroup'
                    Location = Get-Prop $d 'location'; ImmutableId = Get-Prop $p 'immutableId'; DceId = Get-Prop $p 'dataCollectionEndpointId'
                    FlowIndex = $fi; InputStream = $st; OutputStream = $out; OutputTable = $outTable
                    OutputTableRule = $(if ($out) { 'from outputStream' } elseif ($st -like 'Microsoft-*') { 'no outputStream: default table of the Microsoft- stream (inferred)' } else { 'not set' })
                    Destinations = ($dests -join ';'); DestinationWorkspaceIds = (@($destWs) -join ';')
                    SendsToThisWorkspace = [bool](@($destWs | Where-Object { ([string]$_).ToLowerInvariant() -eq $wsLower }).Count)
                    DataSourceTypes = $(if ($srcByStream.ContainsKey([string]$st)) { (@($srcByStream[[string]$st] | Select-Object -Unique) -join ';') } else { '' })
                    TransformKql = Get-Prop $f 'transformKql'; BuiltInTransform = Get-Prop $f 'builtInTransform'
                    DcrId = $id
                })
            }
        }
        if ($fi -eq 0) {
            $flowRows.Add([pscustomobject][ordered]@{
                DcrName = Get-Prop $d 'name'; DcrKind = Get-Prop $d 'kind'; SubscriptionId = Get-Prop $d 'subscriptionId'; ResourceGroup = Get-Prop $d 'resourceGroup'
                Location = Get-Prop $d 'location'; ImmutableId = Get-Prop $p 'immutableId'; DceId = Get-Prop $p 'dataCollectionEndpointId'
                FlowIndex = 0; InputStream = ''; OutputStream = ''; OutputTable = ''; OutputTableRule = 'no dataFlows'; Destinations = ''; DestinationWorkspaceIds = ''
                SendsToThisWorkspace = $false; DataSourceTypes = ''; TransformKql = ''; BuiltInTransform = ''; DcrId = $id
            })
        }
    }
    $cols = 'DcrName', 'DcrKind', 'SubscriptionId', 'ResourceGroup', 'Location', 'ImmutableId', 'DceId', 'FlowIndex', 'InputStream', 'OutputStream', 'OutputTable', 'OutputTableRule', 'Destinations', 'DestinationWorkspaceIds', 'SendsToThisWorkspace', 'DataSourceTypes', 'TransformKql', 'BuiltInTransform', 'DcrId'
    $n = Write-InventoryCsv 'dcr_dataflows.csv' $cols $flowRows
    $cols2 = 'DcrName', 'DcrId', 'SourceType', 'SourceName', 'Streams', 'FacilityNames', 'LogLevels', 'XPathQueries', 'FilePatterns', 'Format', 'ExtensionName', 'OtherSettings'
    $n2 = Write-InventoryCsv 'dcr_datasources.csv' $cols2 $srcRows
    Set-Area 'dcrs' $g.Status $n 'dcr_dataflows.csv' ("{0} DCRs visible to this identity; {1} data source rows in dcr_datasources.csv. {2}" -f $g.Rows.Count, $n2, $g.Note)
    $script:Areas['dcr_datasources'] = [ordered]@{ status = $g.Status; rows = $n2; file = 'dcr_datasources.csv'; note = '' }
}

Invoke-Area 'dces' {
    $q = @'
resources
| where type =~ 'microsoft.insights/datacollectionendpoints'
| project id, name, subscriptionId, resourceGroup, location, kind,
          logsIngestionEndpoint = tostring(properties.logsIngestion.endpoint),
          configurationAccessEndpoint = tostring(properties.configurationAccess.endpoint),
          publicNetworkAccess = tostring(properties.networkAcls.publicNetworkAccess),
          immutableId = tostring(properties.immutableId)
'@
    $g = Invoke-Graph -Area 'dces' -Query $q -Subscriptions $graphSubs
    $rows = foreach ($e in $g.Rows) {
        [pscustomobject][ordered]@{ DceName = Get-Prop $e 'name'; SubscriptionId = Get-Prop $e 'subscriptionId'; ResourceGroup = Get-Prop $e 'resourceGroup'
            Location = Get-Prop $e 'location'; Kind = Get-Prop $e 'kind'; LogsIngestionEndpoint = Get-Prop $e 'logsIngestionEndpoint'
            ConfigurationAccessEndpoint = Get-Prop $e 'configurationAccessEndpoint'; PublicNetworkAccess = Get-Prop $e 'publicNetworkAccess'
            ImmutableId = Get-Prop $e 'immutableId'; DceId = Get-Prop $e 'id' }
    }
    $cols = 'DceName', 'SubscriptionId', 'ResourceGroup', 'Location', 'Kind', 'LogsIngestionEndpoint', 'ConfigurationAccessEndpoint', 'PublicNetworkAccess', 'ImmutableId', 'DceId'
    $n = Write-InventoryCsv 'dces.csv' $cols $rows
    Set-Area 'dces' $g.Status $n 'dces.csv' $g.Note
}

Invoke-Area 'dcr_associations' {
    $q = @'
insightsresources
| where type =~ 'microsoft.insights/datacollectionruleassociations'
| project id, name,
          dataCollectionRuleId = tostring(properties.dataCollectionRuleId),
          dataCollectionEndpointId = tostring(properties.dataCollectionEndpointId),
          description = tostring(properties.description)
'@
    $g = Invoke-Graph -Area 'dcr_associations' -Query $q -Subscriptions $graphSubs
    $tableUsed = 'insightsresources'
    if ($g.Status -eq 'failed' -and $g.Class -in @('400', 'table-absent')) {
        # Learn's sample queries use "insightsresources"; the supported-tables page spells it "insightresources". Try both.
        $errBefore = $script:Errors.Count
        $g2 = Invoke-Graph -Area 'dcr_associations (insightresources)' -Query ($q -replace '^insightsresources', 'insightresources') -Subscriptions $graphSubs
        if ($g2.Status -ne 'failed') {
            # The second spelling worked: drop the error recorded for the first spelling.
            for ($i = $script:Errors.Count - 1; $i -ge 0; $i--) { if ($script:Errors[$i].Area -eq 'dcr_associations' -and $i -lt $errBefore) { $script:Errors.RemoveAt($i) } }
            $g = $g2; $tableUsed = 'insightresources'
        }
    }
    $rows = foreach ($a in $g.Rows) {
        $aid = [string](Get-Prop $a 'id')
        $ix = $aid.IndexOf('/providers/Microsoft.Insights/dataCollectionRuleAssociations/', [System.StringComparison]::OrdinalIgnoreCase)
        $target = $(if ($ix -gt 0) { $aid.Substring(0, $ix) } else { '' })
        $parts = $target.Split('/')
        $rtype = $(if ($parts.Count -ge 9) { ($parts[6] + '/' + $parts[7]) } else { '' })
        $rname = $(if ($parts.Count -ge 9) { $parts[8] } else { '' })
        $dcrId = [string](Get-Prop $a 'dataCollectionRuleId')
        $dcr = $script:dcrById[$dcrId.ToLowerInvariant()]
        [pscustomobject][ordered]@{
            TargetResourceName = $rname; TargetResourceType = $rtype
            TargetSubscriptionId = $(if ($parts.Count -ge 3) { $parts[2] } else { '' }); TargetResourceGroup = $(if ($parts.Count -ge 5) { $parts[4] } else { '' })
            DcrName = $(if ($dcr) { Get-Prop $dcr 'name' } elseif ($dcrId) { $dcrId.Split('/')[-1] } else { '' })
            DcrVisible = [bool]$dcr; DataCollectionRuleId = $dcrId; DataCollectionEndpointId = Get-Prop $a 'dataCollectionEndpointId'
            AssociationName = Get-Prop $a 'name'; Description = Get-Prop $a 'description'; TargetResourceId = $target; AssociationId = $aid
        }
    }
    $cols = 'TargetResourceName', 'TargetResourceType', 'TargetSubscriptionId', 'TargetResourceGroup', 'DcrName', 'DcrVisible', 'DataCollectionRuleId', 'DataCollectionEndpointId', 'AssociationName', 'Description', 'TargetResourceId', 'AssociationId'
    $n = Write-InventoryCsv 'dcr_associations.csv' $cols ($rows | Sort-Object TargetResourceName)
    Set-Area 'dcr_associations' $g.Status $n 'dcr_associations.csv' "Resource Graph table: $tableUsed. Includes VMs, Arc servers and any other associated resource. $($g.Note)"
}

# ---------------------------------------------------------------------------------------------
# 9. Agents (Heartbeat), CEF and Syslog senders
# ---------------------------------------------------------------------------------------------
Invoke-Area 'agents' {
    $q = Invoke-LaQuery -Area 'agents' -Kql (Expand-Kql $Kql.Agents) -TimespanDays ($Days + 1)
    $cols = 'Computer', 'AgentType', 'Category', 'OSType', 'OSName', 'OSMajorVersion', 'OSMinorVersion', 'AgentVersion', 'ComputerEnvironment', 'ResourceId', 'ResourceType', 'ComputerIP', 'SourceSystem', 'Solutions', 'LastHeartbeatUtc'
    $n = Write-InventoryCsv 'agents.csv' $cols $q.Rows
    Set-Area 'agents' $q.Status $n 'agents.csv' $(if ($q.Status -eq 'table-absent') { 'No Heartbeat table: no agents have ever reported to this workspace.' } else { 'One row per computer and agent category.' })
}

Invoke-Area 'cef_senders' {
    $q = Invoke-LaQuery -Area 'cef_senders' -Kql (Expand-Kql $Kql.CefSenders) -TimespanDays ($DeviceDays + 1)
    $cols = 'DeviceVendor', 'DeviceProduct', 'DeviceVersion', 'Computer', 'CollectorHostName', 'IsBillable', 'Events', 'BilledGB', 'FirstSeenUtc', 'LastSeenUtc'
    $n = Write-InventoryCsv 'cef_senders.csv' $cols $q.Rows
    Set-Area 'cef_senders' $q.Status $n 'cef_senders.csv' $(if ($q.Status -eq 'table-absent') { 'No CommonSecurityLog table in this workspace.' } else { "Window: $DeviceDays complete day(s)." })
}

Invoke-Area 'syslog_senders' {
    $q = Invoke-LaQuery -Area 'syslog_senders' -Kql (Expand-Kql $Kql.SyslogSenders) -TimespanDays ($DeviceDays + 1)
    $cols = 'Computer', 'HostName', 'CollectorHostName', 'Facility', 'IsBillable', 'Events', 'BilledGB', 'FirstSeenUtc', 'LastSeenUtc', 'ProcessNames'
    $n = Write-InventoryCsv 'syslog_senders.csv' $cols $q.Rows
    Set-Area 'syslog_senders' $q.Status $n 'syslog_senders.csv' $(if ($q.Status -eq 'table-absent') { 'No Syslog table in this workspace.' } else { "Window: $DeviceDays complete day(s)." })
}

# ---------------------------------------------------------------------------------------------
# 10. Analytics rules (GA + preview API, union by id) and the tables their queries name
# ---------------------------------------------------------------------------------------------
function Remove-KqlLiterals([string]$Query) {
    # One pass, so "//" inside a string ("https://...") is not read as a comment and a quote inside a comment
    # does not open a string. Strings are single-line; @"..." and @'...' are verbatim strings.
    return [regex]::Replace($Query, '@?"(?:[^"\\\n]|\\.)*"|@?''(?:[^''\\\n]|\\.)*''|//[^\n]*', { param($m) if ($m.Value.StartsWith('//')) { '' } else { '""' } })
}

function Get-RuleReferences([string]$Query, [System.Collections.Generic.HashSet[string]]$TableSet) {
    # Returns table-name hits tagged by position, plus ASIM/watchlist function names. A heuristic, not a KQL parse.
    $code = Remove-KqlLiterals $Query                                                          # drop // comments, blank string literals
    $hits = [ordered]@{}
    foreach ($m in [regex]::Matches($code, '(?<![\w$])[A-Za-z_]\w*(?!\w)')) {
        $tok = $m.Value
        if (-not $TableSet.Contains($tok)) { continue }
        $prefix = $code.Substring(0, $m.Index).TrimEnd()
        $segment = $prefix.Substring($prefix.LastIndexOf('|') + 1)
        $isTable = ($prefix.Length -eq 0) -or ([string]$prefix[-1] -in @(';', '(', '{', '=', '.')) -or
                   ($prefix -match '(?i)\b(union|join|lookup)(\s+kind\s*=\s*\w+)?(\s+withsource\s*=\s*\w+)?(\s+isfuzzy\s*=\s*\w+)?$') -or
                   ([string]$prefix[-1] -eq ',' -and ($segment -match '(?i)^\s*union\b' -or $prefix -match '(?i)\bunion(\s+\w+\s*=\s*\w+)*\s+[\w\s,]*,$'))
        $type = $(if ($isTable) { 'table-position' } else { 'text-only' })
        if (-not $hits.Contains($tok) -or $type -eq 'table-position') { $hits[$tok] = $type }
    }
    $funcs = @([regex]::Matches($code, '\b(_Im_\w+|_ASim_\w+|im(?:Authentication|Dns|NetworkSession|WebSession|FileEvent|ProcessCreate|ProcessEvent|ProcessTerminate|RegistryEvent|AuditEvent|UserManagement|DhcpEvent)\w*|ASim\w+|_GetWatchlist)\b') | ForEach-Object { $_.Value } | Select-Object -Unique)
    return [pscustomobject]@{ Hits = $hits; Functions = $funcs }
}

Invoke-Area 'analytic_rules' {
    $u = Get-UnionList 'alertRules' 'analytic_rules'
    $script:ruleItems = @($u.Entries | ForEach-Object { $_.Item })
    $tableSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($t in $script:tableNames) { if ($t) { [void]$tableSet.Add($t) } }
    $mapRows = [System.Collections.Generic.List[object]]::new()
    $rows = foreach ($e in $u.Entries) {
        $x = $e.Item
        $query = [string](Get-Prop $x 'properties.query')
        $tables = @(); $textOnly = @(); $funcs = @()
        $name = Get-Prop $x 'properties.displayName'
        $enabled = Get-Prop $x 'properties.enabled'
        if ($query) {
            $refs = Get-RuleReferences $query $tableSet
            foreach ($k in $refs.Hits.Keys) {
                if ($refs.Hits[$k] -eq 'table-position') { $tables += $k } else { $textOnly += $k }
                $mapRows.Add([pscustomobject][ordered]@{ RuleName = $name; RuleKind = Get-Prop $x 'kind'; Enabled = $enabled; ReferenceType = 'table'; Reference = $k; MatchType = $refs.Hits[$k]; RuleId = Get-Prop $x 'name' })
            }
            $funcs = $refs.Functions
            foreach ($f in $funcs) { $mapRows.Add([pscustomobject][ordered]@{ RuleName = $name; RuleKind = Get-Prop $x 'kind'; Enabled = $enabled; ReferenceType = 'function'; Reference = $f; MatchType = 'function-name'; RuleId = Get-Prop $x 'name' }) }
        }
        [pscustomobject][ordered]@{
            DisplayName = $name; Kind = Get-Prop $x 'kind'; Enabled = $enabled; Severity = Get-Prop $x 'properties.severity'
            QueryFrequency = Get-Prop $x 'properties.queryFrequency'; QueryPeriod = Get-Prop $x 'properties.queryPeriod'
            TablesReferenced = ($tables -join ';'); TableNamesInTextOnly = ($textOnly -join ';'); FunctionsReferenced = ($funcs -join ';')
            AlertRuleTemplateName = Get-Prop $x 'properties.alertRuleTemplateName'; TemplateVersion = Get-Prop $x 'properties.templateVersion'
            Tactics = Format-Cell (Get-Prop $x 'properties.tactics'); Techniques = Format-Cell (Get-Prop $x 'properties.techniques')
            ProductFilter = Get-Prop $x 'properties.productFilter'; LastModifiedUtc = Get-Prop $x 'properties.lastModifiedUtc'
            Query = $(if ($SkipRuleQueryText) { '' } else { $query })
            ApiVersions = $e.ApiVersions; RuleId = Get-Prop $x 'name'; Id = Get-Prop $x 'id'
        }
    }
    $cols = 'DisplayName', 'Kind', 'Enabled', 'Severity', 'QueryFrequency', 'QueryPeriod', 'TablesReferenced', 'TableNamesInTextOnly', 'FunctionsReferenced', 'AlertRuleTemplateName', 'TemplateVersion', 'Tactics', 'Techniques', 'ProductFilter', 'LastModifiedUtc', 'Query', 'ApiVersions', 'RuleId', 'Id'
    $n = Write-InventoryCsv 'analytic_rules.csv' $cols ($rows | Sort-Object DisplayName)
    $n2 = Write-InventoryCsv 'rule_table_map.csv' @('RuleName', 'RuleKind', 'Enabled', 'ReferenceType', 'Reference', 'MatchType', 'RuleId') $mapRows
    Set-Area 'analytic_rules' $u.Status $n 'analytic_rules.csv' "GA+preview statuses: $($u.Statuses). TablesReferenced = table names in a table position; TableNamesInTextOnly = table names that appear elsewhere (often a column with the same name). $n2 rows in rule_table_map.csv."
    $script:Areas['rule_table_map'] = [ordered]@{ status = $u.Status; rows = $n2; file = 'rule_table_map.csv'; note = 'Heuristic, not a KQL parse. MatchType table-position = after start, ;, (, =, ., union, join or lookup; text-only = anywhere else. Rules that read through ASIM functions list the function, not the tables behind it.' }
}

Invoke-Area 'analytic_rule_health' {
    $q = Invoke-LaQuery -Area 'analytic_rule_health' -Kql (Expand-Kql $Kql.RuleHealth) -TimespanDays ($Days + 1)
    $n = Write-InventoryCsv 'analytic_rule_health.csv' @('RuleName', 'RuleKind', 'Runs', 'Failures', 'LastRunUtc', 'SentinelResourceId') $q.Rows
    Set-Area 'analytic_rule_health' $q.Status $n 'analytic_rule_health.csv' $(if ($q.Status -eq 'table-absent') { 'SentinelHealth table is absent: health monitoring is not enabled. Not an error.' } else { '' })
}

# ---------------------------------------------------------------------------------------------
# 10b. What else reads the tables: workspace functions (ASIM and custom parsers), hunting queries,
#      watchlists, automation rules, Sentinel settings (UEBA), data export rules
# ---------------------------------------------------------------------------------------------
# ASIM naming (learn.microsoft.com/azure/sentinel/normalization-parsers-overview): built-in unifying parsers are
# _Im_<Schema> / _ASim_<Schema>; workspace-deployed ones are im<Schema> / ASim<Schema> (unifying) and
# vim<Schema><Source> / ASim<Schema><Source> (source-specific). The schema list below is matched by prefix.
$AsimSchemas = 'AlertEvent', 'AuditEvent', 'Authentication', 'DhcpEvent', 'Dns', 'FileEvent', 'NetworkSession', 'ProcessCreate', 'ProcessEvent', 'ProcessTerminate', 'RegistryEvent', 'UserManagement', 'WebSession', 'Dhcp'
function Get-AsimInfo([string]$Alias) {
    if (-not $Alias) { return $null }
    foreach ($s in $AsimSchemas) {
        if ($Alias -cmatch "^(_Im_|_ASim_|im|ASim|vim|vimx|_vim)($s)(.*)$") {
            $prefix = $Matches[1]; $rest = $Matches[3]
            $role = $(if ($prefix -in @('_Im_', '_ASim_')) { 'built-in' } elseif (-not $rest) { 'unifying' } else { 'source-specific' })
            return [pscustomobject]@{ Schema = $s; Role = $role; Source = $rest.TrimStart('_') }
        }
    }
    return $null
}

function Get-ContentReferences([string]$Query, [System.Collections.Generic.HashSet[string]]$TableSet, [System.Collections.Generic.HashSet[string]]$FuncSet) {
    # Like Get-RuleReferences, but also resolves calls to workspace functions by name and lists watchlist aliases.
    $watch = @([regex]::Matches($Query, '_GetWatchlist\(\s*[''"]([^''"]+)[''"]') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    $code = Remove-KqlLiterals $Query
    $hits = [ordered]@{}
    # Names the query defines with let shadow functions of the same name (a parser often wraps itself: let imDns = ...; imDns).
    $lets = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($lm in [regex]::Matches($code, '\blet\s+([A-Za-z_]\w*)\s*=')) { [void]$lets.Add($lm.Groups[1].Value) }
    foreach ($m in [regex]::Matches($code, '(?<![\w$])[A-Za-z_]\w*(?!\w)')) {
        $tok = $m.Value
        if ($lets.Contains($tok)) { continue }
        $isTableName = $TableSet.Contains($tok)
        $isFunc = $FuncSet.Contains($tok) -or ($tok -cmatch '^(_Im_|_ASim_)\w+$')
        if (-not $isTableName -and -not $isFunc) { continue }
        $refType = $(if ($isFunc) { 'function' } else { 'table' })
        $prefix = $code.Substring(0, $m.Index).TrimEnd()
        $segment = $prefix.Substring($prefix.LastIndexOf('|') + 1)
        $isPos = ($prefix.Length -eq 0) -or ([string]$prefix[-1] -in @(';', '(', '{', '=', '.')) -or
                 ($prefix -match '(?i)\b(union|join|lookup)(\s+kind\s*=\s*\w+)?(\s+withsource\s*=\s*\w+)?(\s+isfuzzy\s*=\s*\w+)?$') -or
                 ([string]$prefix[-1] -eq ',' -and ($segment -match '(?i)^\s*union\b' -or $prefix -match '(?i)\bunion(\s+\w+\s*=\s*\w+)*\s+[\w\s,]*,$'))
        # A function call is unambiguous when it is followed by "(": count it whatever the position.
        if ($isFunc -and $code.Length -gt ($m.Index + $tok.Length) -and $code.Substring($m.Index + $tok.Length).TrimStart().StartsWith('(')) { $isPos = $true }
        $type = $(if ($isPos) { 'table-position' } else { 'text-only' })
        $key = "$refType|$tok"
        if (-not $hits.Contains($key) -or $type -eq 'table-position') { $hits[$key] = $type }
    }
    return [pscustomobject]@{ Hits = $hits; Watchlists = $watch }
}

$script:functionItems = @()
Invoke-Area 'workspace_functions' {
    $l = Get-ArmList -Url "$Arm$WsPath/savedSearches?api-version=$($Api.OperationalInsights)" -Area 'workspace_functions' -Role $RoleHint.Workspace
    $script:functionItems = @($l.Items)
    $rows = foreach ($x in $l.Items) {
        $alias = [string](Get-Prop $x 'properties.functionAlias')
        $cat = [string](Get-Prop $x 'properties.category')
        $kind = $(if ($alias) { 'Function' } elseif ($cat.Trim() -match '(?i)^hunting quer') { 'HuntingQuery' } else { 'SavedSearch' })
        $asim = Get-AsimInfo $alias
        $tags = @(foreach ($t in @(Get-Prop $x 'properties.tags')) { if ($t) { '{0}={1}' -f (Get-Prop $t 'name'), (Get-Prop $t 'value') } })
        [pscustomobject][ordered]@{
            Kind = $kind; DisplayName = Get-Prop $x 'properties.displayName'; FunctionAlias = $alias; FunctionParameters = Get-Prop $x 'properties.functionParameters'
            Category = $cat; AsimSchema = Get-Prop $asim 'Schema'; AsimRole = Get-Prop $asim 'Role'; AsimSource = Get-Prop $asim 'Source'
            Version = Get-Prop $x 'properties.version'; Tags = ($tags -join ';')
            Query = $(if ($SkipContentQueryText) { '' } else { [string](Get-Prop $x 'properties.query') })
            Name = Get-Prop $x 'name'; Id = Get-Prop $x 'id'
        }
    }
    $cols = 'Kind', 'DisplayName', 'FunctionAlias', 'FunctionParameters', 'Category', 'AsimSchema', 'AsimRole', 'AsimSource', 'Version', 'Tags', 'Query', 'Name', 'Id'
    $n = Write-InventoryCsv 'workspace_functions.csv' $cols ($rows | Sort-Object Kind, FunctionAlias, DisplayName)
    Set-Area 'workspace_functions' $l.Status $n 'workspace_functions.csv' 'Saved searches: workspace functions (including ASIM and custom parsers), hunting queries and saved queries. Built-in ASIM parsers (_Im_*, _ASim_*) are not saved searches and are not listed here.'
}

$script:dataLake = @()
Invoke-Area 'sentinel_data_lake' {
    # Onboarding the Sentinel data lake creates a Microsoft.SentinelPlatformServices/sentinelplatformservices resource
    # (learn.microsoft.com/azure/sentinel/datalake/sentinel-lake-onboarding). Its presence is a marker, not a full state read.
    $q = @'
resources
| where type =~ 'microsoft.sentinelplatformservices/sentinelplatformservices'
| project id, name, subscriptionId, resourceGroup, location
'@
    $g = Invoke-Graph -Area 'sentinel_data_lake' -Query $q -Subscriptions $graphSubs
    $script:dataLake = @($g.Rows | ForEach-Object { Get-Prop $_ 'id' })
    Set-Area 'sentinel_data_lake' $g.Status $script:dataLake.Count '' ("Data lake onboarding resources found in the searched subscriptions: {0}. None found does not mean the lake is off: since September 2026 it can be switched on from Table management, and it may sit in a subscription this identity cannot read. $($g.Note)" -f $script:dataLake.Count)
}

Invoke-Area 'playbooks' {
    $q = @'
resources
| where type =~ 'microsoft.logic/workflows'
| extend triggers = tostring(properties.definition.triggers)
| where triggers has 'Microsoft_Sentinel' or triggers has 'azuresentinel'
| project id, name, state = tostring(properties.state), subscriptionId, resourceGroup, location
'@
    $g = Invoke-Graph -Area 'playbooks' -Query $q -Subscriptions $graphSubs
    $rows = foreach ($x in $g.Rows) { [pscustomobject][ordered]@{ Name = Get-Prop $x 'name'; State = Get-Prop $x 'state'; SubscriptionId = Get-Prop $x 'subscriptionId'; ResourceGroup = Get-Prop $x 'resourceGroup'; Location = Get-Prop $x 'location'; Id = Get-Prop $x 'id' } }
    $n = Write-InventoryCsv 'playbooks.csv' @('Name', 'State', 'SubscriptionId', 'ResourceGroup', 'Location', 'Id') $rows
    Set-Area 'playbooks' $g.Status $n 'playbooks.csv' "Logic Apps (Consumption) triggered by Microsoft Sentinel in the searched subscriptions. Standard Logic Apps are in logic_apps_standard.csv. $($g.Note)"
}

# ---------------------------------------------------------------------------------------------
# 10d. Deployment readiness: what decides how the Abstract templates and integration are set up
#      (licences and the data grant, who can register the app, network reachability, policy,
#      locks, the runner's own rights, key vaults, Defender for Cloud plans)
# ---------------------------------------------------------------------------------------------
# Microsoft 365 / security SKUs whose holders get the Microsoft Sentinel data grant (5 MB per user per day on the
# listed Entra and Defender XDR tables). Matched by skuPartNumber prefix; see SOURCES.md for the offer page.
$GrantSkuPattern = '^(SPE_E5|SPE_E7|M365_E7|Microsoft_365_E7|SPE_E5_USGOV|M365EDU_A5|SPE_F5|M365_F5|M365_G5|IDENTITY_THREAT_PROTECTION|M365_SECURITY_COMPLIANCE|SPE_E5_NOPSTNCONF|Microsoft_365_E5)'

Invoke-Area 'licenses' {
    $cols = 'SkuPartNumber', 'SkuId', 'AppliesTo', 'EnabledUnits', 'ConsumedUnits', 'SentinelGrantEligible'
    if ($SkipEntra) { [void](Write-InventoryCsv 'licenses.csv' $cols @()); Set-Area 'licenses' 'skipped' 0 'licenses.csv' 'Turned off with -SkipEntra.'; return }
    $r = Invoke-AzRead -Method GET -Url 'https://graph.microsoft.com/v1.0/subscribedSkus?$select=skuId,skuPartNumber,appliesTo,consumedUnits,prepaidUnits' -Resource 'https://graph.microsoft.com' -Area 'licenses' -Role $RoleHint.Entra
    $rows = foreach ($s in @(Get-Prop $r.Data 'value')) {
        $pn = [string](Get-Prop $s 'skuPartNumber')
        [pscustomobject][ordered]@{
            SkuPartNumber = $pn; SkuId = Get-Prop $s 'skuId'; AppliesTo = Get-Prop $s 'appliesTo'
            EnabledUnits = Get-Prop $s 'prepaidUnits.enabled'; ConsumedUnits = Get-Prop $s 'consumedUnits'
            SentinelGrantEligible = [bool]($pn -match $GrantSkuPattern)
        }
    }
    $n = Write-InventoryCsv 'licenses.csv' $cols ($rows | Sort-Object SkuPartNumber)
    Set-Area 'licenses' $(if ($r.Ok) { 'ok' } else { 'failed' }) $n 'licenses.csv' 'Tenant licence counts (Microsoft Graph subscribedSkus). SentinelGrantEligible marks SKUs whose users get the Microsoft Sentinel data grant; see SOURCES.md. Counts only, no user names.'
}

Invoke-Area 'tenant_settings' {
    $cols = 'Setting', 'Value', 'Meaning'
    if ($SkipEntra) { [void](Write-InventoryCsv 'tenant_settings.csv' $cols @()); Set-Area 'tenant_settings' 'skipped' 0 'tenant_settings.csv' 'Turned off with -SkipEntra.'; return }
    $r = Invoke-AzRead -Method GET -Url 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy?$select=defaultUserRolePermissions' -Resource 'https://graph.microsoft.com' -Area 'tenant_settings' -Role $RoleHint.Entra
    $rows = @()
    if ($r.Ok) {
        $v = Get-Prop $r.Data 'defaultUserRolePermissions.allowedToCreateApps'
        $rows += [pscustomobject][ordered]@{ Setting = 'UsersCanRegisterApps'; Value = $v
            Meaning = $(if ($v -eq $true) { 'Any member user can create the Abstract app registration.' } else { 'Only Application Administrator, Cloud Application Administrator or Global Administrator can create the Abstract app registration.' }) }
    }
    $n = Write-InventoryCsv 'tenant_settings.csv' $cols $rows
    Set-Area 'tenant_settings' $(if ($r.Ok) { 'ok' } else { 'failed' }) $n 'tenant_settings.csv' 'Entra settings that decide who can create the Abstract app registration.'
}

Invoke-Area 'caller_permissions' {
    $l = Get-ArmList -Url "$Arm/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Authorization/permissions?api-version=$($Api.Authorization)" -Area 'caller_permissions' -Role $RoleHint.Workspace
    $acts = @($l.Items | ForEach-Object { @(Get-Prop $_ 'actions') }) | Where-Object { $_ }
    $nots = @($l.Items | ForEach-Object { @(Get-Prop $_ 'notActions') }) | Where-Object { $_ }
    $can = {
        param($op)
        $hit = @($acts | Where-Object { $op -like ($_ -replace '\*', '*') -or $_ -eq '*' }).Count -gt 0
        $blocked = @($nots | Where-Object { $op -like ($_ -replace '\*', '*') }).Count -gt 0
        $hit -and -not $blocked
    }
    $rows = @(
        [pscustomobject][ordered]@{ Check = 'CanDeployTemplates'; Value = (& $can 'Microsoft.Resources/deployments/write'); Scope = $ResourceGroup; Meaning = 'This identity can deploy template 1 into the workspace resource group.' }
        [pscustomobject][ordered]@{ Check = 'CanAssignRoles'; Value = (& $can 'Microsoft.Authorization/roleAssignments/write'); Scope = $ResourceGroup; Meaning = 'This identity can grant the Abstract app Monitoring Metrics Publisher on the DCR (template 1 does this).' }
        [pscustomobject][ordered]@{ Check = 'CanWriteDcr'; Value = (& $can 'Microsoft.Insights/dataCollectionRules/write'); Scope = $ResourceGroup; Meaning = 'This identity can create or change data collection rules.' }
    )
    $n = Write-InventoryCsv 'caller_permissions.csv' @('Check', 'Value', 'Scope', 'Meaning') $rows
    Set-Area 'caller_permissions' $l.Status $n 'caller_permissions.csv' 'What the identity that ran the kit could do on the workspace resource group (it changed nothing). Tells who can run template 1 later.'
}

Invoke-Area 'locks' {
    $rows = [System.Collections.Generic.List[object]]::new(); $st = @()
    foreach ($scope in @("/subscriptions/$SubscriptionId", "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup")) {
        $l = Get-ArmList -Url "$Arm$scope/providers/Microsoft.Authorization/locks?api-version=$($Api.Locks)" -Area 'locks' -Role $RoleHint.Workspace
        $st += $l.Status
        foreach ($x in $l.Items) { $rows.Add([pscustomobject][ordered]@{ Name = Get-Prop $x 'name'; Level = Get-Prop $x 'properties.level'; Notes = Get-Prop $x 'properties.notes'; Id = Get-Prop $x 'id' }) }
    }
    $seen = @{}; $uniq = @($rows | Where-Object { $k = [string]$_.Id; if ($seen.ContainsKey($k)) { $false } else { $seen[$k] = $true; $true } })
    $n = Write-InventoryCsv 'locks.csv' @('Name', 'Level', 'Notes', 'Id') $uniq
    Set-Area 'locks' $(if ($st -contains 'failed') { 'partial' } else { 'ok' }) $n 'locks.csv' 'Resource locks on the workspace subscription and resource group. A ReadOnly lock blocks template 1; CanNotDelete does not.'
}

Invoke-Area 'defender_plans' {
    $rows = [System.Collections.Generic.List[object]]::new(); $st = @()
    foreach ($sub in @($graphSubs | Select-Object -First 50)) {
        $l = Get-ArmList -Url "$Arm/subscriptions/$sub/providers/Microsoft.Security/pricings?api-version=$($Api.Security)" -Area 'defender_plans' -Role $RoleHint.Subs
        $st += $l.Status
        foreach ($x in $l.Items) {
            if ((Get-Prop $x 'properties.pricingTier') -ne 'Standard') { continue }
            $rows.Add([pscustomobject][ordered]@{ SubscriptionId = $sub; Plan = Get-Prop $x 'name'; PricingTier = Get-Prop $x 'properties.pricingTier'; SubPlan = Get-Prop $x 'properties.subPlan'
                Extensions = (@(Get-Prop $x 'properties.extensions') | Where-Object { (Get-Prop $_ 'isEnabled') -eq 'True' } | ForEach-Object { Get-Prop $_ 'name' }) -join ';' })
        }
    }
    $n = Write-InventoryCsv 'defender_plans.csv' @('SubscriptionId', 'Plan', 'PricingTier', 'SubPlan', 'Extensions') $rows
    Set-Area 'defender_plans' $(if ($st -notcontains 'ok' -and $st) { 'failed' } elseif ($st -contains 'failed') { 'partial' } else { 'ok' }) $n 'defender_plans.csv' 'Microsoft Defender for Cloud plans switched on, per searched subscription (first 50). VirtualMachines with SubPlan P2 brings the 500 MB per server per day data allowance.'
}

Invoke-Area 'network' {
    $q = @'
resources
| where type =~ 'microsoft.insights/privatelinkscopes'
| project id, name, subscriptionId, resourceGroup,
          ingestionAccessMode = tostring(properties.accessModeSettings.ingestionAccessMode),
          queryAccessMode = tostring(properties.accessModeSettings.queryAccessMode)
'@
    $g = Invoke-Graph -Area 'network' -Query $q -Subscriptions $graphSubs
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $g.Rows) {
        $sc = Get-ArmList -Url "$Arm$(Get-Prop $s 'id')/scopedResources?api-version=$($Api.PrivateLinkScopes)" -Area 'network' -Role $RoleHint.Graph
        $linked = @($sc.Items | ForEach-Object { Get-Prop $_ 'properties.linkedResourceId' } | Where-Object { $_ })
        $rows.Add([pscustomobject][ordered]@{ Name = Get-Prop $s 'name'; IngestionAccessMode = Get-Prop $s 'ingestionAccessMode'; QueryAccessMode = Get-Prop $s 'queryAccessMode'
            IncludesThisWorkspace = [bool](@($linked | Where-Object { $_ -ieq $WsId }).Count); ScopedResources = ($linked -join ';'); Id = Get-Prop $s 'id' })
    }
    $n = Write-InventoryCsv 'private_link_scopes.csv' @('Name', 'IngestionAccessMode', 'QueryAccessMode', 'IncludesThisWorkspace', 'ScopedResources', 'Id') $rows
    Set-Area 'network' $g.Status $n 'private_link_scopes.csv' 'Azure Monitor Private Link Scopes. If one that holds this workspace or its endpoint has ingestion access PrivateOnly, Abstract cannot reach the endpoint over the internet; plan the DCE network access first.'
}

Invoke-Area 'policy_assignments' {
    $q = @'
policyresources
| where type =~ 'microsoft.authorization/policyassignments'
| project id, name, displayName = tostring(properties.displayName), scope = tostring(properties.scope),
          definitionId = tostring(properties.policyDefinitionId), enforcementMode = tostring(properties.enforcementMode),
          parameters = tostring(properties.parameters)
'@
    # The default scope (AtScopeAndBelow) misses assignments made at a management group or the tenant root.
    $g = Invoke-Graph -Area 'policy_assignments' -Query $q -Subscriptions $graphSubs -ScopeFilter 'AtScopeAboveAndBelow'
    $mine = @($g.Rows | Where-Object { $sc = [string](Get-Prop $_ 'scope'); $sc -eq '' -or "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup".ToLowerInvariant().StartsWith($sc.ToLowerInvariant()) -or $sc -like '/providers/Microsoft.Management/managementGroups/*' })
    $defCache = @{}
    $blockerWords = '(?i)allowed locations|not allowed resource types|allowed resource types|require a tag|requires? .*tag|inherit a tag|public network access|private link|deny'
    $rows = foreach ($a in $mine) {
        $defId = [string](Get-Prop $a 'definitionId')
        $kind = $(if ($defId -match '/policySetDefinitions/') { 'Initiative' } else { 'Policy' })
        $defName = ''; $effect = ''
        if ($kind -eq 'Policy' -and $defId) {
            if (-not $defCache.ContainsKey($defId)) { $defCache[$defId] = (Get-ArmObject -Url "$Arm$($defId)?api-version=$($Api.Policy)" -Area 'policy_assignments' -Role $RoleHint.Subs).Item }
            $d = $defCache[$defId]
            $defName = Get-Prop $d 'properties.displayName'
            $effect = [string](Get-Prop $d 'properties.policyRule.then.effect')
            if ($effect -match '\[parameters\(''(\w+)''\)\]') {
                $pname = $Matches[1]
                $assigned = ConvertFrom-JsonSafe ([string](Get-Prop $a 'parameters'))
                $effect = [string]$(if (Get-Prop $assigned "$pname.value") { Get-Prop $assigned "$pname.value" } else { Get-Prop $d "properties.parameters.$pname.defaultValue" })
            }
        }
        $label = "$(Get-Prop $a 'displayName') $defName"
        [pscustomobject][ordered]@{
            DisplayName = Get-Prop $a 'displayName'; Kind = $kind; DefinitionName = $defName; Effect = $effect; EnforcementMode = Get-Prop $a 'enforcementMode'
            Scope = Get-Prop $a 'scope'; MayBlockDeploy = [bool]((Get-Prop $a 'enforcementMode') -ne 'DoNotEnforce' -and ($effect -match '(?i)^deny$' -or ($effect -match '(?i)^(modify|deployifnotexists)$' -and $label -match '(?i)public network access|private link') -or ($kind -eq 'Initiative' -and $label -match $blockerWords) -or ($effect -eq '' -and $label -match $blockerWords)))
            Parameters = Get-Prop $a 'parameters'; Id = Get-Prop $a 'id'
        }
    }
    $n = Write-InventoryCsv 'policy_assignments.csv' @('DisplayName', 'Kind', 'DefinitionName', 'Effect', 'EnforcementMode', 'Scope', 'MayBlockDeploy', 'Parameters', 'Id') $rows
    Set-Area 'policy_assignments' $g.Status $n 'policy_assignments.csv' 'Azure Policy assignments that apply to the workspace resource group. MayBlockDeploy flags Deny effects, Modify policies that turn off public network access (they can break ingestion after onboarding), and initiatives whose names suggest location, tag, resource-type or network restrictions; check those before deploying template 1.'
}

Invoke-Area 'key_vaults' {
    $q = @'
resources
| where type =~ 'microsoft.keyvault/vaults'
| project id, name, subscriptionId, resourceGroup, location,
          rbacAuthorization = tostring(properties.enableRbacAuthorization), publicNetworkAccess = tostring(properties.publicNetworkAccess),
          softDelete = tostring(properties.enableSoftDelete), purgeProtection = tostring(properties.enablePurgeProtection)
'@
    $g = Invoke-Graph -Area 'key_vaults' -Query $q -Subscriptions $graphSubs
    $rows = foreach ($x in $g.Rows) { [pscustomobject][ordered]@{ Name = Get-Prop $x 'name'; ResourceGroup = Get-Prop $x 'resourceGroup'; SubscriptionId = Get-Prop $x 'subscriptionId'; Location = Get-Prop $x 'location'
        RbacAuthorization = Get-Prop $x 'rbacAuthorization'; PublicNetworkAccess = Get-Prop $x 'publicNetworkAccess'; PurgeProtection = Get-Prop $x 'purgeProtection'; Id = Get-Prop $x 'id' } }
    $n = Write-InventoryCsv 'key_vaults.csv' @('Name', 'ResourceGroup', 'SubscriptionId', 'Location', 'RbacAuthorization', 'PublicNetworkAccess', 'PurgeProtection', 'Id') $rows
    Set-Area 'key_vaults' $g.Status $n 'key_vaults.csv' 'Key vaults the Abstract app secret could be stored in (names and settings only; no secrets are read).'
}

Invoke-Area 'benefits_used' {
    $q = Invoke-LaQuery -Area 'benefits_used' -Kql (Expand-Kql $Kql.BenefitsUsed) -TimespanDays ($Days + 1)
    $n = Write-InventoryCsv 'benefits_used.csv' @('BenefitType', 'BenefitGB', 'DaysWithBenefit', 'LastUtc') $q.Rows
    Set-Area 'benefits_used' $q.Status $n 'benefits_used.csv' 'Data ingestion benefits applied (Microsoft 365 E5 data grant, Defender for Servers), from the Operation table. Usage and _IsBillable do not show them; subtract these from billable volume.'
}

Invoke-Area 'soc_recommendations' {
    # SOC optimization. Read-only GET; the API also has PATCH and triggerEvaluation, which the kit never calls.
    $l = Get-ArmList -Url "$SiPath/recommendations?api-version=$($Api.SecurityInsightsPreview)" -Area 'soc_recommendations' -Role $RoleHint.Sentinel
    $rows = foreach ($x in $l.Items) {
        $p = Get-Prop $x 'properties'
        $sug = @(Get-Prop $p 'suggestions')
        [pscustomobject][ordered]@{
            RecommendationTypeId = Get-Prop $p 'recommendationTypeId'; State = Get-Prop $p 'state'; Title = Get-Prop $p 'title'
            TableName = Get-Prop $p 'additionalProperties.TableName'; DataSource = Get-Prop $p 'additionalProperties.DataSource'
            UseCaseName = Get-Prop $p 'additionalProperties.UseCaseName'; ScenarioType = Get-Prop $p 'additionalProperties.ScenarioType'
            SuggestionTypeIds = (@($sug | ForEach-Object { Get-Prop $_ 'suggestionTypeId' } | Where-Object { $_ }) -join ';')
            AdditionalProperties = Format-Cell (Get-Prop $p 'additionalProperties')
            LastEvaluatedTimeUtc = Get-Prop $p 'lastEvaluatedTimeUtc'; Id = Get-Prop $x 'id'
        }
    }
    $cols = 'RecommendationTypeId', 'State', 'Title', 'TableName', 'DataSource', 'UseCaseName', 'ScenarioType', 'SuggestionTypeIds', 'AdditionalProperties', 'LastEvaluatedTimeUtc', 'Id'
    $n = Write-InventoryCsv 'soc_recommendations.csv' $cols ($rows | Sort-Object RecommendationTypeId, TableName)
    Set-Area 'soc_recommendations' $l.Status $n 'soc_recommendations.csv' 'Microsoft SOC optimization recommendations (preview API). Precision_DataValue rows name tables Microsoft found unused or little used in the last 30 days.'
}

Invoke-Area 'summary_rules' {
    $l = Get-ArmList -Url "$Arm$WsPath/summaryLogs?api-version=$($Api.OperationalInsights)" -Area 'summary_rules' -Role $RoleHint.Workspace
    $script:summaryRuleItems = @($l.Items)
    $rows = foreach ($x in $l.Items) {
        [pscustomobject][ordered]@{
            Name = Get-Prop $x 'name'; IsActive = Get-Prop $x 'properties.isActive'; StatusCode = Get-Prop $x 'properties.statusCode'
            RuleType = Get-Prop $x 'properties.ruleType'; DestinationTable = Get-Prop $x 'properties.ruleDefinition.destinationTable'
            BinSizeMinutes = Get-Prop $x 'properties.ruleDefinition.binSize'; BinDelayMinutes = Get-Prop $x 'properties.ruleDefinition.binDelay'
            Query = $(if ($SkipContentQueryText) { '' } else { [string](Get-Prop $x 'properties.ruleDefinition.query') }); Id = Get-Prop $x 'id'
        }
    }
    $n = Write-InventoryCsv 'summary_rules.csv' @('Name', 'IsActive', 'StatusCode', 'RuleType', 'DestinationTable', 'BinSizeMinutes', 'BinDelayMinutes', 'Query', 'Id') $rows
    Set-Area 'summary_rules' $l.Status $n 'summary_rules.csv' 'Summary rules: scheduled queries that aggregate a table (often Basic or Auxiliary) into another table.'
}

$script:workbookItems = @()
Invoke-Area 'workbooks' {
    # Sentinel workbooks in the workspace's subscription whose source is this workspace. canFetchContent=true returns
    # serializedData; without it the list holds summaries only. Query text is never written out, only what it names.
    $l = Get-ArmList -Url "$Arm/subscriptions/$SubscriptionId/providers/Microsoft.Insights/workbooks?category=sentinel&canFetchContent=true&api-version=$($Api.Workbooks)" -Area 'workbooks' -Role $RoleHint.Sentinel
    $mine = @($l.Items | Where-Object { ([string](Get-Prop $_ 'properties.sourceId')).ToLowerInvariant() -eq $WsId.ToLowerInvariant() })
    $rows = foreach ($x in $mine) {
        $queries = [System.Collections.Generic.List[string]]::new()
        $data = ConvertFrom-JsonSafe ([string](Get-Prop $x 'properties.serializedData'))
        $stack = [System.Collections.Generic.Stack[object]]::new(); if ($null -ne $data) { $stack.Push($data) }
        while ($stack.Count -gt 0) {
            $o = $stack.Pop()
            if ($o -is [System.Management.Automation.PSCustomObject]) {
                foreach ($pp in $o.PSObject.Properties) {
                    if ($pp.Name -eq 'query' -and $pp.Value -is [string]) { $queries.Add($pp.Value) } elseif ($null -ne $pp.Value) { $stack.Push($pp.Value) }
                }
            } elseif ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) { foreach ($i in $o) { if ($null -ne $i) { $stack.Push($i) } } }
        }
        $script:workbookItems += [pscustomobject]@{ Name = Get-Prop $x 'properties.displayName'; Id = Get-Prop $x 'name'; Queries = @($queries) }
        [pscustomobject][ordered]@{
            DisplayName = Get-Prop $x 'properties.displayName'; Kind = Get-Prop $x 'kind'; QueryCount = $queries.Count
            TimeModified = Get-Prop $x 'properties.timeModified'; Version = Get-Prop $x 'properties.version'; Id = Get-Prop $x 'id'
        }
    }
    $n = Write-InventoryCsv 'workbooks.csv' @('DisplayName', 'Kind', 'QueryCount', 'TimeModified', 'Version', 'Id') $rows
    Set-Area 'workbooks' $l.Status $n 'workbooks.csv' ("Saved Sentinel workbooks in subscription $SubscriptionId whose source is this workspace ({0} of {1} listed). Workbooks saved in other subscriptions are not read." -f $mine.Count, $l.Items.Count)
}

Invoke-Area 'content_table_map' {
    $tableSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($t in $script:tableNames) { if ($t) { [void]$tableSet.Add($t) } }
    $funcSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($f in $script:functionItems) { $a = [string](Get-Prop $f 'properties.functionAlias'); if ($a) { [void]$funcSet.Add($a) } }
    $map = [System.Collections.Generic.List[object]]::new()
    $add = {
        param($ctype, $cname, $enabled, $query, $cid)
        if (-not $query) { return }
        $refs = Get-ContentReferences $query $tableSet $funcSet
        foreach ($k in $refs.Hits.Keys) {
            $parts = $k.Split('|', 2)
            $map.Add([pscustomobject][ordered]@{ ContentType = $ctype; ContentName = $cname; Enabled = $enabled; ReferenceType = $parts[0]; Reference = $parts[1]; MatchType = $refs.Hits[$k]; ContentId = $cid })
        }
        foreach ($w in $refs.Watchlists) { $map.Add([pscustomobject][ordered]@{ ContentType = $ctype; ContentName = $cname; Enabled = $enabled; ReferenceType = 'watchlist'; Reference = $w; MatchType = 'watchlist-alias'; ContentId = $cid }) }
    }
    foreach ($x in $script:ruleItems) { & $add 'AnalyticsRule' (Get-Prop $x 'properties.displayName') (Get-Prop $x 'properties.enabled') ([string](Get-Prop $x 'properties.query')) (Get-Prop $x 'name') }
    foreach ($x in $script:functionItems) {
        $alias = [string](Get-Prop $x 'properties.functionAlias')
        $cat = [string](Get-Prop $x 'properties.category')
        $ctype = $(if ($alias) { 'Function' } elseif ($cat.Trim() -match '(?i)^hunting quer') { 'HuntingQuery' } else { 'SavedSearch' })
        $cname = $(if ($alias) { $alias } else { Get-Prop $x 'properties.displayName' })
        & $add $ctype $cname '' ([string](Get-Prop $x 'properties.query')) (Get-Prop $x 'name')
    }
    foreach ($x in $script:summaryRuleItems) { & $add 'SummaryRule' (Get-Prop $x 'name') (Get-Prop $x 'properties.isActive') ([string](Get-Prop $x 'properties.ruleDefinition.query')) (Get-Prop $x 'name') }
    foreach ($w in $script:workbookItems) { foreach ($q in $w.Queries) { & $add 'Workbook' $w.Name '' $q $w.Id } }
    # A workbook repeats the same table in many queries: keep one row per content item and reference.
    $seenRef = @{}
    $map = [System.Collections.Generic.List[object]]@($map | Where-Object { $k = '{0}|{1}|{2}|{3}|{4}' -f $_.ContentType, $_.ContentId, $_.ReferenceType, $_.Reference, $_.MatchType; if ($seenRef.ContainsKey($k)) { $false } else { $seenRef[$k] = $true; $true } })
    $n = Write-InventoryCsv 'content_table_map.csv' @('ContentType', 'ContentName', 'Enabled', 'ReferenceType', 'Reference', 'MatchType', 'ContentId') $map
    $st = $(if (@('analytic_rules', 'workspace_functions', 'summary_rules', 'workbooks') | Where-Object { $script:Areas[$_].status -ne 'ok' }) { 'partial' } else { 'ok' })
    Set-Area 'content_table_map' $st $n 'content_table_map.csv' 'Tables, workspace functions and watchlists named by analytics rules, functions, hunting queries, summary rules and workbooks. Follow ReferenceType=function rows through the function''s own rows to reach its tables. Heuristic, not a KQL parse.'
}

Invoke-Area 'sentinel_settings' {
    # settings answers only preview api-versions (2025-09-01 is rejected with NoRegisteredProviderFound, measured 2026-11-02).
    $l = Get-ArmList -Url "$SiPath/settings?api-version=$($Api.SecurityInsightsPreview)" -Area 'sentinel_settings' -Role $RoleHint.Sentinel
    $rows = foreach ($x in $l.Items) {
        [pscustomobject][ordered]@{
            Name = Get-Prop $x 'name'; Kind = Get-Prop $x 'kind'; IsEnabled = Get-Prop $x 'properties.isEnabled'
            DataSources = Format-Cell (Get-Prop $x 'properties.dataSources'); EntityProviders = Format-Cell (Get-Prop $x 'properties.entityProviders')
            Id = Get-Prop $x 'id'
        }
    }
    $n = Write-InventoryCsv 'sentinel_settings.csv' @('Name', 'Kind', 'IsEnabled', 'DataSources', 'EntityProviders', 'Id') $rows
    Set-Area 'sentinel_settings' $l.Status $n 'sentinel_settings.csv' 'Ueba DataSources are the tables UEBA reads; those tables must stay in the workspace while UEBA is on.'
}

Invoke-Area 'data_exports' {
    $l = Get-ArmList -Url "$Arm$WsPath/dataExports?api-version=$($Api.OperationalInsights)" -Area 'data_exports' -Role $RoleHint.Workspace
    $rows = foreach ($x in $l.Items) {
        [pscustomobject][ordered]@{
            Name = Get-Prop $x 'name'; Enabled = Get-Prop $x 'properties.enable'; TableNames = Format-Cell (Get-Prop $x 'properties.tableNames')
            DestinationType = Get-Prop $x 'properties.destination.type'; DestinationResourceId = Get-Prop $x 'properties.destination.resourceId'
            EventHubName = Get-Prop $x 'properties.destination.metaData.eventHubName'
            CreatedDate = Get-Prop $x 'properties.createdDate'; LastModifiedDate = Get-Prop $x 'properties.lastModifiedDate'; Id = Get-Prop $x 'id'
        }
    }
    $n = Write-InventoryCsv 'data_exports.csv' @('Name', 'Enabled', 'TableNames', 'DestinationType', 'DestinationResourceId', 'EventHubName', 'CreatedDate', 'LastModifiedDate', 'Id') $rows
    Set-Area 'data_exports' $l.Status $n 'data_exports.csv' 'Workspace data export rules: tables already copied to an Event Hub or storage account.'
}

Invoke-Area 'watchlists' {
    $l = Get-ArmList -Url "$SiPath/watchlists?api-version=$($Api.SecurityInsights)" -Area 'watchlists' -Role $RoleHint.Sentinel
    $rows = foreach ($x in $l.Items) {
        [pscustomobject][ordered]@{
            Alias = Get-Prop $x 'properties.watchlistAlias'; DisplayName = Get-Prop $x 'properties.displayName'; Provider = Get-Prop $x 'properties.provider'
            SourceType = Get-Prop $x 'properties.sourceType'; ItemsSearchKey = Get-Prop $x 'properties.itemsSearchKey'; WatchlistType = Get-Prop $x 'properties.watchlistType'
            Created = Get-Prop $x 'properties.created'; Updated = Get-Prop $x 'properties.updated'; Id = Get-Prop $x 'id'
        }
    }
    $n = Write-InventoryCsv 'watchlists.csv' @('Alias', 'DisplayName', 'Provider', 'SourceType', 'ItemsSearchKey', 'WatchlistType', 'Created', 'Updated', 'Id') $rows
    Set-Area 'watchlists' $l.Status $n 'watchlists.csv' 'Watchlist definitions only. Items and the people who created them are not read.'
}

Invoke-Area 'automation_rules' {
    $l = Get-ArmList -Url "$SiPath/automationRules?api-version=$($Api.SecurityInsights)" -Area 'automation_rules' -Role $RoleHint.Sentinel
    $rows = foreach ($x in $l.Items) {
        $acts = @(Get-Prop $x 'properties.actions')
        $playbooks = @(foreach ($a in $acts) { $id = Get-Prop $a 'actionConfiguration.logicAppResourceId'; if ($id) { $id } })
        [pscustomobject][ordered]@{
            DisplayName = Get-Prop $x 'properties.displayName'; Order = Get-Prop $x 'properties.order'; Enabled = Get-Prop $x 'properties.triggeringLogic.isEnabled'
            TriggersOn = Get-Prop $x 'properties.triggeringLogic.triggersOn'; TriggersWhen = Get-Prop $x 'properties.triggeringLogic.triggersWhen'
            ConditionCount = @(Get-Prop $x 'properties.triggeringLogic.conditions').Count
            ActionTypes = (@($acts | ForEach-Object { Get-Prop $_ 'actionType' } | Where-Object { $_ }) -join ';'); PlaybookIds = ($playbooks -join ';')
            LastModifiedTimeUtc = Get-Prop $x 'properties.lastModifiedTimeUtc'; Id = Get-Prop $x 'id'
        }
    }
    $n = Write-InventoryCsv 'automation_rules.csv' @('DisplayName', 'Order', 'Enabled', 'TriggersOn', 'TriggersWhen', 'ConditionCount', 'ActionTypes', 'PlaybookIds', 'LastModifiedTimeUtc', 'Id') $rows
    Set-Area 'automation_rules' $l.Status $n 'automation_rules.csv' 'Automation rules and the playbooks they run.'
}

# ---------------------------------------------------------------------------------------------
# 10e. Kit 1.3: what the earlier reads missed. Sentinel auditing, DCR error logging, the dedicated cluster,
#      workspace transformations and split tables, Sentinel scoping, Azure Lighthouse, workspace manager and
#      Standard Logic Apps. Each file carries a State column, and a read that returns nothing writes one row that
#      says why (none / not enabled / not readable), so an empty file never stands in for "none".
# ---------------------------------------------------------------------------------------------
Invoke-Area 'sentinel_audit' {
    $cols = 'State', 'OperationName', 'SentinelResourceType', 'Status', 'Events', 'Resources', 'FirstEventUtc', 'LastEventUtc', 'AuditSetting', 'Note'
    # Auditing is a diagnostic setting on Microsoft Sentinel's SentinelHealth settings resource (the list is empty when it is off,
    # measured 2026-11-27). The SentinelAudit table can exist with no rows, so the setting is what tells "off" from "quiet".
    $ds = Get-ArmList -Url "$SiPath/settings/SentinelHealth/providers/Microsoft.Insights/diagnosticSettings?api-version=$($Api.DiagnosticSettings)" -Area 'sentinel_audit (setting)' -Role $RoleHint.Sentinel
    $route = Get-DiagRoute $ds.Items @('Analytics')
    if ($ds.Status -ne 'ok') { $setting = "not readable ($($ds.Class))" }
    elseif ($route.ToThisWorkspace) { $setting = 'on, to this workspace: ' + ($route.Names -join ';') }
    elseif ($route.Names.Count -gt 0) { $setting = 'on, to another destination only: ' + ($route.Elsewhere -join ';') }
    elseif (@($ds.Items).Count -gt 0) { $setting = 'a diagnostic setting exists, but the Analytics category is off' }
    else { $setting = 'off: no diagnostic setting on Microsoft Sentinel' }
    $q = Invoke-LaQuery -Area 'sentinel_audit' -Kql (Expand-Kql $Kql.SentinelAudit) -TimespanDays 8
    $rows = @(foreach ($x in $q.Rows) {
        [pscustomobject][ordered]@{ State = 'found'; OperationName = $x.OperationName; SentinelResourceType = $x.SentinelResourceType; Status = $x.Status
            Events = $x.Events; Resources = $x.Resources; FirstEventUtc = $x.FirstEventUtc; LastEventUtc = $x.LastEventUtc; AuditSetting = $setting; Note = '' }
    })
    $real = $rows.Count
    if ($real -eq 0) {
        $absent = ($q.Status -eq 'table-absent')
        if ($q.Status -in @('failed', 'skipped')) { $state = 'not readable'; $note = "SentinelAudit could not be queried ($($q.Class)); see read_errors.csv." }
        elseif ($ds.Status -eq 'ok' -and -not $route.ToThisWorkspace) {
            $state = 'not enabled'
            $note = 'Auditing is off for this workspace: no diagnostic setting on Microsoft Sentinel sends the Analytics category (or allLogs) here, ' + $(if ($absent) { 'and the SentinelAudit table does not exist.' } else { 'and the SentinelAudit table holds no row from the last 7 days.' })
        }
        elseif ($ds.Status -eq 'ok') { $state = 'none'; $note = 'Auditing is on and nothing was audited in the last 7 days. Microsoft audits analytics rules only' + $(if ($absent) { '; the table is created at the first audited change.' } else { '.' }) }
        else { $state = $(if ($absent) { 'not enabled' } else { 'none' }); $note = 'No SentinelAudit row in the last 7 days' + $(if ($absent) { ' (the table does not exist)' } else { '' }) + '; whether auditing is on could not be read.' }
        $r = New-StateRow $cols $state $note
        $r.AuditSetting = $setting
        $rows = @($r)
    }
    [void](Write-InventoryCsv 'sentinel_audit.csv' $cols $rows)
    $st = $q.Status
    if ($st -eq 'ok' -and $ds.Status -ne 'ok') { $st = 'partial' }
    Set-Area 'sentinel_audit' $st $real 'sentinel_audit.csv' ("Audited changes in the last 7 days by operation, resource type and status. Auditing setting: $setting. State: {0}." -f $rows[0].State)
}

Invoke-Area 'dcr_log_errors' {
    $cols = 'State', 'DcrName', 'InputStreamId', 'OperationName', 'Errors', 'FirstErrorUtc', 'LastErrorUtc', 'DcrVisible', 'DcrResourceId', 'Note'
    $q = Invoke-LaQuery -Area 'dcr_log_errors' -Kql (Expand-Kql $Kql.DcrLogErrors) -TimespanDays 8
    $script:dcrErrorRows = @($q.Rows); $script:dcrErrorStatus = $q.Status
    $rows = @(foreach ($x in $q.Rows) {
        $id = [string]$x.DcrResourceId
        [pscustomobject][ordered]@{ State = 'found'; DcrName = $id.Split('/')[-1]; InputStreamId = $x.InputStreamId; OperationName = $x.OperationName; Errors = $x.Errors
            FirstErrorUtc = $x.FirstErrorUtc; LastErrorUtc = $x.LastErrorUtc; DcrVisible = $script:dcrById.ContainsKey($id); DcrResourceId = $id; Note = '' }
    })
    $real = $rows.Count
    if ($real -eq 0) {
        if ($q.Status -eq 'table-absent') { $rows = @(New-StateRow $cols 'not enabled' 'The DCRLogErrors table does not exist in this workspace: no data collection rule has sent error logs here. dcr_error_logging.csv shows each rule''s setting.') }
        elseif ($q.Status -in @('failed', 'skipped')) { $rows = @(New-StateRow $cols 'not readable' "DCRLogErrors could not be queried ($($q.Class)); see read_errors.csv.") }
        else { $rows = @(New-StateRow $cols 'none' 'No data collection rule error was logged in this workspace in the last 7 days. Only rules whose diagnostic setting sends Log Errors here are covered: see dcr_error_logging.csv.') }
    }
    [void](Write-InventoryCsv 'dcr_log_errors.csv' $cols $rows)
    Set-Area 'dcr_log_errors' $q.Status $real 'dcr_log_errors.csv' ("DCRLogErrors in the last 7 days by rule, input stream and operation (Ingestion or Transformation); messages are not written. State: {0}." -f $rows[0].State)
}

Invoke-Area 'dcr_error_logging' {
    $cols = 'State', 'DcrName', 'DcrKind', 'SendsDataToThisWorkspace', 'ErrorLogsToThisWorkspace', 'ErrorLogsElsewhere', 'DiagnosticSettings', 'ErrorsLast7Days', 'LastErrorUtc', 'SubscriptionId', 'ResourceGroup', 'DcrId', 'Note'
    $wsLower = $WsId.ToLowerInvariant()
    $errBy = @{}
    foreach ($e in $script:dcrErrorRows) {
        $k = [string]$e.DcrResourceId
        if (-not $errBy.ContainsKey($k)) { $errBy[$k] = @{ n = [int64]0; last = '' } }
        $errBy[$k]['n'] += [int64]$e.Errors
        if ([string]$e.LastErrorUtc -gt [string]$errBy[$k]['last']) { $errBy[$k]['last'] = [string]$e.LastErrorUtc }
    }
    $errorsKnown = ($script:dcrErrorStatus -in @('ok', 'partial', 'table-absent'))
    $sendsHere = { param($d) [bool](@(@(Get-Prop $d 'properties.destinations.logAnalytics') | Where-Object { $null -ne $_ -and ([string](Get-Prop $_ 'workspaceResourceId')).ToLowerInvariant() -eq $wsLower }).Count) }
    # Rules that send to this workspace first, so a cap never drops the ones that matter most.
    $dcrs = @($script:dcrById.Values | Sort-Object @{ Expression = { -not (& $sendsHere $_) } }, @{ Expression = { [string](Get-Prop $_ 'name') } })
    $cap = 500; $i = 0; $st = @(); $notChecked = 0
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $dcrs) {
        $i++
        $id = [string](Get-Prop $d 'id'); $k = $id.ToLowerInvariant()
        $row = [ordered]@{ State = ''; DcrName = Get-Prop $d 'name'; DcrKind = Get-Prop $d 'kind'; SendsDataToThisWorkspace = (& $sendsHere $d)
            ErrorLogsToThisWorkspace = $null; ErrorLogsElsewhere = ''; DiagnosticSettings = ''
            ErrorsLast7Days = $(if ($errBy.ContainsKey($k)) { $errBy[$k]['n'] } else { $null })
            LastErrorUtc = $(if ($errBy.ContainsKey($k)) { $errBy[$k]['last'] } else { '' })
            SubscriptionId = Get-Prop $d 'subscriptionId'; ResourceGroup = Get-Prop $d 'resourceGroup'; DcrId = $id; Note = '' }
        if ($i -gt $cap) {
            $notChecked++
            $row['State'] = 'not checked'; $row['Note'] = "Only the first $cap rules are checked (the rules that send to this workspace come first)."
            $rows.Add([pscustomobject]$row); continue
        }
        $l = Get-ArmList -Url "$Arm$($id)/providers/Microsoft.Insights/diagnosticSettings?api-version=$($Api.DiagnosticSettings)" -Area 'dcr_error_logging' -Role $RoleHint.Graph
        $st += $l.Status
        if ($l.Status -eq 'failed') {
            $row['State'] = 'not readable'; $row['Note'] = "The rule's diagnostic settings could not be read ($($l.Class)); see read_errors.csv."
        } else {
            $route = Get-DiagRoute $l.Items @('LogErrors')
            $row['ErrorLogsToThisWorkspace'] = $route.ToThisWorkspace
            $row['ErrorLogsElsewhere'] = ($route.Elsewhere -join ';')
            $row['DiagnosticSettings'] = ($route.Names -join ';')
            if ($route.ToThisWorkspace) {
                $row['State'] = 'to this workspace'; $row['Note'] = 'Errors for this rule are written to DCRLogErrors in this workspace.'
                # A 0 is written only where it is a measurement: the errors land here and DCRLogErrors could be read.
                if ($errorsKnown -and $null -eq $row['ErrorsLast7Days']) { $row['ErrorsLast7Days'] = 0 }
            }
            elseif ($route.Names.Count -gt 0) { $row['State'] = 'elsewhere'; $row['Note'] = 'Error logs are on but go to another destination, so they never appear in this workspace.' }
            else { $row['State'] = 'not enabled'; $row['Note'] = 'No diagnostic setting sends this rule''s Log Errors anywhere: its ingestion and transformation errors are not recorded.' }
        }
        $rows.Add([pscustomobject]$row)
    }
    $real = $rows.Count
    $dst = [string]$script:Areas['dcrs'].status
    if ($real -eq 0) {
        if ($dst -ne 'ok') { $rows.Add((New-StateRow $cols 'not readable' "The data collection rule list could not be read (dcrs: $dst), so no rule's error logging was checked.")) }
        else { $rows.Add((New-StateRow $cols 'none' 'No data collection rule is visible in the searched subscriptions.')) }
    }
    $status = $(if ($real -eq 0) { $(if ($dst -eq 'ok') { 'ok' } else { 'failed' }) } elseif ($st -notcontains 'ok' -and $st -notcontains 'partial') { 'failed' } elseif ($st -contains 'failed' -or $st -contains 'partial' -or $dst -ne 'ok') { 'partial' } else { 'ok' })
    [void](Write-InventoryCsv 'dcr_error_logging.csv' $cols $rows)
    $toHere = @($rows | Where-Object { $_.State -eq 'to this workspace' }).Count
    Set-Area 'dcr_error_logging' $status $real 'dcr_error_logging.csv' ("Error-log diagnostic setting (category LogErrors, or allLogs) of every data collection rule listed: {0} of {1} send error logs to this workspace; {2} not checked (cap {3}). ErrorsLast7Days counts DCRLogErrors rows in this workspace; it is blank where the rule's errors are not sent here, so a blank is unknown, not 0." -f $toHere, $real, $notChecked, $cap)
}

Invoke-Area 'dedicated_clusters' {
    $cols = 'State', 'ClusterName', 'LinkedToThisWorkspace', 'Source', 'SkuName', 'CommitmentGBPerDay', 'BillingType', 'CustomerManagedKey', 'AvailabilityZones', 'AssociatedWorkspaceCount', 'AssociatedWorkspaces', 'ProvisioningState', 'Location', 'SubscriptionId', 'ResourceGroup', 'ClusterId', 'Note'
    $link = [string](Get-Prop $ws 'properties.features.clusterResourceId')
    $q = @'
resources
| where type =~ 'microsoft.operationalinsights/clusters'
| project id, name, subscriptionId, resourceGroup, location,
          skuName = tostring(sku.name), capacity = tostring(sku.capacity),
          billingType = tostring(properties.billingType),
          customerManagedKey = isnotempty(tostring(properties.keyVaultProperties.keyVaultUri)),
          availabilityZones = tostring(properties.isAvailabilityZonesEnabled),
          associatedWorkspaces = properties.associatedWorkspaces,
          provisioningState = tostring(properties.provisioningState)
'@
    $g = Invoke-Graph -Area 'dedicated_clusters' -Query $q -Subscriptions $graphSubs
    $found = [ordered]@{}
    foreach ($c in $g.Rows) {
        $found[([string](Get-Prop $c 'id')).ToLowerInvariant()] = @{ Id = Get-Prop $c 'id'; Name = Get-Prop $c 'name'; Location = Get-Prop $c 'location'; Sku = Get-Prop $c 'skuName'
            Capacity = Get-Prop $c 'capacity'; Billing = Get-Prop $c 'billingType'; Cmk = Get-Prop $c 'customerManagedKey'; Az = Get-Prop $c 'availabilityZones'
            Assoc = @(Get-Prop $c 'associatedWorkspaces'); Prov = Get-Prop $c 'provisioningState'; Source = 'Resource Graph'; State = 'found'; Note = '' }
    }
    $armStatus = 'ok'
    if ($link) {
        $k = $link.ToLowerInvariant()
        $r = Get-ArmObject -Url "$Arm$($link)?api-version=$($Api.Clusters)" -Area 'dedicated_clusters' -Role $RoleHint.Workspace
        if ($r.Status -eq 'ok') {
            $x = $r.Item
            $found[$k] = @{ Id = Get-Prop $x 'id'; Name = Get-Prop $x 'name'; Location = Get-Prop $x 'location'; Sku = Get-Prop $x 'sku.name'; Capacity = Get-Prop $x 'sku.capacity'
                Billing = Get-Prop $x 'properties.billingType'; Cmk = [bool](Get-Prop $x 'properties.keyVaultProperties.keyVaultUri'); Az = Get-Prop $x 'properties.isAvailabilityZonesEnabled'
                Assoc = @(Get-Prop $x 'properties.associatedWorkspaces'); Prov = Get-Prop $x 'properties.provisioningState'
                Source = $(if ($found.Contains($k)) { 'workspace link; Resource Graph' } else { 'workspace link' }); State = 'found'; Note = '' }
        } else {
            $armStatus = 'failed'
            if ($found.Contains($k)) { $found[$k]['Source'] = 'workspace link; Resource Graph'; $found[$k]['Note'] = "Values from Resource Graph: the cluster GET failed ($($r.Class))." }
            else {
                $found[$k] = @{ Id = $link; Name = $link.Split('/')[-1]; Assoc = @(); Source = 'workspace link'; State = 'not readable'
                    Note = "The workspace is linked to this cluster (features.clusterResourceId), but the cluster could not be read ($($r.Class)); see read_errors.csv." }
            }
        }
    }
    $wsLower = $WsId.ToLowerInvariant()
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $found.Values) {
        $assoc = @($e['Assoc'] | Where-Object { $null -ne $_ })
        $assocIds = @($assoc | ForEach-Object { ([string](Get-Prop $_ 'resourceId')).ToLowerInvariant() })
        $cid = [string]$e['Id']; $parts = $cid.Split('/')
        $rows.Add([pscustomobject][ordered]@{
            State = $e['State']; ClusterName = $e['Name']
            LinkedToThisWorkspace = [bool](($link -and $link.ToLowerInvariant() -eq $cid.ToLowerInvariant()) -or ($assocIds -contains $wsLower))
            Source = $e['Source']; SkuName = $e['Sku']; CommitmentGBPerDay = $e['Capacity']; BillingType = $e['Billing']; CustomerManagedKey = $e['Cmk']
            AvailabilityZones = $e['Az']; AssociatedWorkspaceCount = $(if ($e['State'] -eq 'found') { $assoc.Count } else { $null })
            AssociatedWorkspaces = (@($assoc | ForEach-Object { $n = Get-Prop $_ 'workspaceName'; if ($n) { $n } else { Get-Prop $_ 'resourceId' } }) -join ';')
            ProvisioningState = $e['Prov']; Location = $e['Location']
            SubscriptionId = $(if ($parts.Count -ge 3) { $parts[2] } else { '' }); ResourceGroup = $(if ($parts.Count -ge 5) { $parts[4] } else { '' })
            ClusterId = $cid; Note = $e['Note']
        })
    }
    $real = @($rows | Where-Object { $_.State -eq 'found' }).Count
    if ($rows.Count -eq 0) {
        if ($g.Status -eq 'failed') { $rows.Add((New-StateRow $cols 'not readable' "Resource Graph could not be read ($($g.Class)) and the workspace names no cluster, so whether a cluster exists is unknown.")) }
        elseif ($script:wsStatus -ne 'ok') { $rows.Add((New-StateRow $cols 'not readable' 'The workspace could not be read, so its cluster link is unknown. No cluster is visible in Resource Graph in the searched subscriptions.')) }
        else { $rows.Add((New-StateRow $cols 'none' 'This workspace is not linked to a dedicated cluster (features.clusterResourceId is empty), and no cluster is visible in the searched subscriptions.')) }
    }
    $sts = @($g.Status)
    if ($link) { $sts += $armStatus }
    $status = $(if ($sts -notcontains 'ok' -and $sts -notcontains 'partial') { 'failed' } elseif ($sts -contains 'failed' -or $sts -contains 'partial') { 'partial' } else { 'ok' })
    [void](Write-InventoryCsv 'dedicated_clusters.csv' $cols $rows)
    Set-Area 'dedicated_clusters' $status $real 'dedicated_clusters.csv' ("Log Analytics dedicated clusters: the one this workspace links to ({0}) read by GET, and every cluster Resource Graph shows. CommitmentGBPerDay is sku.capacity; CustomerManagedKey is whether keyVaultProperties are set (the key itself is not written). {1}" -f $(if ($link) { $link.Split('/')[-1] } else { 'none' }), $g.Note)
}

Invoke-Area 'workspace_transforms' {
    $cols = 'State', 'DcrName', 'TableName', 'InputStream', 'OutputStream', 'HasTransform', 'TransformKql', 'DestinationIsThisWorkspace', 'IsWorkspaceDefaultDcr', 'Location', 'DcrId', 'Note'
    $q = @'
resources
| where type =~ 'microsoft.insights/datacollectionrules' and kind =~ 'WorkspaceTransforms'
| project id, name, subscriptionId, resourceGroup, location, kind, properties
'@
    $g = Invoke-Graph -Area 'workspace_transforms' -Query $q -Subscriptions $graphSubs
    $wsLower = $WsId.ToLowerInvariant()
    $defaultId = [string](Get-Prop $ws 'properties.defaultDataCollectionRuleResourceId')
    $rows = [System.Collections.Generic.List[object]]::new()
    $other = 0; $defaultSeen = $false
    foreach ($d in $g.Rows) {
        if ([string](Get-Prop $d 'kind') -ne 'WorkspaceTransforms') { continue }   # the query filters on kind already; this keeps the file right if it did not
        $id = [string](Get-Prop $d 'id')
        $p = Get-Prop $d 'properties'
        $dests = @(@(Get-Prop $p 'destinations.logAnalytics') | Where-Object { $null -ne $_ } | ForEach-Object { ([string](Get-Prop $_ 'workspaceResourceId')).ToLowerInvariant() })
        $toHere = ($dests -contains $wsLower)
        $isDefault = [bool]($defaultId -and $id.ToLowerInvariant() -eq $defaultId.ToLowerInvariant())
        if ($isDefault) { $defaultSeen = $true }
        if (-not $toHere -and -not $isDefault) { $other++; continue }
        $n = 0
        foreach ($f in @(Get-Prop $p 'dataFlows')) {
            if ($null -eq $f) { continue }
            $out = [string](Get-Prop $f 'outputStream'); $tk = [string](Get-Prop $f 'transformKql')
            foreach ($s in @(Get-Prop $f 'streams')) {
                if ($null -eq $s) { continue }
                $n++
                $rows.Add([pscustomobject][ordered]@{ State = 'found'; DcrName = Get-Prop $d 'name'; TableName = (Get-TableFromStream $(if ($out) { $out } else { [string]$s }))
                    InputStream = $s; OutputStream = $out; HasTransform = [bool]($tk -and $tk.Trim() -ne 'source'); TransformKql = $tk
                    DestinationIsThisWorkspace = $toHere; IsWorkspaceDefaultDcr = $isDefault; Location = Get-Prop $d 'location'; DcrId = $id; Note = '' })
            }
        }
        if ($n -eq 0) {
            $r = New-StateRow $cols 'found' 'This workspace transformation DCR has no dataflows.'
            $r.DcrName = Get-Prop $d 'name'; $r.DestinationIsThisWorkspace = $toHere; $r.IsWorkspaceDefaultDcr = $isDefault; $r.DcrId = $id
            $rows.Add($r)
        }
    }
    $real = $rows.Count
    $status = $g.Status
    if ($defaultId -and -not $defaultSeen) {
        $r = New-StateRow $cols 'not readable' 'The workspace names this DCR as its workspace transformation DCR (defaultDataCollectionRuleResourceId), but Resource Graph did not return it: it is in a subscription that was not searched, or this identity cannot read it.'
        $r.DcrId = $defaultId; $r.IsWorkspaceDefaultDcr = $true
        $rows.Add($r)
        if ($status -eq 'ok') { $status = 'partial' }
    }
    if ($rows.Count -eq 0) {
        if ($g.Status -eq 'failed') { $rows.Add((New-StateRow $cols 'not readable' "Resource Graph could not be read ($($g.Class)); see read_errors.csv.")) }
        else { $rows.Add((New-StateRow $cols 'none' ("No workspace transformation DCR targets this workspace, and the workspace names none (defaultDataCollectionRuleResourceId is empty). {0} visible for other workspaces." -f $other))) }
    }
    [void](Write-InventoryCsv 'workspace_transforms.csv' $cols $rows)
    Set-Area 'workspace_transforms' $status $real 'workspace_transforms.csv' ("Workspace transformation DCRs (kind WorkspaceTransforms) whose destination is this workspace or that the workspace names as its default, one row per table they transform; {0} more target other workspaces. $($g.Note)" -f $other)
}

Invoke-Area 'split_tables' {
    $cols = 'State', 'TableName', 'SourceTable', 'SourceTableListed', 'Plan', 'HasDataInWindow', 'BillableGB', 'LastUsageRecordUtc', 'Note'
    $listed = @{}
    foreach ($t in $script:tableRows) { $listed[[string]$t.TableName] = $true }
    $rows = @(foreach ($t in $script:tableRows) {
        $n = [string]$t.TableName
        if ($n -notlike '*_SPLT') { continue }
        $src = $n.Substring(0, $n.Length - 5)
        [pscustomobject][ordered]@{ State = 'found'; TableName = $n; SourceTable = $src; SourceTableListed = $listed.ContainsKey($src); Plan = $t.Plan
            HasDataInWindow = $t.HasDataInWindow; BillableGB = $t.BillableGB; LastUsageRecordUtc = $t.LastUsageRecordUtc; Note = '' }
    })
    $real = $rows.Count
    $lst = [string]$script:tablesListStatus
    if ($real -eq 0) {
        if ($lst -ne 'ok') { $rows = @(New-StateRow $cols 'not readable' "The table list could not be read completely (Tables API: $lst), so a split table may be missing from this file.") }
        else { $rows = @(New-StateRow $cols 'none' 'No table name ends in _SPLT: no Microsoft Sentinel split rule has created a data lake table in this workspace.') }
    }
    [void](Write-InventoryCsv 'split_tables.csv' $cols $rows)
    Set-Area 'split_tables' $(if ($lst -eq 'ok') { 'ok' } elseif ($real -gt 0) { 'partial' } else { 'failed' }) $real 'split_tables.csv' 'Tables whose name ends in _SPLT: the data lake half of a Microsoft Sentinel split rule. Rules and queries that name the original table do not see these rows.'
}

Invoke-Area 'sentinel_scope_tables' {
    $cols = 'State', 'TableName', 'Plan', 'TableSubType', 'HasDataInWindow', 'ColumnType', 'ColumnSource', 'Note'
    $hasData = @{}
    foreach ($t in $script:tableRows) { $hasData[[string]$t.TableName] = [bool]$t.HasDataInWindow }
    $rows = [System.Collections.Generic.List[object]]::new()
    $fromList = 0; $fromGet = 0; $getFailed = 0; $skipped = 0; $cap = 100
    foreach ($t in $script:tableItems) {
        $name = [string](Get-Prop $t 'name')
        $schema = Get-Prop $t 'properties.schema'
        $colsIn = @(@(Get-Prop $schema 'columns') + @(Get-Prop $schema 'standardColumns') | Where-Object { $null -ne $_ })
        $src = 'Tables - List'
        if ($colsIn.Count -eq 0) {
            # The list response carries each table's columns; only a table it returned without any is read on its own.
            if (-not $hasData[$name] -or $fromGet -ge $cap) { $skipped++; continue }
            $fromGet++
            $r = Get-ArmObject -Url "$Arm$WsPath/tables/$($name)?api-version=$($Api.OperationalInsights)" -Area 'sentinel_scope_tables' -Role $RoleHint.Workspace
            if ($r.Status -ne 'ok') { $getFailed++; continue }
            $schema = Get-Prop $r.Item 'properties.schema'
            $colsIn = @(@(Get-Prop $schema 'columns') + @(Get-Prop $schema 'standardColumns') | Where-Object { $null -ne $_ })
            $src = 'Tables - Get'
        } else { $fromList++ }
        $hit = @($colsIn | Where-Object { [string](Get-Prop $_ 'name') -eq 'SentinelScope_CF' })
        if ($hit.Count -gt 0) {
            $rows.Add([pscustomobject][ordered]@{ State = 'found'; TableName = $name; Plan = Get-Prop $t 'properties.plan'; TableSubType = Get-Prop $schema 'tableSubType'
                HasDataInWindow = [bool]$hasData[$name]; ColumnType = Get-Prop $hit[0] 'type'; ColumnSource = $src; Note = '' })
        }
    }
    $real = $rows.Count
    $lst = [string]$script:tablesListStatus
    $how = "Checked {0} tables from the Tables list response (it carries each table's columns), {1} with a per-table GET ({2} failed); {3} returned without columns and without data in the window were not checked." -f $fromList, $fromGet, $getFailed, $skipped
    if ($real -eq 0) {
        if ($lst -ne 'ok' -and $fromList -eq 0) { $rows.Add((New-StateRow $cols 'not readable' "The table list could not be read (Tables API: $lst), so no table schema was checked.")) }
        else { $rows.Add((New-StateRow $cols 'none' "No table has a SentinelScope_CF column, so no table is set up for Microsoft Sentinel scoping (row-level access in the Defender portal). $how")) }
    }
    [void](Write-InventoryCsv 'sentinel_scope_tables.csv' $cols $rows)
    $status = $(if ($lst -eq 'failed' -and $fromList -eq 0) { 'failed' } elseif ($lst -ne 'ok' -or $getFailed -gt 0) { 'partial' } else { 'ok' })
    Set-Area 'sentinel_scope_tables' $status $real 'sentinel_scope_tables.csv' "Tables whose schema has the SentinelScope_CF column that Microsoft Sentinel scoping tags rows with. $how"
}

Invoke-Area 'lighthouse' {
    $cols = 'State', 'SubscriptionId', 'ManagedByTenantId', 'ManagedByTenantName', 'OfferName', 'Roles', 'EligibleRoles', 'ProvisioningState', 'AssignmentId', 'Note'
    $rows = [System.Collections.Generic.List[object]]::new(); $st = @(); $real = 0
    $roleNames = @{}
    $roleName = {
        param($sub, $guid)
        $k = ([string]$guid).ToLowerInvariant()
        if (-not $k) { return '' }
        if (-not $roleNames.ContainsKey($k)) {
            $r = Get-ArmObject -Url "$Arm/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions/$($k)?api-version=$($Api.Authorization)" -Area 'lighthouse (role names)' -Role $RoleHint.Subs
            $roleNames[$k] = $(if ($r.Status -eq 'ok' -and (Get-Prop $r.Item 'properties.roleName')) { [string](Get-Prop $r.Item 'properties.roleName') } else { $k })
        }
        return $roleNames[$k]
    }
    $roleText = {
        param($sub, $auths)
        $names = @(foreach ($a in @($auths)) { if ($null -ne $a) { & $roleName $sub (Get-Prop $a 'roleDefinitionId') } })
        return (@($names | Where-Object { $_ } | Group-Object | Sort-Object Name | ForEach-Object { if ($_.Count -gt 1) { '{0} x{1}' -f $_.Name, $_.Count } else { $_.Name } }) -join '; ')
    }
    $subs = @($graphSubs | Select-Object -First 50)
    foreach ($sub in $subs) {
        $l = Get-ArmList -Url "$Arm/subscriptions/$sub/providers/Microsoft.ManagedServices/registrationAssignments?api-version=$($Api.ManagedServices)&`$expandRegistrationDefinition=true" -Area 'lighthouse' -Role $RoleHint.Subs
        $st += $l.Status
        if ($l.Status -eq 'failed') { $r = New-StateRow $cols 'not readable' "Delegations could not be listed ($($l.Class)); see read_errors.csv."; $r.SubscriptionId = $sub; $rows.Add($r); continue }
        if ($l.Items.Count -eq 0) { $r = New-StateRow $cols 'none' 'No Azure Lighthouse delegation on this subscription.'; $r.SubscriptionId = $sub; $rows.Add($r); continue }
        foreach ($a in $l.Items) {
            $d = Get-Prop $a 'properties.registrationDefinition.properties'
            $rows.Add([pscustomobject][ordered]@{
                State = 'delegated'; SubscriptionId = $sub; ManagedByTenantId = Get-Prop $d 'managedByTenantId'; ManagedByTenantName = Get-Prop $d 'managedByTenantName'
                OfferName = Get-Prop $d 'registrationDefinitionName'; Roles = (& $roleText $sub (Get-Prop $d 'authorizations')); EligibleRoles = (& $roleText $sub (Get-Prop $d 'eligibleAuthorizations'))
                ProvisioningState = Get-Prop $a 'properties.provisioningState'; AssignmentId = Get-Prop $a 'id'
                Note = $(if ($d) { '' } else { 'The registration definition was not expanded, so the managing tenant and roles are unknown.' })
            })
            $real++
        }
    }
    if ($subs.Count -eq 0) { $rows.Add((New-StateRow $cols 'not readable' 'No subscription to search.')) }
    $status = $(if ($st.Count -eq 0 -or ($st -notcontains 'ok' -and $st -notcontains 'partial')) { 'failed' } elseif ($st -contains 'failed' -or $st -contains 'partial') { 'partial' } else { 'ok' })
    [void](Write-InventoryCsv 'lighthouse.csv' $cols $rows)
    Set-Area 'lighthouse' $status $real 'lighthouse.csv' 'Azure Lighthouse delegations on each searched subscription (first 50): the managing tenant and the roles it holds (by role name where the role definition could be read). Principal names are not written. Read at subscription scope; whether delegations of a single resource group appear there could not be verified.'
}

Invoke-Area 'workspace_manager' {
    $cols = 'State', 'ConfigurationName', 'Mode', 'MemberName', 'TargetWorkspaceResourceId', 'TargetWorkspaceTenantId', 'Note'
    $portal = 'Workspace manager is an Azure portal feature in preview. For a workspace onboarded to the Microsoft Defender portal, Microsoft points to Microsoft Defender multitenant management instead.'
    $errBefore = $script:Errors.Count
    $l = Get-ArmList -Url "$SiPath/workspaceManagerConfigurations?api-version=$($Api.WorkspaceManager)" -Area 'workspace_manager' -Role $RoleHint.Sentinel
    $status = $l.Status
    if ($l.Status -eq 'failed' -and $l.Class -eq '404') {
        # Not found here means no workspace manager on this workspace, not a failed read: drop the error just recorded.
        for ($i = $script:Errors.Count - 1; $i -ge $errBefore; $i--) { if ($script:Errors[$i].Area -eq 'workspace_manager') { $script:Errors.RemoveAt($i) } }
        $status = 'ok'
    }
    $rows = [System.Collections.Generic.List[object]]::new(); $real = 0
    foreach ($c in $l.Items) {
        $rows.Add([pscustomobject][ordered]@{ State = 'configured'; ConfigurationName = Get-Prop $c 'name'; Mode = Get-Prop $c 'properties.mode'; MemberName = ''
            TargetWorkspaceResourceId = ''; TargetWorkspaceTenantId = ''; Note = $portal })
        $real++
    }
    # Members answer 400 ("not enabled") when no configuration is on, so they are read only for an enabled one.
    if (@($l.Items | Where-Object { [string](Get-Prop $_ 'properties.mode') -eq 'Enabled' }).Count -gt 0) {
        $m = Get-ArmList -Url "$SiPath/workspaceManagerMembers?api-version=$($Api.WorkspaceManager)" -Area 'workspace_manager (members)' -Role $RoleHint.Sentinel
        if ($m.Status -ne 'ok') { $status = 'partial' }
        foreach ($x in $m.Items) {
            $rows.Add([pscustomobject][ordered]@{ State = 'member'; ConfigurationName = ''; Mode = ''; MemberName = Get-Prop $x 'name'
                TargetWorkspaceResourceId = Get-Prop $x 'properties.targetWorkspaceResourceId'; TargetWorkspaceTenantId = Get-Prop $x 'properties.targetWorkspaceTenantId'; Note = '' })
            $real++
        }
    }
    if ($real -eq 0) {
        if ($status -eq 'failed') { $rows.Add((New-StateRow $cols 'not readable' "Workspace manager could not be read ($($l.Class)); see read_errors.csv. $portal")) }
        else { $rows.Add((New-StateRow $cols 'none' "No workspace manager configuration on this workspace: it is not a workspace manager parent. Whether another workspace manages this one is not visible from here. $portal")) }
    }
    [void](Write-InventoryCsv 'workspace_manager.csv' $cols $rows)
    Set-Area 'workspace_manager' $status $real 'workspace_manager.csv' "Workspace manager configured on this workspace, and its member workspaces. $portal"
}

Invoke-Area 'logic_apps_standard' {
    $cols = 'State', 'Name', 'Kind', 'AppState', 'SubscriptionId', 'ResourceGroup', 'Location', 'Id', 'Note'
    $q = @'
resources
| where type =~ 'microsoft.web/sites' and kind contains 'workflowapp'
| project id, name, kind, state = tostring(properties.state), subscriptionId, resourceGroup, location
'@
    $g = Invoke-Graph -Area 'logic_apps_standard' -Query $q -Subscriptions $graphSubs
    $rows = @(foreach ($x in $g.Rows) {
        [pscustomobject][ordered]@{ State = 'found'; Name = Get-Prop $x 'name'; Kind = Get-Prop $x 'kind'; AppState = Get-Prop $x 'state'; SubscriptionId = Get-Prop $x 'subscriptionId'
            ResourceGroup = Get-Prop $x 'resourceGroup'; Location = Get-Prop $x 'location'; Id = Get-Prop $x 'id'; Note = '' }
    })
    $real = $rows.Count
    if ($real -eq 0) {
        if ($g.Status -eq 'failed') { $rows = @(New-StateRow $cols 'not readable' "Resource Graph could not be read ($($g.Class)); see read_errors.csv.") }
        else { $rows = @(New-StateRow $cols 'none' 'No Standard (single-tenant) Logic App in the searched subscriptions.') }
    }
    [void](Write-InventoryCsv 'logic_apps_standard.csv' $cols $rows)
    Set-Area 'logic_apps_standard' $g.Status $real 'logic_apps_standard.csv' "Standard (single-tenant) Logic Apps in the searched subscriptions, beside the Consumption playbooks in playbooks.csv. Every Standard app is listed: their workflows and triggers are not read, so this does not say which ones Microsoft Sentinel runs. $($g.Note)"
}

# ---------------------------------------------------------------------------------------------
# 10c. What is inside the biggest tables (Analytics plan only: those queries are not charged by data scanned)
# ---------------------------------------------------------------------------------------------
# Two grouping columns per table, each checked against the table's Learn reference page (SOURCES.md).
$ProfileDims = [ordered]@{
    SecurityEvent                    = @('EventID', 'Activity')
    AzureDiagnostics                 = @('ResourceProvider', 'Category')
    AzureActivity                    = @('CategoryValue', 'OperationNameValue')
    SigninLogs                       = @('AppDisplayName', 'ResultType')
    AADNonInteractiveUserSignInLogs  = @('AppDisplayName', 'ResourceDisplayName')
    AADServicePrincipalSignInLogs    = @('ServicePrincipalName', 'ResourceDisplayName')
    AuditLogs                        = @('Category', 'OperationName')
    OfficeActivity                   = @('OfficeWorkload', 'Operation')
    AWSCloudTrail                    = @('EventSource', 'EventName')
    Event                            = @('Source', 'EventID')
    W3CIISLog                        = @('sSiteName', 'csMethod')
    StorageBlobLogs                  = @('AccountName', 'OperationName')
    DeviceEvents                     = @('ActionType', 'InitiatingProcessFileName')
    DeviceNetworkEvents              = @('ActionType', 'InitiatingProcessFileName')
    DeviceProcessEvents              = @('ActionType', 'FileName')
    DeviceFileEvents                 = @('ActionType', 'InitiatingProcessFileName')
    DeviceRegistryEvents             = @('ActionType', 'InitiatingProcessFileName')
    Perf                             = @('ObjectName', 'CounterName')
}
Invoke-Area 'table_profile' {
    $cols = 'TableName', 'Dimension1', 'Value1', 'Dimension2', 'Value2', 'Events', 'BillableGB', 'TotalGB', 'SharePct', 'WindowDays'
    if ($ProfileTopTables -le 0) {
        [void](Write-InventoryCsv 'table_profile.csv' $cols @())
        Set-Area 'table_profile' 'skipped' 0 'table_profile.csv' 'Turned off with -ProfileTopTables 0.'
        return
    }
    # Unknown plan = unknown cost: never profile a table whose plan did not come back from the Tables API.
    # CommonSecurityLog and Syslog are broken down by sender above; every other Analytics table uses its two named columns,
    # or the standard _ResourceId and _SubscriptionId columns when it has none, read with column_ifexists because not every
    # table has them (IdentityInfo has no _ResourceId: 400 SEM0100 on 2026-11-27, kit 1.3.0).
    $billableAnalytics = @($script:tableRows | Where-Object { $_.Plan -eq 'Analytics' -and [double]$_.BillableGB -gt 0 -and $_.TableName -notin @('CommonSecurityLog', 'Syslog') })
    $cands = @($billableAnalytics | Sort-Object @{ Expression = { [double]$_.BillableGB }; Descending = $true } | Select-Object -First $ProfileTopTables)
    $all = [System.Collections.Generic.List[object]]::new()
    $states = @()
    foreach ($t in $cands) {
        $name = [string]$t.TableName
        $d = $(if ($ProfileDims.Contains($name)) { $ProfileDims[$name] } else { @('_ResourceId', '_SubscriptionId') })
        $kql = @"
let base = $name
| where TimeGenerated between (startofday(ago($ProfileDays`d)) .. startofday(now()))
| summarize Events = count(), BillableGB = sumif(_BilledSize, tostring(_IsBillable) =~ "true") / 1e9, TotalGB = sum(_BilledSize) / 1e9
            by Value1 = tostring(column_ifexists('$($d[0])', '')), Value2 = tostring(column_ifexists('$($d[1])', ''));
let total = toscalar(base | summarize sum(TotalGB));
base
| top 50 by TotalGB desc
| extend SharePct = round(100.0 * TotalGB / total, 2)
"@
        $q = Invoke-LaQuery -Area "table_profile:$name" -Kql $kql -TimespanDays ($ProfileDays + 1)
        $states += $q.Status
        foreach ($r in $q.Rows) {
            $all.Add([pscustomobject][ordered]@{ TableName = $name; Dimension1 = $d[0]; Value1 = $r.Value1; Dimension2 = $d[1]; Value2 = $r.Value2; Events = $r.Events
                BillableGB = $r.BillableGB; TotalGB = $r.TotalGB; SharePct = $r.SharePct; WindowDays = $ProfileDays })
        }
    }
    $n = Write-InventoryCsv 'table_profile.csv' $cols $all
    $st = $(if ($cands.Count -eq 0) { 'ok' } elseif ($states -notcontains 'ok' -and $states -notcontains 'partial') { 'failed' } elseif ($states | Where-Object { $_ -ne 'ok' }) { 'partial' } else { 'ok' })
    $billableAll = @($script:tableRows | Where-Object { [double]$_.BillableGB -gt 0 }).Count
    Set-Area 'table_profile' $st $n 'table_profile.csv' ("Profiled {0} of {1} billable table(s) over {2} day(s): {3}. CommonSecurityLog and Syslog are broken down by sender instead. Basic, Auxiliary and unknown-plan tables are never profiled (those queries are charged)." -f $cands.Count, $billableAll, $ProfileDays, (($cands | ForEach-Object { $_.TableName }) -join ', '))
}

# ---------------------------------------------------------------------------------------------
# 11. workspace.csv (one row), read_errors.csv, summary.json, zip
# ---------------------------------------------------------------------------------------------
Invoke-Area 'workspace_settings' {
    $sol = $script:solutionsByWs[$WsId.ToLowerInvariant()]
    $p = Get-Prop $ws 'properties'
    $row = [pscustomobject][ordered]@{
        SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; WorkspaceName = $WorkspaceName; WorkspaceResourceId = $WsId
        WorkspaceCustomerId = $script:WorkspaceCustomerId; Location = Get-Prop $ws 'location'
        LogAnalyticsSku = Get-Prop $p 'sku.name'; LogAnalyticsCapacityReservationLevelGB = Get-Prop $p 'sku.capacityReservationLevel'; LastSkuUpdate = Get-Prop $p 'sku.lastSkuUpdate'
        SentinelSolutionSku = Get-Prop $sol 'solutionSkuName'; SentinelSolutionCapacityReservationLevelGB = Get-Prop $sol 'solutionCapacityReservationLevel'
        RetentionInDays = Get-Prop $p 'retentionInDays'; DailyQuotaGb = Get-Prop $p 'workspaceCapping.dailyQuotaGb'
        DataIngestionStatus = Get-Prop $p 'workspaceCapping.dataIngestionStatus'; QuotaNextResetTime = Get-Prop $p 'workspaceCapping.quotaNextResetTime'
        ClusterResourceId = Get-Prop $p 'features.clusterResourceId'; EnableLogAccessUsingOnlyResourcePermissions = Get-Prop $p 'features.enableLogAccessUsingOnlyResourcePermissions'
        DisableLocalAuth = Get-Prop $p 'features.disableLocalAuth'; FeaturesJson = Format-Cell (Get-Prop $p 'features')
        DefaultDataCollectionRuleResourceId = Get-Prop $p 'defaultDataCollectionRuleResourceId'
        PublicNetworkAccessForIngestion = Get-Prop $p 'publicNetworkAccessForIngestion'; PublicNetworkAccessForQuery = Get-Prop $p 'publicNetworkAccessForQuery'
        CreatedDate = Get-Prop $p 'createdDate'; ModifiedDate = Get-Prop $p 'modifiedDate'
        SentinelOnboardingStates = (@($script:onboarding | ForEach-Object { Get-Prop $_ 'name' }) -join ';')
        SentinelOnboarded = $(if ($script:onboardingStatus -eq 'ok') { [bool](@($script:onboarding).Count) } else { 'unknown' })
        SentinelDataLakeResourceIds = $(if ($script:Areas['sentinel_data_lake'].status -eq 'ok') { ($script:dataLake -join ';') } else { 'unknown' })
    }
    $cols = @($row.PSObject.Properties.Name)
    $n = Write-InventoryCsv 'workspace.csv' $cols @($row)
    Set-Area 'workspace' $(if ($script:wsStatus) { $script:wsStatus } else { 'failed' }) $n 'workspace.csv' 'LogAnalyticsSku is the Log Analytics tier. SentinelSolutionSku is read from the SecurityInsights solution resource (Unified = simplified pricing).'
}

$errCols = 'Area', 'Method', 'Url', 'FailureClass', 'Meaning', 'SuggestedRole', 'Message'
[void](Write-InventoryCsv 'read_errors.csv' $errCols $script:Errors)

$summary = [ordered]@{
    kit = 'Sentinel inventory kit'; kitVersion = $KitVersion; readOnly = $true
    generatedUtc = $started.ToString('yyyy-MM-ddTHH:mm:ssZ'); finishedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    parameters = [ordered]@{ subscriptionId = $SubscriptionId; resourceGroup = $ResourceGroup; workspaceName = $WorkspaceName; days = $Days; deviceDays = $DeviceDays; graphSubscriptionCount = $graphSubs.Count; skipRuleQueryText = [bool]$SkipRuleQueryText; skipContentQueryText = [bool]$SkipContentQueryText; profileTopTables = $ProfileTopTables; profileDays = $ProfileDays; skipEntra = [bool]$SkipEntra }
    runner = [ordered]@{ tenantId = Get-Prop $acct 'tenantId'; identityType = Get-Prop $acct 'user.type'; azureCliVersion = $azVersion; powershell = $PSVersionTable.PSVersion.ToString(); os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription }
    apiVersions = $Api; logAnalyticsQueryHost = $LaHost; azCalls = $script:Calls
    totals = $script:usageTotals
    contentTemplateKinds = $script:templateKinds
    areas = $script:Areas
    readErrorCount = $script:Errors.Count
    statusMeaning = [ordered]@{ ok = 'read completely'; partial = 'some rows read, some pages or sub-calls failed'; failed = 'could not read'; 'table-absent' = 'the table does not exist in this workspace (feature off or never ingested)'; skipped = 'prerequisite missing' }
}
[System.IO.File]::WriteAllText((Join-Path $script:OutDir 'summary.json'), ($summary | ConvertTo-Json -Depth 20), [System.Text.UTF8Encoding]::new($false))

$zip = "$($script:OutDir).zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $script:OutDir '*') -DestinationPath $zip
Remove-Item -Recurse -Force $script:TempDir -ErrorAction SilentlyContinue

Write-Host ''
Write-Host 'Done. Area status:'
foreach ($k in $script:Areas.Keys) {
    $a = $script:Areas[$k]
    Write-Host ("  {0,-28} {1,-13} rows={2,-6} {3}" -f $k, $a.status, $a.rows, $a.file)
}
if ($script:Errors.Count -gt 0) {
    Write-Host ''
    Write-Host "$($script:Errors.Count) item(s) were not read, were incomplete, or are not present in this workspace. Details in read_errors.csv:" -ForegroundColor Yellow
    foreach ($e in $script:Errors) {
        $role = $(if ($e.SuggestedRole) { " -> grant: $($e.SuggestedRole)" } else { '' })
        Write-Host ("  [{0}] {1}: {2}{3}" -f $e.FailureClass, $e.Area, $e.Meaning, $role) -ForegroundColor Yellow
    }
}
Write-Host ''
Write-Host "Send this file to Abstract: $zip"
