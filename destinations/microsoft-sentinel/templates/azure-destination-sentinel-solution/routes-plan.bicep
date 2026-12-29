// The routes plan: everything that depends on the route catalog, computed from the catalog it is given as parameters.
// It creates nothing. main.bicep passes the catalog in (today from its own content/ files; later from the route library,
// one file per selected route), and reads back the dataflows, tables and family rules to build. Loop counts, conditions
// and the checks that refuse a combination are all computed here, from parameters, so they hold however the catalog
// arrives. Every module that writes something depends on this one, so a refused combination fails before anything is
// created.

@description('The route catalog: one entry per dataflow a route can turn on (native-vendors.json and native-lanes.generated.json).')
param nativeCatalog array

@description('The switch routes (csl-vendors): their options that are on fold into one dataflow.')
param switchLanes object = {}

@description('Route precedence: an earlier route wins an event several routes select.')
param lanePrecedence array

@description('Content hub solutions per route (content-hub-solutions.json, lanes).')
param hubCatalog object = {}

param nativeVendors array = []
param laneFamilies array = []
param matchLaneKey bool = false
param oktaDomain string = ''
param enableAsim bool = false
param asimSchemas array = []
param lakeTableName string = ''
param lakeCategories array = []
param fallbackTable string = ''
param excludeAsimFromAbstractTable bool = false
param excludeNativeVendorsFromAsim bool = true
param deployDataPlane bool = true
// Where events no vendor route takes go (main.bicep unroutedEvents). Empty keeps the earlier behaviour: allToAbstractTable.
param unroutedEvents string = ''

// A catalog lane is turned on by its option (its nativeVendors name): one option can turn on several dataflows.
var enabledNative = flatten(map(lanePrecedence, name => !contains(switchLanes, name) ? filter(nativeCatalog, vendor => vendor.name == name && contains(nativeVendors, vendor.option)) : map(take(filter(nativeCatalog, vendor => vendor.name == name && contains(nativeVendors, vendor.option)), 1), on => union(on, {
  selectKql: replace(switchLanes[name].selectKql, switchLanes[name].token, join(map(filter(nativeCatalog, vendor => vendor.name == name && contains(nativeVendors, vendor.option)), vendor => vendor.switchKql), ' or '))
  transformKql: replace(switchLanes[name].transformKql, switchLanes[name].token, join(map(filter(nativeCatalog, vendor => vendor.name == name && contains(nativeVendors, vendor.option)), vendor => vendor.switchKql), ' or '))
}))))
// Lanes whose family is in laneFamilies run on that family's own rule; the rest stay on the main rule. With laneFamilies
// empty, mainNative is enabledNative and the main rule is exactly what it was before families existed.
var mainNative = filter(enabledNative, vendor => !contains(laneFamilies, vendor.family))
var familyNative = filter(enabledNative, vendor => contains(laneFamilies, vendor.family))
// A lane has `table` only when the table must be created (a vendor _CL table); Microsoft's own tables already exist.
var nativeTables = map(filter(mainNative, vendor => contains(vendor, 'table')), vendor => vendor.table)
// Microsoft's Okta transform takes DomainName from its poller; the okta lane's prefix sets it from oktaDomain.
// Each lane's own selection, minus every earlier enabled lane's selection: each event lands in exactly one lane table.
// The union of the lanes (nativeSelection, the fallback dataflow's _lane) is unchanged, so the fallback dataflow transform does not grow.
// With matchLaneKey, a lane takes a record whose ext.abstract_lane names it, and otherwise (no key, or a key naming no lane
// of this rule) only what its conditions select, as without the key. laneKeyIn is "the key names a lane of this rule".
var laneKey = 'tostring(ext.abstract_lane)'
var mainLaneKeyIn = '${laneKey} in (${join(map(mainNative, vendor => '\'${vendor.name}\''), ', ')})'
var laneFlows = [for (vendor, i) in mainNative: {
  transformKql: replace(matchLaneKey ? replace(vendor.transformKql, '| where ${vendor.selectKql}\n', '| where ${laneKey} == \'${vendor.name}\' or (not(${mainLaneKeyIn}) and ${i == 0 ? '(${vendor.selectKql})' : '(${vendor.selectKql}) and not(${join(map(take(mainNative, i), earlier => '(${earlier.selectKql})'), ' or ')})'})\n') : (i == 0 ? vendor.transformKql : replace(vendor.transformKql, '| where ${vendor.selectKql}\n', '| where (${vendor.selectKql}) and not(${join(map(take(mainNative, i), earlier => '(${earlier.selectKql})'), ' or ')})\n')), 'DomainName = ""', 'DomainName = "${oktaDomain}"')
  outputStream: vendor.outputStream
}]
// oktaDomain is spliced into a KQL string literal, so characters that would end or escape it are refused.
var oktaDomainUnsafe = !empty(filter(['"', '\'', '\\', ' ', '\n', '\r', '|', ';'], c => contains(oktaDomain, c)))

// Unrouted events (unroutedEvents): what no vendor route takes. networkToCommonSecurityLog sends the network and security
// events among them (ACS event.category containing network, threat, web, intrusion_detection or malware) to CommonSecurityLog, mapped from Abstract fields
// as the csl-acs-vendors routes map them, and leaves the rest to the fallback table. allToCommonSecurityLog sends them all to
// CommonSecurityLog; networkToCommonSecurityLogRestToBoth sends the network ones there and the rest to both tables;
// allToAbstractTable (and empty) adds no dataflow. Findings never go to CommonSecurityLog, nor do events older than two days,
// which the Logs Ingestion API refuses for it; they follow fallbackTable. On the main rule the dataflow is built only when no
// ASim dataflow is: each dataflow reads the input on its own, so this one would have to repeat every ASim selection,
// which is longer than Azure allows for a transformation. With ASim on, the ASim tables take what they map and the
// fallback table the rest. A family rule has no ASim dataflow, so it gets one such dataflow whenever this is on.
var unroutedMode = empty(unroutedEvents) ? 'allToAbstractTable' : unroutedEvents
var unroutedOn = unroutedMode != 'allToAbstractTable'
var unroutedCategories = [
  'network'
  'threat'
  'web'
  // Measured 2026-12-28 on a production tenant: IDS/IPS events from a firewall and EDR alerts carry intrusion_detection,
  // and secure web gateway malware events carry malware. Without them one device's events split across two tables.
  // session and authentication stay out: they are mostly database and sign-in events, not network ones.
  'intrusion_detection'
  'malware'
]
var unroutedNetworkKql = '(${join(map(unroutedCategories, c => 'tolower(tostring(event.category)) has \'${c}\''), ' or ')})'
var unroutedGuardKql = 'tolower(case(isnotempty(acs_type), acs_type, tostring([\'type\']))) != \'finding\' and case(isnotnull([\'timestamp\']), [\'timestamp\'], isnotnull(ingested_time), ingested_time, now()) > ago(2d)'
// What the CommonSecurityLog dataflow takes before the routes and the lake are taken out, and what the fallback table
// leaves to it (networkToCommonSecurityLogRestToBoth keeps a copy of the non-network events in the fallback table).
var unroutedCslKql = unroutedMode == 'networkToCommonSecurityLog' ? '${unroutedGuardKql} and ${unroutedNetworkKql}' : unroutedGuardKql
var unroutedDropKql = unroutedMode == 'allToCommonSecurityLog' ? unroutedGuardKql : '${unroutedGuardKql} and ${unroutedNetworkKql}'
var unroutedLakeKql = '(${join(map(lakeCategories, c => 'tolower(tostring(event.category)) has \'${toLower(c)}\''), ' or ')})'
var unroutedTemplate = loadTextContent('content/unrouted-commonsecuritylog.kql')
var unroutedStream = 'Microsoft-CommonSecurityLog'
var mainUnroutedOn = unroutedOn && asimFlowCount == 0
var mainUnroutedFlows = mainUnroutedOn ? [
  {
    transformKql: replace(unroutedTemplate, '__UNROUTED__', join(concat([unroutedCslKql], empty(mainSelectionAll) ? [] : ['not(${mainSelectionAll})'], lakeFlowCount == 1 ? ['not(${unroutedLakeKql})'] : []), ' and '))
    outputStream: unroutedStream
  }
] : []
var nativeFlows = concat(laneFlows, mainUnroutedFlows)

// Azure allows at most 20 dataflows per DCR: the fallback dataflow, the ASIM routes, the lake route and the vendor lanes.
var asimRouteNames = loadJsonContent('../_modules/sentinel/sentinel-asim-routes.generated.json', '$.routes[*].name')
var asimFlowCount = enableAsim ? length(filter(asimRouteNames, name => contains(asimSchemas, '*') || contains(asimSchemas, name))) : 0
var lakeFlowCount = (!empty(lakeTableName) && !empty(lakeCategories)) ? 1 : 0
// The fallback table (fallbackTable, or excludeAsimFromAbstractTable when it is empty): whenNeeded, always or off.
var effectiveFallback = empty(fallbackTable) ? (excludeAsimFromAbstractTable ? 'whenNeeded' : 'always') : fallbackTable
var fallbackFlowCount = effectiveFallback == 'off' ? 0 : 1
var dataFlowCount = fallbackFlowCount + asimFlowCount + lakeFlowCount + length(nativeFlows)
// No @allowed on nativeVendors: the portal's parameter form marks an array with allowedValues and an empty default as
// required ("default value which is not present in the list of allowed values"). Unknown names fail here instead.
var unknownVendors = filter(nativeVendors, v => !contains(map(nativeCatalog, c => c.option), v))
// What the vendor lanes take, from the catalog's selectKql: the exact selection each lane's transformKql starts with.
// With matchLaneKey, a record a lane takes by its key is excluded too: the key test, or the lanes' conditions.
var nativeSelection = (excludeNativeVendorsFromAsim && !empty(mainNative)) ? '${matchLaneKey ? '${mainLaneKeyIn} or ' : ''}${join(map(mainNative, vendor => '(${vendor.selectKql})'), ' or ')}' : ''
// Everything the main rule's vendor tables take, whatever excludeNativeVendorsFromAsim says: with fallbackTable set, a
// vendor event goes to its vendor table and not to the fallback table (whenNeeded).
var mainSelectionAll = empty(mainNative) ? '' : '${matchLaneKey ? '${mainLaneKeyIn} or ' : ''}${join(map(mainNative, vendor => '(${vendor.selectKql})'), ' or ')}'
// The checks run only where the rules are built (deployDataPlane), as they did when they lived in main.bicep.
var checkedNativeFlows = (dataFlowCount == 0 && deployDataPlane) ? fail('fallbackTable off leaves the main Data Collection Rule with no dataflow, so nothing would be stored. Choose ASIM schemas, a vendor table on the main rule or a lake table, or use whenNeeded.') : oktaDomainUnsafe ? fail('oktaDomain must be a domain name such as example.okta.com, with no quotes, spaces, backslashes, | or ;.') : !empty(unknownFamilies) ? fail('laneFamilies has unsupported values ${string(unknownFamilies)}. Supported: ${string(laneFamilyOrder)}.') : !empty(clashingVendors) ? fail('nativeVendors turns on options that cannot run together: ${string(clashingVendors)}. csl-acs and the firewall options palo-syslog, fortigate, fortigate-all, ftd, sonicwall and asa both map Cisco ASA and FortiGate, fortigate and fortigate-all overlap, meraki and meraki-asim both take Cisco Meraki, and akamai-siem and akamai-siem-native both take Akamai SIEM: keep one side of each.') : !empty(familyOnlyOff) ? fail('These nativeVendors run on their family\'s own Data Collection Rule and no other; add the family to laneFamilies: ${string(familyOnlyOff)}.') : length(unknownVendors) > 0 ? fail('nativeVendors has unsupported values ${string(unknownVendors)}. Supported: ${string(map(nativeCatalog, c => c.option))}.') : (!empty(filter(mainUnroutedFlows, flow => length(flow.transformKql) > 15360)) && deployDataPlane) ? fail('The CommonSecurityLog dataflow for unrouted events would be longer than the 15,360 characters Azure allows. Put some routes on a family rule (laneFamilies), or set unroutedEvents to allToAbstractTable.') : (dataFlowCount > 20 ? fail('The Data Collection Rule would have ${dataFlowCount} dataflows; Azure allows 20. Remove ASIM schemas or entries from nativeVendors.') : nativeFlows)

// One rule per lane family in laneFamilies that has an enabled lane, in this order. Within a family rule, each lane takes
// only what no earlier lane of that rule takes (lane-precedence.json), as on the main rule. A family rule has no
// fallback dataflow: one table per event across rules depends on Abstract sending each source to one rule only.
var laneFamilyOrder = [
  'csl'
  'syslog'
  'windows'
  'cloud'
  'endpoint'
  'saas'
  'apps'
  'identity'
  'security-tools'
]
var unknownFamilies = filter(laneFamilies, f => !contains(laneFamilyOrder, f))
// Options that refuse to run together (exclusiveWith names a lane, or another option): csl-acs and the csl-vendors
// firewall options both map Cisco ASA and FortiGate, and fortigate and fortigate-all overlap (dcr_model.clashes).
var enabledEntries = filter(nativeCatalog, vendor => contains(nativeVendors, vendor.option))
var clashingVendors = map(filter(enabledEntries, vendor => !empty(filter(enabledEntries, other => (other.name != vendor.name && contains(vendor.?exclusiveWith ?? [], other.name)) || contains(vendor.?exclusiveWith ?? [], other.option)))), vendor => vendor.option)
var familyOnlyOff = map(filter(enabledNative, vendor => (vendor.?familyOnly ?? false) && !contains(laneFamilies, vendor.family)), vendor => '${vendor.option} (family ${vendor.family})')
var familyPlan = filter(map(laneFamilyOrder, f => {
  family: f
  lanes: filter(familyNative, vendor => vendor.family == f)
}), plan => !empty(plan.lanes))
var familyLaneFlows = map(familyPlan, plan => map(range(0, length(plan.lanes)), i => {
  transformKql: replace(matchLaneKey ? replace(plan.lanes[i].transformKql, '| where ${plan.lanes[i].selectKql}\n', '| where ${laneKey} == \'${plan.lanes[i].name}\' or (not(${laneKey} in (${join(map(plan.lanes, lane => '\'${lane.name}\''), ', ')})) and ${i == 0 ? '(${plan.lanes[i].selectKql})' : '(${plan.lanes[i].selectKql}) and not(${join(map(take(plan.lanes, i), earlier => '(${earlier.selectKql})'), ' or ')})'})\n') : (i == 0 ? plan.lanes[i].transformKql : replace(plan.lanes[i].transformKql, '| where ${plan.lanes[i].selectKql}\n', '| where (${plan.lanes[i].selectKql}) and not(${join(map(take(plan.lanes, i), earlier => '(${earlier.selectKql})'), ' or ')})\n')), 'DomainName = ""', 'DomainName = "${oktaDomain}"')
  outputStream: plan.lanes[i].outputStream
}))
// The fallback table on a family rule (fallbackTable set; empty keeps the rule as it was): whenNeeded adds one dataflow for
// the events no lane of the rule takes, always one for every event, and off none. A lane that itself writes the fallback
// table (crowdstrike-fdr-other) is left out in all three: whenNeeded and always cover its events, off drops them.
var fallbackStream = 'Custom-AbstractEventLogs_CL'
var acsTransformKql = loadJsonContent('../_modules/sentinel/sentinel-destination.schema.json').transformKql
var familyFallbackFlows = map(familyPlan, plan => effectiveFallback == 'always' ? [
  {
    transformKql: acsTransformKql
    outputStream: fallbackStream
  }
] : effectiveFallback == 'whenNeeded' ? [
  {
    transformKql: 'source\n| where ${matchLaneKey ? 'not(${laneKey} in (${join(map(filter(plan.lanes, lane => lane.outputStream != fallbackStream), lane => '\'${lane.name}\''), ', ')})) and ' : ''}not(${join(map(filter(plan.lanes, lane => lane.outputStream != fallbackStream), lane => '(${lane.selectKql})'), ' or ')})${unroutedOn ? ' and not(${unroutedDropKql})' : ''}\n${substring(acsTransformKql, length('source\n'))}'
    outputStream: fallbackStream
  }
] : [])
var familyFlowsBase = empty(fallbackTable) ? familyLaneFlows : map(range(0, length(familyPlan)), k => concat(filter(familyLaneFlows[k], flow => flow.outputStream != fallbackStream), familyFallbackFlows[k]))
// The family rule's CommonSecurityLog dataflow for unrouted events: what none of the rule's route dataflows takes. With
// fallbackTable set, a route that writes the fallback table itself (crowdstrike-fdr-other) is not a dataflow, so its events
// count as unrouted.
var familyRouteLanes = map(familyPlan, plan => empty(fallbackTable) ? plan.lanes : filter(plan.lanes, lane => lane.outputStream != fallbackStream))
var familyUnroutedFlows = map(range(0, length(familyPlan)), k => unroutedOn ? [
  {
    transformKql: replace(unroutedTemplate, '__UNROUTED__', join(concat([unroutedCslKql], (matchLaneKey && !empty(familyRouteLanes[k])) ? ['not(${laneKey} in (${join(map(familyRouteLanes[k], lane => '\'${lane.name}\''), ', ')}))'] : [], empty(familyRouteLanes[k]) ? [] : ['not(${join(map(familyRouteLanes[k], lane => '(${lane.selectKql})'), ' or ')})']), ' and '))
    outputStream: unroutedStream
  }
] : [])
var familyFlows = unroutedOn ? map(range(0, length(familyPlan)), k => concat(familyFlowsBase[k], familyUnroutedFlows[k])) : familyFlowsBase
var oversizedFamilies = map(filter(range(0, length(familyPlan)), k => length(familyFlows[k]) > 20), k => '${familyPlan[k].family} (${length(familyFlows[k])})')
// Azure refuses a transformation longer than 15,360 characters; the unrouted dataflows grow with the routes they leave out.
var oversizedUnrouted = filter(flatten(familyUnroutedFlows), flow => length(flow.transformKql) > 15360)
var checkedFamilyFlows = (deployDataPlane && !empty(oversizedFamilies)) ? fail('A family rule would have more than 20 dataflows: ${string(oversizedFamilies)}.') : (deployDataPlane && !empty(oversizedUnrouted)) ? fail('A family rule\'s CommonSecurityLog dataflow for unrouted events would be longer than the 15,360 characters Azure allows. Set unroutedEvents to allToAbstractTable.') : familyFlows

// A family lane's events reach only its family rule, so the parser reads that lane's table, except when fallbackTable is
// set to always: the family rule then copies every event to AbstractEventLogs_CL too, and reading both would count it twice.
var familyCopiedToFallback = !empty(fallbackTable) && effectiveFallback == 'always'
var parserNativeVendors = union((effectiveFallback != 'always' && (excludeNativeVendorsFromAsim || !empty(fallbackTable))) ? map(mainNative, vendor => vendor.name) : [], familyCopiedToFallback ? [] : map(familyNative, vendor => vendor.name))
// The unrouted CommonSecurityLog rows are read under the name csl-unrouted, except where the same rule copies every event to
// AbstractEventLogs_CL too (fallbackTable always), as for the routes above. With networkToCommonSecurityLogRestToBoth the
// events other than network and security ones are in both tables, so the parser and the health rules see those twice.
var unroutedRead = (mainUnroutedOn && effectiveFallback != 'always') || (unroutedOn && !empty(familyPlan) && !familyCopiedToFallback)
var parserReadsAll = union(parserNativeVendors, unroutedRead ? [
  'csl-unrouted'
] : [])

// Content hub solutions for the enabled vendor lanes, from content/content-hub-solutions.json (generated by
// tools/sentinel-solution/form/build_forms.py from VENDOR_SOLUTIONS, the ids read from the Content hub catalog).
var hubLanes = filter(nativeVendors, v => contains(hubCatalog, v))
var hubContentIds = reduce(map(hubLanes, v => hubCatalog[v].contentIds), [], (acc, ids) => union(acc, ids))
var hubSkippedLanes = map(filter(hubLanes, v => !empty(hubCatalog[v].gap)), v => {
  lane: v
  reason: hubCatalog[v].gap
})

// The main rule's vendor dataflows (checked when deployDataPlane), the vendor tables it creates, and the selections the
// fallback and ASIM dataflows exclude.
output nativeFlows array = deployDataPlane ? checkedNativeFlows : nativeFlows
output nativeTables array = nativeTables
output nativeSelection string = nativeSelection
output mainSelectionAll string = mainSelectionAll
// What the main rule's fallback dataflow leaves out besides the ASim tables and the lake (the data plane's
// fallbackExcludeKql): with fallbackTable set, what the vendor tables take; with the unrouted CommonSecurityLog dataflow
// on, also what it takes.
output fallbackExclude string = mainUnroutedOn ? join(filter([
  empty(fallbackTable) ? nativeSelection : mainSelectionAll
  unroutedDropKql
], s => !empty(s)), ' or ') : (empty(fallbackTable) ? '' : mainSelectionAll)
// The family rules' streams, waited for once on a new workspace before the main rule.
output familyStreams array = map(familyNative, vendor => vendor.outputStream)
// One entry per family rule to build: its family, its dataflows (checked when deployDataPlane) and the tables it creates.
output families array = map(range(0, length(familyPlan)), k => {
  family: familyPlan[k].family
  flows: checkedFamilyFlows[k]
  tables: map(filter(familyPlan[k].lanes, vendor => contains(vendor, 'table')), vendor => vendor.table)
})
output enabledNativeNames array = map(enabledNative, vendor => vendor.name)
output parserNativeVendors array = parserReadsAll
output nativeVendorTables array = map(filter(enabledNative, vendor => contains(vendor, 'table')), vendor => vendor.table.name)
output hubContentIds array = hubContentIds
output hubSkippedLanes array = hubSkippedLanes
