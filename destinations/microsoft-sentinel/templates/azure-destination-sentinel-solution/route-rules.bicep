// The rules the routes plan asks for: one Data Collection Rule per route family (family-dcr.bicep). The number of rules
// comes from this module's parameters (the plan's outputs), never from a catalog file in main.bicep.

@description('One entry per family rule, from routes-plan.bicep: family, lanes (its routes in order, each with its selection), flows (a route, by its place in lanes, or a whole dataflow) and tables (the routes whose tables to create).')
param families array

param matchLaneKey bool = false
param oktaDomain string = ''

param deployDataPlane bool
param dataCollectionRuleName string
param location string
param tags object = {}
param dataCollectionEndpointName string
param workspaceName string
param streamColumns array
param principalId string = ''
param enableDcrErrorLogs bool = true

// Every route's transformation, the selection written in it and its table, by name (gen_route_files.py).
var textOf = loadJsonContent('content/route-texts.generated.json').texts
var laneKey = 'tostring(ext.abstract_lane)'
// The selection each route of a family runs with: its own, minus every earlier route's (lane-precedence.json), so an event
// lands in one table. With matchLaneKey, as on the main rule (routes-plan.bicep): the key decides, and the conditions decide
// for a record with no key or a key naming no route of the rule.
var conditions = [for plan in families: map(range(0, length(plan.lanes)), i => i == 0 ? plan.lanes[0].selectKql : '(${plan.lanes[i].selectKql}) and not(${join(map(take(plan.lanes, i), earlier => '(${earlier.selectKql})'), ' or ')})')]
var selections = [for (plan, k) in families: !matchLaneKey ? conditions[k] : map(range(0, length(plan.lanes)), i => '${laneKey} == \'${plan.lanes[i].name}\' or (not(${laneKey} in (${join(map(plan.lanes, lane => '\'${lane.name}\''), ', ')})) and ${i == 0 ? '(${conditions[k][0]})' : conditions[k][i]})')]

module familyDcr 'family-dcr.bicep' = [for (plan, k) in families: if (deployDataPlane) {
  name: 'abstract-sentinel-dcr-${plan.family}'
  params: {
    name: '${dataCollectionRuleName}-${plan.family}'
    location: location
    tags: tags
    family: plan.family
    mainRuleName: dataCollectionRuleName
    dataCollectionEndpointName: dataCollectionEndpointName
    workspaceName: workspaceName
    streamColumns: streamColumns
    // Microsoft's Okta transform takes DomainName from its poller; the okta route's prefix sets it from oktaDomain.
    flows: map(plan.flows, flow => contains(flow, 'lane') ? {
      transformKql: replace(replace(textOf[plan.lanes[flow.lane].name].transformKql, '| where ${textOf[plan.lanes[flow.lane].name].selectKql}\n', '| where ${selections[k][flow.lane]}\n'), 'DomainName = ""', 'DomainName = "${oktaDomain}"')
      outputStream: flow.outputStream
    } : flow)
    tables: map(plan.tables, lane => textOf[lane].table)
    principalId: principalId
    enableDcrErrorLogs: enableDcrErrorLogs
  }
}]

// One entry per family rule, in the plan's order; empty objects when the data plane is not deployed.
#disable-next-line BCP318
output rules array = [for (plan, k) in families: deployDataPlane ? {
  family: plan.family
  #disable-next-line BCP318
  dataCollectionRuleName: familyDcr[k].outputs.dataCollectionRuleName
  #disable-next-line BCP318
  dataCollectionRuleImmutableId: familyDcr[k].outputs.dataCollectionRuleImmutableId
  #disable-next-line BCP318
  logStreamName: familyDcr[k].outputs.logStreamName
  #disable-next-line BCP318
  dataFlowCount: familyDcr[k].outputs.dataFlowCount
  #disable-next-line BCP318
  outputStreams: familyDcr[k].outputs.outputStreams
} : {}]
