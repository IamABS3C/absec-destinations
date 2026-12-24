// The rules the routes plan asks for: one Data Collection Rule per route family (family-dcr.bicep). The number of rules
// comes from this module's parameters (the plan's outputs), never from a catalog file in main.bicep.

@description('One entry per family rule, from routes-plan.bicep: family, flows and tables.')
param families array

param deployDataPlane bool
param dataCollectionRuleName string
param location string
param tags object = {}
param dataCollectionEndpointName string
param workspaceName string
param streamColumns array
param principalId string = ''
param enableDcrErrorLogs bool = true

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
    flows: plan.flows
    tables: plan.tables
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
