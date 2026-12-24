// Optional automatic remediation (enableAutomaticRemediation): subscription half, which creates the
// resource group and hands over to auto-remediation-rg.bicep.
targetScope = 'subscription'

param location string
param resourceGroupName string
param systemTopicSource string
param namePrefix string

resource group 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
}

module automation 'auto-remediation-rg.bicep' = {
  name: '${namePrefix}-policy-auto-remediation'
  scope: group
  params: {
    location: location
    systemTopicSource: systemTopicSource
    namePrefix: namePrefix
  }
}

output principalId string = automation.outputs.principalId
output workflowId string = automation.outputs.workflowId
