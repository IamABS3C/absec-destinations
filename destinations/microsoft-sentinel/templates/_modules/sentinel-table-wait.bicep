// =============================================================================
//  Wait until a new workspace's Microsoft tables accept a Data Collection Rule (_modules/sentinel-table-wait.sh)
//
//  Used between Microsoft Sentinel's onboarding and the Data Collection Rules, only when the workspace is created in
//  the same deployment and a rule writes to a Microsoft-* stream. Without it the first deployment fails with
//  InvalidOutputTable and succeeds on a retry (lab evidence 213).
//
//  The script runs as a user-assigned identity made here with Monitoring Contributor on this resource group, which is
//  what creating and deleting the throwaway rule needs. The identity and its role are kept for the next deployment;
//  the script resource and its container are removed by Azure (cleanupPreference, retentionInterval).
// =============================================================================
@description('Region of the workspace.')
param location string

param tags object = {}

@description('Name of the workspace, in this resource group.')
param workspaceName string

@description('Microsoft-* output streams the Data Collection Rules of this deployment write to.')
param streams array

@description('Unique per workspace and resource group, so scripts for two workspaces never share a name.')
param seed string

@description('Give up after this many minutes.')
@minValue(5)
@maxValue(25)
param maxMinutes int = 20

param azCliVersion string = '2.75.0'

var monitoringContributorRoleId = '749f88d5-cbae-40b8-bcfc-e573ddc772fa'

resource workspace 'Microsoft.OperationalInsights/workspaces@2026-03-01' existing = {
  name: workspaceName
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'abstract-table-wait-${uniqueString(resourceGroup().id, workspaceName)}'
  location: location
  tags: tags
}

resource monitoringContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, identity.id, monitoringContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringContributorRoleId)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    description: 'Abstract Sentinel: create and delete a temporary rule that checks the new workspace\'s tables are ready'
  }
}

resource wait 'Microsoft.Resources/deploymentScripts@2023-08-01' = {
  name: 'abstract-table-wait-${seed}'
  location: location
  tags: tags
  kind: 'AzureCLI'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    azCliVersion: azCliVersion
    retentionInterval: 'PT1H'
    cleanupPreference: 'OnSuccess'
    timeout: 'PT30M'
    environmentVariables: [
      { name: 'SUBSCRIPTION_ID', value: subscription().subscriptionId }
      { name: 'RESOURCE_GROUP', value: resourceGroup().name }
      { name: 'LOCATION', value: location }
      { name: 'WORKSPACE_ID', value: workspace.id }
      { name: 'STREAMS', value: join(streams, ' ') }
      { name: 'PROBE_NAME', value: 'abstract-tablecheck-${seed}' }
      { name: 'MAX_MINUTES', value: string(maxMinutes) }
      { name: 'ARM_ENDPOINT', value: environment().resourceManager }
    ]
    scriptContent: loadTextContent('sentinel-table-wait.sh')
  }
  dependsOn: [
    monitoringContributor
  ]
}

output attempts int = wait.properties.outputs.attempts
output waitedSeconds int = wait.properties.outputs.waitedSeconds
