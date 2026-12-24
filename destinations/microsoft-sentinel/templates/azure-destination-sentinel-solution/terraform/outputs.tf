locals {
  # The ARM template's outputs, by their own names. Unknown until the deployment has run.
  outputs = { for k, v in jsondecode(azurerm_resource_group_template_deployment.solution.output_content) : k => v.value }
}

output "workspaceName" {
  description = "Passed through from the solution deployment: workspaceName."
  value       = local.outputs["workspaceName"]
}

output "workspaceResourceId" {
  description = "Passed through from the solution deployment: workspaceResourceId."
  value       = local.outputs["workspaceResourceId"]
}

output "dataCollectionRuleImmutableId" {
  description = "Passed through from the solution deployment: dataCollectionRuleImmutableId."
  value       = local.outputs["dataCollectionRuleImmutableId"]
}

output "dataCollectionEndpointUrl" {
  description = "Passed through from the solution deployment: dataCollectionEndpointUrl."
  value       = local.outputs["dataCollectionEndpointUrl"]
}

output "logStreamName" {
  description = "Passed through from the solution deployment: logStreamName."
  value       = local.outputs["logStreamName"]
}

output "rbacAssigned" {
  description = "Passed through from the solution deployment: rbacAssigned."
  value       = local.outputs["rbacAssigned"]
}

output "dataFlowCount" {
  description = "Passed through from the solution deployment: dataFlowCount."
  value       = local.outputs["dataFlowCount"]
}

output "nativeVendorTables" {
  description = "Passed through from the solution deployment: nativeVendorTables."
  value       = local.outputs["nativeVendorTables"]
}

output "contentTemplateCount" {
  description = "Passed through from the solution deployment: contentTemplateCount."
  value       = local.outputs["contentTemplateCount"]
}

output "abstractDestination" {
  description = "Four of the values Abstract's Azure Sentinel Destination needs: tenant ID, Data Collection Endpoint, Data Collection Rule ID and Log Stream Name. The app's client ID and secret come from Entra ID."
  value       = local.outputs["abstractDestination"]
}

output "laneDataCollectionRules" {
  description = "One entry per lane family rule (laneFamilies), each with the values of the Abstract Sentinel destination it needs."
  value       = local.outputs["laneDataCollectionRules"]
}

output "abstractApiKeySecretUri" {
  description = "The Key Vault secret the playbooks read the Abstract API key from, with ?api-version, as they GET it. Not the key. Later content that calls the Abstract API can reuse it."
  value       = local.outputs["abstractApiKeySecretUri"]
}

output "abstractAppClientId" {
  description = "With appMode CreateWithScript, the client ID of the app the script registered; empty otherwise."
  value       = local.outputs["abstractAppClientId"]
}

output "abstractAppPrincipalId" {
  description = "The service principal every Monitoring Metrics Publisher grant went to: principalId, or the created app's."
  value       = local.outputs["abstractAppPrincipalId"]
}

output "abstractClientSecretUri" {
  description = "With appMode CreateWithScript, the Key Vault secret holding the app's client secret. The URI, never the value."
  value       = local.outputs["abstractClientSecretUri"]
}

output "contentHubSolutions" {
  description = "With installContentHubSolutions, each Content hub solution installed or left alone."
  value       = local.outputs["contentHubSolutions"]
}

output "contentHubSkippedLanes" {
  description = "With installContentHubSolutions, the selected vendor lanes with no recorded Content hub solution."
  value       = local.outputs["contentHubSkippedLanes"]
}

output "abstractDestinations" {
  description = "With createAbstractDestination, each Abstract destination created or updated, with its configuration ID. No secrets."
  value       = local.outputs["abstractDestinations"]
}

output "abstractCommands" {
  description = "The get-abstract-settings.sh and connect-abstract.sh commands for this deployment."
  value       = local.outputs["abstractCommands"]
}

output "checkForUpdates" {
  description = "The template's release label and the branch abstract-sentinel follows, the abstract-sentinel command that lists updates, where its one-line install is when it is not installed (the Sentinel guide), and why changes after the initial deployment go through abstract-sentinel."
  value       = local.outputs["checkForUpdates"]
}
