// =============================================================================
//  The playbooks' Abstract connections, with the Abstract API key from Key Vault (main.bicep, keyVaultMode Create or
//  Existing, deployPlaybooks)
//
//  The content module creates each playbook's API connection to the Abstract Security API custom connector without a
//  key. This module sets the key on them: main.bicep passes it as a Key Vault reference (getSecret) to the secret the
//  deployment stored, the same secret the destination script reads. The value travels as a secure parameter, so it is
//  never in the deployment's inputs, outputs or history. A Logic App cannot send an Authorization header to a custom
//  connector as an operation parameter (lab evidence 215), so the key belongs to the connection.
// =============================================================================
@description('Region of the playbooks and their connections.')
param location string

@description('Names of the playbooks whose connections get the key.')
param playbooks array

@description('Name of the Abstract Security API custom connector, in this resource group.')
param connectorName string = 'Abstract-Security-API'

@secure()
@description('The Abstract API key, from Key Vault.')
param apiKey string

resource connections 'Microsoft.Web/connections@2016-06-01' = [for name in playbooks: {
  name: 'abstractsecurity-${name}'
  location: location
  properties: {
    displayName: 'abstractsecurity-${name}'
    api: {
      id: resourceId('Microsoft.Web/customApis', connectorName)
    }
    parameterValues: {
      api_key: 'Bearer ${apiKey}'
    }
  }
}]

output connections array = [for (name, i) in playbooks: connections[i].name]
