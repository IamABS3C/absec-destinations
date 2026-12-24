// Optional automatic remediation (enableAutomaticRemediation): resource-group half.
// A Policy state system topic at the management group sends NonCompliant states for this pack's
// assignments to a Logic App, which creates one remediation task per assignment, initiative member,
// subscription and hour. Off by default: the kit's default is remediation on request.
targetScope = 'resourceGroup'

param location string
param systemTopicSource string
param namePrefix string

// A variable, so the callback URL below is built from resourceId() and not format() (ARM-TTK).
var workflowName = '${namePrefix}-policy-auto-remediation'

resource workflow 'Microsoft.Logic/workflows@2019-05-01' = {
  name: workflowName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    state: 'Enabled'
    definition: loadJsonContent('../_modules/policy-auto-remediation-workflow.json')
    // The workflow calls Resource Manager in whichever cloud it is deployed to.
    parameters: {
      armEndpoint: {
        value: environment().resourceManager
      }
    }
  }
}

resource systemTopic 'Microsoft.EventGrid/systemTopics@2022-06-15' = {
  name: '${namePrefix}-policy-states'
  location: 'global'
  properties: {
    source: systemTopicSource
    topicType: 'Microsoft.PolicyInsights.PolicyStates'
  }
}

resource subscriptionToWorkflow 'Microsoft.EventGrid/systemTopics/eventSubscriptions@2022-06-15' = {
  parent: systemTopic
  name: 'noncompliant-to-remediation'
  // The callback URL is read by name, so the dependency on the workflow is stated here.
  dependsOn: [
    workflow
  ]
  properties: {
    destination: {
      endpointType: 'WebHook'
      properties: {
        endpointUrl: listCallbackUrl(resourceId('Microsoft.Logic/workflows/triggers', workflowName, 'manual'), '2019-05-01').value
        maxEventsPerBatch: 1
      }
    }
    eventDeliverySchema: 'EventGridSchema'
    filter: {
      includedEventTypes: [
        'Microsoft.PolicyInsights.PolicyStateCreated'
        'Microsoft.PolicyInsights.PolicyStateChanged'
      ]
      advancedFilters: [
        {
          operatorType: 'StringIn'
          key: 'data.complianceState'
          values: [
            'NonCompliant'
          ]
        }
        {
          operatorType: 'StringContains'
          key: 'data.policyAssignmentId'
          values: [
            '/policyassignments/${namePrefix}-'
          ]
        }
      ]
    }
  }
}

output principalId string = workflow.identity.principalId
output workflowId string = workflow.id
