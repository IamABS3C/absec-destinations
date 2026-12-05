# Azure Event Hubs

Deployment templates for sending Abstract Security events to Azure Event Hubs.
Each template folder has its own README with every parameter, permission and output.

## Templates

| Template | What it sets up |
|---|---|
| [Abstract to your Event Hub: namespace and hub](templates/azure-destination-event-hub/README.md) | Provisions the Azure side of the Abstract Azure EventHub Destination: an Event Hubs namespace and one hub that Abstract delivers processed events into, with a Send-only SAS rule or an RBAC grant. Safe Mode keeps public access on so Abstract can always reach the hub during onboarding. |

## Deploy to Azure

<a href="https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fazure-event-hubs%2Ftemplates%2Fazure-destination-event-hub%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fazure-event-hubs%2Ftemplates%2Fazure-destination-event-hub%2FcreateUiDefinition.json"><img src="https://aka.ms/deploytoazurebutton" alt="Deploy Abstract to your Event Hub: namespace and hub to Azure" height="32"></a>&nbsp; **Abstract to your Event Hub: namespace and hub**<br>
