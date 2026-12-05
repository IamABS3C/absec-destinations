<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner/banner-dark.svg">
  <img src="assets/banner/banner-light.svg" alt="Events from cloud, identity, endpoint, network and SaaS sources flow through Abstract Security to Microsoft Sentinel and Azure Event Hubs. Splunk, Elastic, Cortex XSIAM, OpenSearch and CrowdStrike are shown as planned." width="100%">
</picture>

# Abstract Security destination kits

[![ci](https://github.com/IamABS3C/absec-destinations/actions/workflows/ci.yml/badge.svg)](https://github.com/IamABS3C/absec-destinations/actions/workflows/ci.yml)
[![pages](https://github.com/IamABS3C/absec-destinations/actions/workflows/pages.yml/badge.svg)](https://iamabs3c.github.io/absec-destinations/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-FF216B)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-iamabs3c.github.io%2Fabsec--destinations-060608)](https://iamabs3c.github.io/absec-destinations/)

Deployment templates, step-by-step guides, and guided installers that set up the receiving side of an Abstract Security destination in your own cloud. The documentation site is **[iamabs3c.github.io/absec-destinations](https://iamabs3c.github.io/absec-destinations/)**.

## Destinations

| Destination | What you deploy |
|---|---|
| <img src="shared/site-kit/icons/microsoft-sentinel.svg" width="28" height="28" alt=""><br>**[Microsoft Sentinel](destinations/microsoft-sentinel/README.md)** | One Azure deployment that prepares Microsoft Sentinel to receive Abstract data (a Data Collection Endpoint, the `AbstractEventLogs_CL` table, and a Data Collection Rule, in a new or existing workspace) and installs the Abstract content: a data connector page, the `ASim_AbstractEvent` parser, analytics rules installed disabled, hunting queries, a workbook, and playbooks. |
| Sentinel Discovery | A non-modifying inventory of one Microsoft Sentinel workspace, written to a storage account you own or saved locally. |
| <img src="shared/site-kit/icons/azure-event-hubs.svg" width="28" height="28" alt=""><br>**[Azure Event Hubs](destinations/azure-event-hubs/README.md)** | An Event Hubs namespace and one hub that Abstract delivers processed events into, with a Send SAS rule or an Azure RBAC grant. |

### Deploy to Azure

<a href="https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-destination-sentinel-solution%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-destination-sentinel-solution%2Fforms%2FcreateUiDefinition.dataplane-content.json"><img src="https://aka.ms/deploytoazurebutton" alt="Deploy Microsoft Sentinel (Azure resources + content) to Azure" height="32"></a>&nbsp; **Microsoft Sentinel (Azure resources + content)**<br>
<a href="https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-destination-sentinel-discovery%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fmicrosoft-sentinel%2Ftemplates%2Fazure-destination-sentinel-discovery%2FcreateUiDefinition.json"><img src="https://aka.ms/deploytoazurebutton" alt="Deploy Sentinel Discovery to Azure" height="32"></a>&nbsp; **Sentinel Discovery**<br>
<a href="https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fazure-event-hubs%2Ftemplates%2Fazure-destination-event-hub%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FIamABS3C%2Fabsec-destinations%2Fmain%2Fdestinations%2Fazure-event-hubs%2Ftemplates%2Fazure-destination-event-hub%2FcreateUiDefinition.json"><img src="https://aka.ms/deploytoazurebutton" alt="Deploy Azure Event Hubs to Azure" height="32"></a>&nbsp; **Azure Event Hubs**<br>

The Sentinel button opens the single-deployment solution with the **Azure resources + content** preset, the usual starting point. The other presets, and every piece of the solution as its own deployment, are on the [Deploy methods page](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/deploy/).

### Planned destinations

CrowdStrike, Palo Alto Cortex XSIAM, Splunk, Elastic, and OpenSearch are planned as destinations here. None is available yet, and there is no release date for any of them.

## Quick start: Microsoft Sentinel

1. Open **[Build your guide](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/build-guide/)** and pick one deployment method (Deploy to Azure form, `abstract-sentinel` installer, Bicep, or by hand) plus the optional sections you need, then print or save as PDF.
2. Deploy with **one Azure deployment** using the **Deploy to Azure** button above, Bicep (`main.bicep`), or the guided installer.
3. For terminal deployments, use the current guided menu scripts (available now):

   Sentinel solution in Azure Cloud Shell (Bash) or any shell with the Azure CLI signed in:

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-solution/scripts/abstract-sentinel-menu.sh && bash abstract-sentinel-menu.sh
   ```

   Sentinel solution in PowerShell 7.2 or later with the Azure CLI signed in:

   ```powershell
   Invoke-WebRequest https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-solution/scripts/abstract-sentinel-menu.ps1 -OutFile abstract-sentinel-menu.ps1; ./abstract-sentinel-menu.ps1
   ```

   Sentinel Discovery in Azure Cloud Shell (Bash) or PowerShell 7.2+:

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-discovery/scripts/abstract-discovery-menu.sh && bash abstract-discovery-menu.sh
   ```

   ```powershell
   Invoke-WebRequest https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-discovery/scripts/abstract-discovery-menu.ps1 -OutFile abstract-discovery-menu.ps1; ./abstract-discovery-menu.ps1
   ```

4. **`abstract-sentinel`** replaces both menus with one PowerShell 7 tool featuring an interactive menu, full command-line flags, Azure CLI or Az PowerShell support, and Sentinel Discovery built in.

   > **Available after the next release.** Until `destinations/microsoft-sentinel/installer/` and `destinations/microsoft-sentinel/templates/_cli/abstract-sentinel/` receive the next release, use the current menu scripts above.

   In Azure Cloud Shell (Bash) or Linux/macOS (installs PowerShell 7 for the current user if missing):

   ```bash
   curl -sL https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/_cli/abstract-sentinel/install.sh | bash
   ```

   In PowerShell 7.2 or later (Azure Cloud Shell PowerShell or local):

   ```powershell
   irm https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/_cli/abstract-sentinel/install.ps1 | iex
   ```

5. To inspect a workspace before deploying, run **[Sentinel Discovery](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/discovery/)** (via the portal button above or the Discovery menu scripts).

## Documentation

| Page | What it covers |
|---|---|
| [Overview](https://iamabs3c.github.io/absec-destinations/) | Every destination and how this repository is organised |
| [Microsoft Sentinel](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/) | Overview, deploy methods, templates, presets, pieces, and workbooks |
| [Build your guide](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/build-guide/) | Pick one method and optional sections, then save a tailored PDF |
| [Guided installer](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/installer/) | `abstract-sentinel` PowerShell 7 menu, CLI flags, and Discovery |
| [Setup walkthrough](https://iamabs3c.github.io/absec-destinations/sentinel-walkthrough/) | Every setup method step by step, with screenshots |
| [Sentinel Discovery](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/discovery/) | Non-modifying workspace inventory by form, CLI, script, or installer |
| [Sentinel Troubleshooting](https://iamabs3c.github.io/absec-destinations/microsoft-sentinel/troubleshooting/) | `DCRLogErrors`, `SentinelHealth`, HTTP 204 verification, classic tables, playbook roles, and fallback tables |
| [Azure Event Hubs](https://iamabs3c.github.io/absec-destinations/azure-event-hubs/) | The Event Hub destination template, deploy methods, and troubleshooting |
| [Planned destinations](https://iamabs3c.github.io/absec-destinations/coming-next/) | CrowdStrike, Palo Alto Cortex XSIAM, Splunk, Elastic, and OpenSearch |

## Repository layout

```
destinations/
  microsoft-sentinel/
    templates/    one folder per template (ARM, Bicep, portal forms, deploy.sh, README), plus _pieces and _modules
    guides/       the setup walkthrough, Sentinel Discovery, and two reference guides
    installer/    how to start the guided installer
  azure-event-hubs/
    templates/
  catalog.json    every template with its links and presets, generated
shared/
  brand/          the official Abstract Security logos
  site-kit/       the site theme, the banner generator, icons, and the CI checks
site/             the documentation site (Astro Starlight, Pagefind search)
```

## Where this comes from

Everything under `destinations/` and `shared/brand/` is published from the Abstract Security source repository, where the templates are generated, tested (ARM-TTK, Bicep lint, form and content tests), and scanned before they leave. Each publish is tagged `release-<UTC time>-<source commit>`, so a deployment can pin a tag. Pull requests here are for the site, this README, and the repository's own files; a change to a template is made at the source and arrives with the next publish.

## Security and support

Report a suspected vulnerability privately to **security@abstract.security** ([SECURITY.md](SECURITY.md)). For help with a deployment, email support@abstract.security or use [the contact page](https://www.abstract.security/contact-us).

## License

[Apache License 2.0](LICENSE). The Abstract Security name and logos are trademarks of Abstract Security and are not licensed under it. Microsoft, Azure, Microsoft Sentinel, and Azure Event Hubs are trademarks of Microsoft; their icons are Microsoft's Azure architecture icons.
