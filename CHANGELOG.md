# Changelog

## 2026-12-08

- Added the **Source coverage** tab to the Discovery & Assessment workbook: sources that arrive with no vendor connector, how much of each is unparsed, whether its users and hosts match your identity and asset data, hosts that send no logs, and custom tables still on the retired HTTP Data Collector API. The installer's SOC assessment runs the same queries.
- The Abstract API connector no longer deploys a Data Collection Rule and endpoint that nothing used. An earlier install keeps its own; they are harmless.
- Site: described Source coverage on the Sentinel Discovery page, listed the eight ready-made PDFs, and updated the workbook, method, installer, and fallback table text to match what is published.

## 2026-12-07

- Rebuilt the setup playbook around four methods (Deploy to Azure form, guided installer, infrastructure as code, by hand in the portal) and the Sentinel Discovery guide around two (Deploy to Azure, guided installer), with current screenshots and an **Export PDF** panel.
- Added ready-made PDFs: five for the setup playbook and three for Sentinel Discovery. `abstract-sentinel-all-methods.pdf` replaces `abstract-sentinel-playbook.pdf`.
- Updated `abstract-sentinel` to 1.1.0. The earlier solution and Discovery menu scripts now hand every option over to it.
- Added the fallback table choice (`fallbackTable`: `whenNeeded`, `always`, or `off`) to the template, the portal form, and the installer. An empty value keeps the earlier behaviour.
- Rewrote the help text of the portal form and the template parameters.
- Fixed a new install that could fail with "Subscription not found" when a deployment script signed in before its role assignment had taken effect.
- Fixed **Connect** on the Abstract API connector, which failed for most workspace names.

## 2026-12-05 (site v2)

- Fixed unfilled template link expressions in MDX pages and added a CI placeholder scan across built HTML.
- Fixed header and logo clipping across 1024, 1280, and 1440 px viewports in light and dark themes, with a Playwright CI bounding-box check and screenshot artifacts.
- Updated the README quick start and Guided installer page for `abstract-sentinel` (marked available after the next release).
- Added the Microsoft Sentinel Build your guide page with print-to-PDF support and a CI job that renders ready-made PDFs per deployment method.
- Added the Microsoft Sentinel Troubleshooting page (`DCRLogErrors`, `SentinelHealth`, HTTP 204 arrival verification, classic HTTP Data Collector tables, playbook permissions, and fallback table choices).
- Unified the destination section layout across Microsoft Sentinel, Azure Event Hubs, and planned destination pages (CrowdStrike, Palo Alto Cortex XSIAM, Splunk, Elastic, and OpenSearch).

## 2026-12-05

- Initial publish. Destination kits move here from the onboarding templates repository: Microsoft Sentinel (the solution,
  Sentinel Discovery, the destination with your own app registration, the app registration by Graph or by script, the
  content build input, every piece as its own deployment, the setup walkthrough, the Discovery guide and the guided
  installer) and Azure Event Hubs.
- Documentation site on GitHub Pages (Astro Starlight with Pagefind search), CI for links, JSON, ARM-TTK and the site build.
- Splunk, Elastic, Cortex XSIAM, OpenSearch and CrowdStrike listed as planned.
