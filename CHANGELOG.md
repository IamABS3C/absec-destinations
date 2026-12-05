# Changelog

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
