# Guided installer

Two menu scripts, one for the Sentinel solution and one for Sentinel Discovery. They ask the same questions as the portal forms and then run the deployment with the Azure CLI. The scripts live in their template folders; this page is how to start them.

## Sentinel solution

Azure Cloud Shell (Bash) or any shell with the Azure CLI signed in:

```bash
curl -fsSLO https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-solution/scripts/abstract-sentinel-menu.sh && bash abstract-sentinel-menu.sh
```

PowerShell 7.2 or later with the Azure CLI signed in:

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-solution/scripts/abstract-sentinel-menu.ps1 -OutFile abstract-sentinel-menu.ps1; ./abstract-sentinel-menu.ps1
```

Source: [../templates/azure-destination-sentinel-solution/scripts](../templates/azure-destination-sentinel-solution/scripts)

## Sentinel Discovery

```bash
curl -fsSLO https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-discovery/scripts/abstract-discovery-menu.sh && bash abstract-discovery-menu.sh
```

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/azure-destination-sentinel-discovery/scripts/abstract-discovery-menu.ps1 -OutFile abstract-discovery-menu.ps1; ./abstract-discovery-menu.ps1
```

Source: [../templates/azure-destination-sentinel-discovery/scripts](../templates/azure-destination-sentinel-discovery/scripts)
