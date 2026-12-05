# Guided installer

abstract-sentinel is one PowerShell 7 tool for the Sentinel solution and Sentinel Discovery: a menu, or one command per choice. It asks the same questions as the portal forms and deploys the same templates. Run `abstract-sentinel help` after it starts for every command.

## Start it

Azure Cloud Shell (Bash) or any shell with the Azure CLI signed in (it installs PowerShell 7 for you when it is missing):

```bash
curl -sL https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/_cli/abstract-sentinel/install.sh | bash
```

PowerShell 7.2 or later:

```powershell
irm https://raw.githubusercontent.com/IamABS3C/absec-destinations/main/destinations/microsoft-sentinel/templates/_cli/abstract-sentinel/install.ps1 | iex
```

Files: [../templates/_cli/abstract-sentinel](../templates/_cli/abstract-sentinel). The older menu scripts in [../templates/azure-destination-sentinel-solution/scripts](../templates/azure-destination-sentinel-solution/scripts) and [../templates/azure-destination-sentinel-discovery/scripts](../templates/azure-destination-sentinel-discovery/scripts) hand every option over to it.
