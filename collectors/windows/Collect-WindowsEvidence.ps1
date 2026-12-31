<#
.SYNOPSIS
  Collecteur de preuves Windows Server (lecture seule) pour la plateforme GRC.

.EXAMPLE
  # Dans une console PowerShell administrateur :
  .\Collect-WindowsEvidence.ps1 -OutFile .\srv-dc01.json
  # Copier ensuite le fichier dans config/evidence/ et le déclarer dans l'inventaire.

.NOTES
  Aucune modification du système. Une information impossible à lire est omise :
  le contrôle correspondant devient NOT_EVALUATED (jamais NON_COMPLIANT).
  -SkipUpdateSearch évite la recherche Windows Update (lente, nécessite le service).
#>
[CmdletBinding()]
param(
    [string]$OutFile = ".\$($env:COMPUTERNAME.ToLower()).json",
    [switch]$SkipUpdateSearch
)

$ErrorActionPreference = 'Stop'
$evidence = [ordered]@{}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "Exécution sans droits administrateur : BitLocker et la stratégie d'audit seront omis."
}

function Try-Get([scriptblock]$Block) {
    try { & $Block } catch { Write-Verbose $_; $null }
}

# --- Système ------------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
$eol = $null
switch -Regex ($os.Caption) {
    '2003|2008|2012' { $eol = $true; break }
    '2016|2019|2022|2025' { $eol = $false; break }
}
$osInfo = [ordered]@{ name = $os.Caption; build = $os.BuildNumber }
if ($null -ne $eol) { $osInfo.eol = $eol }
$evidence.hostname = $env:COMPUTERNAME
$evidence.os = $osInfo

# --- Mises à jour -------------------------------------------------------------
$updates = [ordered]@{}
$lastHotfix = Try-Get { Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1 }
if ($lastHotfix) { $updates.last_update_days = [int]((Get-Date) - $lastHotfix.InstalledOn).TotalDays }
if (-not $SkipUpdateSearch) {
    $missing = Try-Get {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
        @($result.Updates | Where-Object { $_.MsrcSeverity -eq 'Critical' }).Count
    }
    if ($null -ne $missing) { $updates.missing_critical = [int]$missing }
}
$evidence.updates = $updates

# --- Pare-feu -----------------------------------------------------------------
$profiles = Try-Get { Get-NetFirewallProfile }
if ($profiles) {
    $fw = [ordered]@{}
    foreach ($p in $profiles) { $fw[$p.Name.ToLower()] = [bool]$p.Enabled }
    $evidence.firewall = $fw
}

# --- Antimalware --------------------------------------------------------------
$mp = Try-Get { Get-MpComputerStatus }
if ($mp) {
    $evidence.defender = [ordered]@{
        enabled             = [bool]$mp.AntivirusEnabled
        realtime            = [bool]$mp.RealTimeProtectionEnabled
        signatures_age_days = [int]$mp.AntivirusSignatureAge
    }
}

# --- Protocoles ---------------------------------------------------------------
$smb = Try-Get { Get-SmbServerConfiguration }
if ($smb) { $evidence.smb1_enabled = [bool]$smb.EnableSMB1Protocol }

$rdpKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$deny = Try-Get { (Get-ItemProperty $rdpKey -Name fDenyTSConnections).fDenyTSConnections }
$nla = Try-Get { (Get-ItemProperty "$rdpKey\WinStations\RDP-Tcp" -Name UserAuthentication).UserAuthentication }
if ($null -ne $deny) {
    $rdp = [ordered]@{ enabled = ($deny -eq 0) }
    if ($null -ne $nla) { $rdp.nla_required = ($nla -eq 1) }
    $evidence.rdp = $rdp
}

# --- Chiffrement --------------------------------------------------------------
$bl = if ($isAdmin) { Try-Get { Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop 2>$null } }
if ($bl) { $evidence.bitlocker = [ordered]@{ system_drive_encrypted = ($bl.ProtectionStatus -eq 'On') } }

# --- Stratégie d'audit (sous-catégories identifiées par GUID, indépendant de la langue)
$subcategories = [ordered]@{
    logon_events       = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    account_management = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    privilege_use      = '{0CCE9228-69AE-11D9-BED3-505054503030}'
}
$audit = [ordered]@{}
foreach ($name in $subcategories.Keys) {
    if (-not $isAdmin) { break }
    $csv = auditpol /get /subcategory:$($subcategories[$name]) /r 2>$null
    $row = if ($LASTEXITCODE -eq 0 -and $csv) { $csv | ConvertFrom-Csv | Select-Object -First 1 }
    if ($row) {
        $setting = "$($row.'Inclusion Setting')".Trim()
        # "No Auditing" / "Pas d'audit" selon la langue du système.
        $audit[$name] = -not ($setting -eq '' -or $setting -match '^(No Auditing|Pas d.audit|Aucun audit)$')
    }
}
if ($audit.Count) { $evidence.audit_policy = $audit }

$evidence._meta = [ordered]@{
    collector    = 'Collect-WindowsEvidence.ps1'
    collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    as_admin     = $isAdmin
}

$evidence | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "Preuve écrite dans $OutFile"
exit 0
