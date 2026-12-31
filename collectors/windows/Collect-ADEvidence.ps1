<#
.SYNOPSIS
  Collecteur de preuves Active Directory (lecture seule) pour la plateforme GRC.

.DESCRIPTION
  Nécessite le module ActiveDirectory (RSAT) et un compte disposant des droits de
  lecture standard sur l'annuaire. Aucune modification n'est effectuée.
  Les groupes privilégiés sont identifiés par SID (indépendant de la langue).

  L'AD ne sait pas si un compte utilise la MFA : fournir -PrivilegedWithoutMfa
  à partir de la solution MFA (Entra ID, Duo...). Sans ce paramètre, le contrôle
  IAM-006 apparaîtra en NOT_EVALUATED.

.EXAMPLE
  .\Collect-ADEvidence.ps1 -OutFile .\ad-corp.json -PrivilegedWithoutMfa 0
#>
[CmdletBinding()]
param(
    [string]$OutFile = '.\ad-evidence.json',
    [int]$InactiveDays = 90,
    [Nullable[int]]$PrivilegedWithoutMfa = $null
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domain = Get-ADDomain
$sid = $domain.DomainSID.Value
$policy = Get-ADDefaultDomainPasswordPolicy

function Count-Members([string]$GroupSid) {
    try { @(Get-ADGroupMember -Identity $GroupSid -Recursive).Count } catch { $null }
}

$inactive = @(Search-ADAccount -AccountInactive -TimeSpan ([timespan]::FromDays($InactiveDays)) -UsersOnly |
    Where-Object Enabled).Count
$neverExpires = @(Get-ADUser -Filter 'Enabled -eq $true -and PasswordNeverExpires -eq $true').Count
$enabledTotal = @(Get-ADUser -Filter 'Enabled -eq $true').Count
$krbtgt = Get-ADUser -Identity "$sid-502" -Properties PasswordLastSet
$guest = Get-ADUser -Identity "$sid-501"

$accounts = [ordered]@{
    enabled_total          = $enabledTotal
    inactive_enabled_90d   = $inactive
    password_never_expires = $neverExpires
}
if ($null -ne $PrivilegedWithoutMfa) { $accounts.privileged_without_mfa = [int]$PrivilegedWithoutMfa }

$evidence = [ordered]@{
    domain          = $domain.DNSRoot
    password_policy = [ordered]@{
        min_length               = $policy.MinPasswordLength
        complexity_enabled       = [bool]$policy.ComplexityEnabled
        max_age_days             = [int]$policy.MaxPasswordAge.TotalDays
        history_count            = $policy.PasswordHistoryCount
        lockout_threshold        = $policy.LockoutThreshold
        lockout_duration_minutes = [int]$policy.LockoutDuration.TotalMinutes
    }
    privileged_groups = [ordered]@{
        domain_admins_count     = Count-Members "$sid-512"
        enterprise_admins_count = Count-Members "$sid-519"
        schema_admins_count     = Count-Members "$sid-518"
    }
    accounts                 = $accounts
    krbtgt_password_age_days = [int]((Get-Date) - $krbtgt.PasswordLastSet).TotalDays
    guest_account_enabled    = [bool]$guest.Enabled
    _meta = [ordered]@{
        collector    = 'Collect-ADEvidence.ps1'
        collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}

$evidence | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "Preuve écrite dans $OutFile"
