
#requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Audits Northstar non-human identities in Active Directory.

.DESCRIPTION
    Read-only audit of service account configuration, ownership,
    password age, logon activity, SPNs and selected privileged groups.

    This script does not modify Active Directory accounts.

.AUTHOR
    Northstar IAM Security Lab
#>

Import-Module ActiveDirectory -ErrorAction Stop

# Configuration
$SearchBase = "OU=NonHumanIdentities,DC=adlab,DC=local"
$StaleDays = 90
$PasswordReviewDays = 90

# Report directory
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ReportDirectory = Join-Path $ProjectRoot "reports"

if (-not (Test-Path $ReportDirectory)) {
    New-Item -Path $ReportDirectory -ItemType Directory -Force | Out-Null
}

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportPath = Join-Path $ReportDirectory "NHI_Audit_$Timestamp.csv"

Write-Host "Starting Northstar NHI security audit..." -ForegroundColor Cyan

# Retrieve service accounts
$Accounts = Get-ADUser `
    -SearchBase $SearchBase `
    -SearchScope Subtree `
    -Filter * `
    -Properties Enabled, PasswordLastSet, PasswordNeverExpires,
                LastLogonDate, ServicePrincipalName, info

# Selected privileged groups for review
$PrivilegedGroupPattern = "Domain Admins|Enterprise Admins|Administrators|Account Operators|Server Operators|Backup Operators"

$PrivilegedGroups = Get-ADGroup -Filter * |
    Where-Object { $_.Name -match $PrivilegedGroupPattern }

$AuditResults = foreach ($Account in $Accounts) {
    $PasswordAge = $null
    $DaysSinceLogon = $null
    $Findings = [System.Collections.Generic.List[string]]::new()

    # Ownership metadata
    $Owner = $Account.info
    $OwnerStatus = "Not documented"

    if ([string]::IsNullOrWhiteSpace($Owner)) {
        $Findings.Add("Missing documented owner")
    }
    elseif ($Owner -match "Business Owner:\s*(\S+)") {
        $OwnerSamAccountName = $Matches[1]
        $OwnerAccount = Get-ADUser -Identity $OwnerSamAccountName -Properties Enabled -ErrorAction SilentlyContinue

        if ($null -eq $OwnerAccount) {
            $OwnerStatus = "Owner account not found"
            $Findings.Add("Documented owner account not found")
        }
        elseif (-not $OwnerAccount.Enabled) {
            $OwnerStatus = "Owner account disabled"
            $Findings.Add("Documented owner account is disabled")
        }
        else {
            $OwnerStatus = "Owner account active"
        }
    }
    else {
        $OwnerStatus = "Invalid owner format"
        $Findings.Add("Owner metadata format not recognized")
    }

    # Account status
    if (-not $Account.Enabled) {
        $Findings.Add("Account disabled - review lifecycle status")
    }

    # Password configuration
    if ($Account.PasswordNeverExpires) {
        $Findings.Add("Password never expires")
    }

    if ($Account.PasswordLastSet) {
        $PasswordAge = ((Get-Date) - $Account.PasswordLastSet).Days

        if ($PasswordAge -gt $PasswordReviewDays) {
            $Findings.Add("Password age exceeds review threshold")
        }
    }
    else {
        $PasswordAge = $null
        $Findings.Add("No password set")
    }

    # Logon activity
    if ($Account.Enabled -and -not $Account.LastLogonDate) {
        $Findings.Add("No logon recorded - review usage")
    }
    elseif ($Account.LastLogonDate) {
        $DaysSinceLogon = ((Get-Date) - $Account.LastLogonDate).Days

        if ($DaysSinceLogon -gt $StaleDays) {
            $Findings.Add("Potentially stale account - no recent logon")
        }
    }
    else {
        $DaysSinceLogon = $null
    }

    # SPN inventory
    $SPNs = @($Account.ServicePrincipalName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    if ($SPNs.Count -eq 0) {
        $SPNStatus = "No SPNs configured"
    }
    else {
        $SPNStatus = "SPNs configured"
    }

    # Selected privileged group membership
    $MatchedPrivilegedGroups = foreach ($Group in $PrivilegedGroups) {
        $Members = Get-ADGroupMember -Identity $Group -Recursive -ErrorAction SilentlyContinue

        if ($Members.DistinguishedName -contains $Account.DistinguishedName) {
            $Group.Name
        }
    }

    if ($MatchedPrivilegedGroups) {
        $Findings.Add("Member of selected privileged group")
    }

    if ($Findings.Count -eq 0) {
        $Findings.Add("No configured checks flagged")
    }

    [PSCustomObject]@{
        Name                 = $Account.Name
        SamAccountName       = $Account.SamAccountName
        Enabled              = $Account.Enabled
        Owner                = $Owner
        OwnerStatus          = $OwnerStatus
        PasswordLastSet      = $Account.PasswordLastSet
        PasswordAgeDays      = $PasswordAge
        PasswordNeverExpires = $Account.PasswordNeverExpires
        LastLogonDate        = $Account.LastLogonDate
        DaysSinceLogon        = $DaysSinceLogon
        SPNStatus            = $SPNStatus
        SPNs                 = $SPNs -join "; "
        PrivilegedGroups     = $MatchedPrivilegedGroups -join "; "
        Findings             = $Findings -join "; "
    }
}

# Export CSV report
$AuditResults |
    Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8

Write-Host ""
Write-Host "Audit completed successfully." -ForegroundColor Green
Write-Host "Accounts audited: $($Accounts.Count)"
Write-Host "Report saved to: $ReportPath"
Write-Host "No Active Directory accounts were modified." -ForegroundColor Yellow
