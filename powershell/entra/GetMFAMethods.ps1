"""
=========================GETMFAMethods.ps1=========================
Created on July 14th, 2026 by PryroTech
Modified on July 14th, 2026 by PryroTech

DESCRIPTION: This code will gather all sign-ins
from your tenant and their authentication methods.
If the method involves Voice or SMS more than 3
times, it will flag the UPN of the user to indicate
they may not have strong MFA methods set.
===================================================================
"""


# Requires: Microsoft Graph PowerShell SDK
# Install-Module Microsoft.Graph -Scope CurrentUser

Import-Module Microsoft.Graph.Users
Import-Module Microsoft.Graph.Reports

# Connect to Graph with required permissions:
# AuditLog.Read.All, Directory.Read.All, UserAuthenticationMethod.Read.All
Connect-MgGraph -Scopes "AuditLog.Read.All","Directory.Read.All","UserAuthenticationMethod.Read.All"

# Define time range (last 30 days)
$startDate = (Get-Date).AddDays(-30)

Write-Host "Fetching sign-in logs since $startDate..." -ForegroundColor Cyan

# Fetch sign-in logs (all, not just MFA)
$logs = Get-MgAuditLogSignIn -Filter "createdDateTime ge $($startDate.ToString('o'))" -All

if (-not $logs) {
    Write-Host "No sign-in logs found in the last 30 days." -ForegroundColor Yellow
    return
}

# Build a list of distinct users from sign-ins
$users = $logs |
    Where-Object { $_.UserPrincipalName } |
    Group-Object UserPrincipalName |
    Select-Object -ExpandProperty Name

Write-Host "Found $($users.Count) unique users in sign-in logs." -ForegroundColor Cyan

# Helper: get SMS/Voice usage counts per user
$smsVoiceUsage = @{}

foreach ($log in $logs) {
    $upn = $log.UserPrincipalName
    if (-not $upn) { continue }

    # AuthenticationMethodsUsed can be null or empty; handle safely
    $methods = $log.AuthenticationMethodsUsed
    if (-not $methods) { continue }

    $usedSms   = $methods -contains "sms"
    $usedVoice = $methods -contains "voice"

    if ($usedSms -or $usedVoice) {
        if (-not $smsVoiceUsage.ContainsKey($upn)) {
            $smsVoiceUsage[$upn] = [PSCustomObject]@{
                SmsCount   = 0
                VoiceCount = 0
            }
        }

        if ($usedSms)   { $smsVoiceUsage[$upn].SmsCount++ }
        if ($usedVoice) { $smsVoiceUsage[$upn].VoiceCount++ }
    }
}

Write-Host "Collected SMS/Voice usage counts." -ForegroundColor Cyan

# Helper: get registered MFA methods for a user
function Get-UserMfaMethods {
    param(
        [Parameter(Mandatory)]
        [string]$UserIdOrUpn
    )

    try {
        $methods = Get-MgUserAuthenticationMethod -UserId $UserIdOrUpn -ErrorAction Stop

        if (-not $methods) {
            return @()
        }

        # Map method types to friendly names
        $friendly = @()

        foreach ($m in $methods) {
            switch ($m.'@odata.type') {
                "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod" { $friendly += "Microsoft Authenticator" }
                "#microsoft.graph.phoneAuthenticationMethod" {
                    if ($m.PhoneType -eq "mobile") {
                        $friendly += "Phone (SMS/Voice)"
                    } else {
                        $friendly += "Phone ($($m.PhoneType))"
                    }
                }
                "#microsoft.graph.fido2AuthenticationMethod" { $friendly += "FIDO2 Security Key" }
                "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod" { $friendly += "Windows Hello for Business" }
                "#microsoft.graph.softwareOathAuthenticationMethod" { $friendly += "OATH Software Token" }
                "#microsoft.graph.emailAuthenticationMethod" { $friendly += "Email" }
                default { $friendly += "Other ($($m.'@odata.type'))" }
            }
        }

        return $friendly | Sort-Object -Unique
    }
    catch {
        return @("Error fetching methods")
    }
}

Write-Host "Fetching registered MFA methods per user..." -ForegroundColor Cyan

$results = foreach ($upn in $users) {
    # Get MFA methods
    $mfaMethods = Get-UserMfaMethods -UserIdOrUpn $upn
    $methodsDisplay = if ($mfaMethods.Count -gt 0) {
        $mfaMethods -join ", "
    } else {
        "None registered"
    }

    # Get SMS/Voice usage counts
    $smsCount   = 0
    $voiceCount = 0

    if ($smsVoiceUsage.ContainsKey($upn)) {
        $smsCount   = $smsVoiceUsage[$upn].SmsCount
        $voiceCount = $smsVoiceUsage[$upn].VoiceCount
    }

    $totalSmsVoice = $smsCount + $voiceCount

    # Flag logic
    $flag = "Normal"
    if ($methodsDisplay -eq "None registered") {
        $flag = "No MFA registered"
    }
    if ($totalSmsVoice -gt 3) {
        $flag = "High SMS/Voice Usage"
    }

    [PSCustomObject]@{
        UserPrincipalName = $upn
        SmsCount          = $smsCount
        VoiceCount        = $voiceCount
        TotalSmsVoice     = $totalSmsVoice
        RegisteredMethods = $methodsDisplay
        Flag              = $flag
    }
}

Write-Host "Done. Outputting results..." -ForegroundColor Green

$results |
    Sort-Object -Property @{Expression="TotalSmsVoice";Descending=$true}, @{Expression="UserPrincipalName";Descending=$false} |
    Format-Table -AutoSize