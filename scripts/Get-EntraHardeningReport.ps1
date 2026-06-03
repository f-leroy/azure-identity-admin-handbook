#requires -Version 7.0
#requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement

<#
.SYNOPSIS
    Audits a Microsoft Entra tenant against the hardening checklist.

.DESCRIPTION
    Read-only audit script. Verifies items 1, 2, 3, 6, 9, 10, 12 of the hardening checklist
    described in ../04-hardening-checklist.md. Returns a PSCustomObject report and a
    human-readable summary.

    Items requiring license inspection (5 = Identity Protection P2), role enumeration in
    depth (4, 11), or authentication methods policy review (7, 8) are out of scope here
    and must be verified manually per the chapter instructions.

.PARAMETER OutputPath
    Optional. If specified, the full report is exported as JSON.

.EXAMPLE
    Connect-MgGraph -Scopes "Directory.Read.All","Policy.Read.All"
    .\Get-EntraHardeningReport.ps1

.EXAMPLE
    .\Get-EntraHardeningReport.ps1 -OutputPath ./reports/tenant-hardening.json

.NOTES
    Source : https://github.com/f-leroy/azure-identity-admin-handbook
    License: MIT
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputPath
)

# Verify connection
$ctx = Get-MgContext
if (-not $ctx) {
    Write-Error "Not connected to Microsoft Graph. Run Connect-MgGraph first."
    return
}
Write-Host "Connected as $($ctx.Account) to tenant $($ctx.TenantId)" -ForegroundColor Cyan

$results = [ordered]@{
    TenantId    = $ctx.TenantId
    GeneratedAt = (Get-Date).ToString('o')
    Checks      = [ordered]@{}
}

function Add-Check {
    param(
        [string]$Id,
        [string]$Title,
        [ValidateSet('Pass', 'Fail', 'Manual', 'Error')]$Status,
        [string]$Detail,
        [object]$Evidence
    )
    $results.Checks[$Id] = [PSCustomObject]@{
        Title    = $Title
        Status   = $Status
        Detail   = $Detail
        Evidence = $Evidence
    }
}

# ============================================================================
# Check 1 — Security Defaults disabled (when CA baseline exists)
# ============================================================================
Write-Host "[1/8] Security Defaults state..." -ForegroundColor Yellow
try {
    $sd = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy
    $caCount = (Get-MgIdentityConditionalAccessPolicy).Count
    if ($sd.IsEnabled -and $caCount -gt 0) {
        Add-Check -Id "01" -Title "Security Defaults vs Conditional Access" `
            -Status 'Fail' `
            -Detail "Security Defaults is enabled AND $caCount Conditional Access policies exist. Both run in parallel — disable Security Defaults once CA baseline is enforced." `
            -Evidence @{ SecurityDefaultsEnabled = $true; CAPolicyCount = $caCount }
    }
    elseif (-not $sd.IsEnabled -and $caCount -gt 0) {
        Add-Check -Id "01" -Title "Security Defaults vs Conditional Access" `
            -Status 'Pass' `
            -Detail "Security Defaults disabled, $caCount Conditional Access policies in place." `
            -Evidence @{ SecurityDefaultsEnabled = $false; CAPolicyCount = $caCount }
    }
    else {
        Add-Check -Id "01" -Title "Security Defaults vs Conditional Access" `
            -Status 'Manual' `
            -Detail "No Conditional Access policies found. Verify Security Defaults is enabled until CA baseline ships." `
            -Evidence @{ SecurityDefaultsEnabled = $sd.IsEnabled; CAPolicyCount = $caCount }
    }
}
catch {
    Add-Check -Id "01" -Title "Security Defaults vs Conditional Access" -Status 'Error' -Detail $_.Exception.Message
}

# ============================================================================
# Check 2 — User consent restricted
# ============================================================================
Write-Host "[2/8] User consent settings..." -ForegroundColor Yellow
try {
    $auth = Get-MgPolicyAuthorizationPolicy
    $grantPolicies = $auth.DefaultUserRolePermissions.PermissionGrantPoliciesAssigned
    if (-not $grantPolicies -or $grantPolicies.Count -eq 0) {
        Add-Check -Id "02" -Title "User consent to applications" `
            -Status 'Pass' `
            -Detail "User consent fully disabled. Admin consent workflow required." `
            -Evidence @{ AssignedPolicies = @() }
    }
    elseif ($grantPolicies -contains 'ManagePermissionGrantsForSelf.microsoft-user-default-low') {
        Add-Check -Id "02" -Title "User consent to applications" `
            -Status 'Pass' `
            -Detail "User consent allowed only for low-impact permissions from verified publishers (recommended setting)." `
            -Evidence @{ AssignedPolicies = $grantPolicies }
    }
    else {
        Add-Check -Id "02" -Title "User consent to applications" `
            -Status 'Fail' `
            -Detail "User consent setting permits broader consent than the 'verified publishers / low-impact' recommendation. Review under Enterprise applications > Consent and permissions." `
            -Evidence @{ AssignedPolicies = $grantPolicies }
    }
}
catch {
    Add-Check -Id "02" -Title "User consent to applications" -Status 'Error' -Detail $_.Exception.Message
}

# ============================================================================
# Check 3 — User self-service abilities restricted
# ============================================================================
Write-Host "[3/8] User self-service permissions..." -ForegroundColor Yellow
try {
    $auth = Get-MgPolicyAuthorizationPolicy
    $perms = $auth.DefaultUserRolePermissions
    $issues = @()
    if ($perms.AllowedToCreateApps) { $issues += "Users can register applications" }
    if ($perms.AllowedToCreateSecurityGroups) { $issues += "Users can create security groups" }
    if ($perms.AllowedToCreateTenants) { $issues += "Users can create tenants" }

    if ($issues.Count -eq 0) {
        Add-Check -Id "03" -Title "User self-service permissions" `
            -Status 'Pass' `
            -Detail "App registration, group creation, tenant creation all restricted." `
            -Evidence $perms
    }
    else {
        Add-Check -Id "03" -Title "User self-service permissions" `
            -Status 'Fail' `
            -Detail ($issues -join ' ; ') `
            -Evidence $perms
    }
}
catch {
    Add-Check -Id "03" -Title "User self-service permissions" -Status 'Error' -Detail $_.Exception.Message
}

# ============================================================================
# Check 6 — Conditional Access mandatory MFA policy exists
# ============================================================================
Write-Host "[4/8] Mandatory MFA via Conditional Access..." -ForegroundColor Yellow
try {
    $policies = Get-MgIdentityConditionalAccessPolicy -All
    $mfaPolicy = $policies | Where-Object {
        $_.State -eq 'enabled' -and
        ($_.GrantControls.BuiltInControls -contains 'mfa' -or
         $_.GrantControls.AuthenticationStrength) -and
        $_.Conditions.Users.IncludeUsers -contains 'All'
    }
    if ($mfaPolicy) {
        Add-Check -Id "06" -Title "Mandatory MFA via Conditional Access" `
            -Status 'Pass' `
            -Detail "At least one enabled policy enforces MFA on All users." `
            -Evidence ($mfaPolicy | Select-Object DisplayName, State)
    }
    else {
        Add-Check -Id "06" -Title "Mandatory MFA via Conditional Access" `
            -Status 'Fail' `
            -Detail "No enabled CA policy enforces MFA for All users. Implement CA03 from the baseline." `
            -Evidence $null
    }
}
catch {
    Add-Check -Id "06" -Title "Mandatory MFA via Conditional Access" -Status 'Error' -Detail $_.Exception.Message
}

# ============================================================================
# Check 9 — Named locations defined
# ============================================================================
Write-Host "[5/8] Named locations..." -ForegroundColor Yellow
try {
    $locs = Get-MgIdentityConditionalAccessNamedLocation
    $trustedIP = $locs | Where-Object { $_.AdditionalProperties.'@odata.type' -eq '#microsoft.graph.ipNamedLocation' -and $_.AdditionalProperties.isTrusted -eq $true }
    $country = $locs | Where-Object { $_.AdditionalProperties.'@odata.type' -eq '#microsoft.graph.countryNamedLocation' }
    if ($trustedIP -and $country) {
        Add-Check -Id "09" -Title "Named locations configured" `
            -Status 'Pass' `
            -Detail "Trusted IP location ($($trustedIP.DisplayName)) and country location ($($country.DisplayName)) defined." `
            -Evidence ($locs | Select-Object DisplayName, @{N='Type';E={$_.AdditionalProperties.'@odata.type'}})
    }
    else {
        Add-Check -Id "09" -Title "Named locations configured" `
            -Status 'Fail' `
            -Detail "Missing trusted-IP location or country location. Required by CA04 (block from non-allowed countries) and Identity Protection geo-context." `
            -Evidence ($locs | Select-Object DisplayName)
    }
}
catch {
    Add-Check -Id "09" -Title "Named locations configured" -Status 'Error' -Detail $_.Exception.Message
}

# ============================================================================
# Check 10 — Cross-tenant access policy reviewed
# ============================================================================
Write-Host "[6/8] Cross-tenant access default..." -ForegroundColor Yellow
try {
    $default = Get-MgPolicyCrossTenantAccessPolicyDefault
    $partners = (Get-MgPolicyCrossTenantAccessPolicyPartner -All).Count
    $note = "Inbound trust: MFA=$($default.InboundTrust.IsMfaAccepted) Compliant=$($default.InboundTrust.IsCompliantDeviceAccepted) HybridJoined=$($default.InboundTrust.IsHybridAzureADJoinedDeviceAccepted). $partners partner-specific policies defined."
    Add-Check -Id "10" -Title "Cross-tenant access policy reviewed" `
        -Status 'Manual' `
        -Detail "Settings retrieved — review manually against B2B policy. $note" `
        -Evidence @{
            DefaultInboundTrust = $default.InboundTrust
            PartnerPolicies     = $partners
        }
}
catch {
    Add-Check -Id "10" -Title "Cross-tenant access policy reviewed" -Status 'Error' -Detail $_.Exception.Message
}

# ============================================================================
# Check 12 — Diagnostic settings forwarding to Log Analytics / SIEM
# ============================================================================
Write-Host "[7/8] Diagnostic settings (requires Az module + subscription context)..." -ForegroundColor Yellow
Add-Check -Id "12" -Title "Diagnostic settings forwarding logs" `
    -Status 'Manual' `
    -Detail "Run 'Get-AzDiagnosticSetting -ResourceId /providers/microsoft.aadiam/diagnosticSettings' under an Az PowerShell context. Verify all 8 categories are forwarded (SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, ManagedIdentitySignInLogs, AuditLogs, ProvisioningLogs, RiskyUsers, UserRiskEvents)."

# ============================================================================
# Summary
# ============================================================================
Write-Host "[8/8] Summary..." -ForegroundColor Yellow
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Microsoft Entra Hardening Audit — Summary" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

foreach ($check in $results.Checks.Values) {
    $color = switch ($check.Status) {
        'Pass'   { 'Green' }
        'Fail'   { 'Red' }
        'Manual' { 'Yellow' }
        'Error'  { 'Magenta' }
    }
    Write-Host ("[{0,-6}] {1}" -f $check.Status, $check.Title) -ForegroundColor $color
    Write-Host ("         {0}" -f $check.Detail) -ForegroundColor DarkGray
}

Write-Host ""
$passCount = ($results.Checks.Values | Where-Object Status -eq 'Pass').Count
$failCount = ($results.Checks.Values | Where-Object Status -eq 'Fail').Count
$manualCount = ($results.Checks.Values | Where-Object Status -eq 'Manual').Count
Write-Host ("Pass: {0}  Fail: {1}  Manual: {2}" -f $passCount, $failCount, $manualCount) -ForegroundColor Cyan

if ($OutputPath) {
    $results | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding utf8
    Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
}

# Return for pipeline consumption
[PSCustomObject]$results
