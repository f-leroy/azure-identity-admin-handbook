#requires -Version 7.0
#requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns

<#
.SYNOPSIS
    Inventories Microsoft Entra Conditional Access policies and flags governance issues.

.DESCRIPTION
    Read-only inventory. Produces three outputs:
      1. Full policy list (display name, state, modified date, assignment summary)
      2. Policies still in report-only mode (audit-before-enforce backlog)
      3. Policies with user/group exclusions (exclusion creep audit)

.PARAMETER OutputDirectory
    Optional. Directory to write JSON dumps and CSV summary. Created if missing.

.EXAMPLE
    Connect-MgGraph -Scopes "Policy.Read.All"
    .\Get-ConditionalAccessReport.ps1

.EXAMPLE
    .\Get-ConditionalAccessReport.ps1 -OutputDirectory ./reports

.NOTES
    Source : https://github.com/f-leroy/azure-identity-admin-handbook
    License: MIT
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputDirectory
)

$ctx = Get-MgContext
if (-not $ctx) {
    Write-Error "Not connected. Run Connect-MgGraph -Scopes 'Policy.Read.All' first."
    return
}

Write-Host "Fetching Conditional Access policies for tenant $($ctx.TenantId)..." -ForegroundColor Cyan
$policies = Get-MgIdentityConditionalAccessPolicy -All

if (-not $policies) {
    Write-Warning "No Conditional Access policies found in tenant."
    return
}

# Summary table
$summary = $policies | ForEach-Object {
    [PSCustomObject]@{
        DisplayName        = $_.DisplayName
        State              = $_.State
        ModifiedDateTime   = $_.ModifiedDateTime
        IncludedUsers      = ($_.Conditions.Users.IncludeUsers -join ',')
        ExcludedUsers      = ($_.Conditions.Users.ExcludeUsers -join ',')
        IncludedGroups     = ($_.Conditions.Users.IncludeGroups -join ',')
        ExcludedGroups     = ($_.Conditions.Users.ExcludeGroups -join ',')
        IncludedApps       = ($_.Conditions.Applications.IncludeApplications -join ',')
        BuiltInGrants      = ($_.GrantControls.BuiltInControls -join ',')
        AuthStrengthId     = $_.GrantControls.AuthenticationStrength.Id
        SessionControls    = ($_.SessionControls | ConvertTo-Json -Depth 3 -Compress)
    }
}

# Report-only backlog
$reportOnly = $policies | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' }

# Exclusion creep audit
$withExclusions = $policies | Where-Object {
    $_.Conditions.Users.ExcludeUsers.Count -gt 0 -or
    $_.Conditions.Users.ExcludeGroups.Count -gt 0 -or
    $_.Conditions.Users.ExcludeRoles.Count -gt 0
}

# Render
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Conditional Access — Inventory" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Total policies      : $($policies.Count)"
Write-Host "Enabled             : $(($policies | Where-Object State -eq 'enabled').Count)" -ForegroundColor Green
Write-Host "Report-only         : $($reportOnly.Count)" -ForegroundColor Yellow
Write-Host "Disabled            : $(($policies | Where-Object State -eq 'disabled').Count)" -ForegroundColor DarkGray
Write-Host "With exclusions     : $($withExclusions.Count)" -ForegroundColor Yellow
Write-Host ""

if ($reportOnly) {
    Write-Host "[Report-only backlog]" -ForegroundColor Yellow
    $reportOnly | Select-Object DisplayName, ModifiedDateTime |
        Sort-Object ModifiedDateTime | Format-Table -AutoSize
}

if ($withExclusions) {
    Write-Host "[Policies with exclusions — review for drift]" -ForegroundColor Yellow
    $withExclusions | ForEach-Object {
        Write-Host "  - $($_.DisplayName)" -ForegroundColor Yellow
        if ($_.Conditions.Users.ExcludeUsers.Count -gt 0) {
            Write-Host "      ExcludedUsers : $($_.Conditions.Users.ExcludeUsers.Count) user(s)" -ForegroundColor DarkGray
        }
        if ($_.Conditions.Users.ExcludeGroups.Count -gt 0) {
            Write-Host "      ExcludedGroups: $($_.Conditions.Users.ExcludeGroups.Count) group(s)" -ForegroundColor DarkGray
        }
        if ($_.Conditions.Users.ExcludeRoles.Count -gt 0) {
            Write-Host "      ExcludedRoles : $($_.Conditions.Users.ExcludeRoles.Count) role(s)" -ForegroundColor DarkGray
        }
    }
}

if ($OutputDirectory) {
    if (-not (Test-Path $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    }
    $summary | Export-Csv -NoTypeInformation -Path (Join-Path $OutputDirectory "ca-policies-summary.csv")
    $policies | ConvertTo-Json -Depth 10 | Out-File -FilePath (Join-Path $OutputDirectory "ca-policies-full.json") -Encoding utf8
    Write-Host ""
    Write-Host "Reports saved to: $OutputDirectory" -ForegroundColor Green
}

# Return for pipeline use
[PSCustomObject]@{
    All                = $policies
    Summary            = $summary
    ReportOnlyBacklog  = $reportOnly
    PoliciesWithExclusions = $withExclusions
}
