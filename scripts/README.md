# Scripts

> Automation that pairs with the handbook chapters.

| Script | Purpose | Used by chapter |
|---|---|---|
| [`Get-EntraHardeningReport.ps1`](Get-EntraHardeningReport.ps1) | Audits a tenant against items 1-3, 6, 9, 10, 12 of the hardening checklist | [`../04-hardening-checklist.md`](../04-hardening-checklist.md) |
| [`Get-ConditionalAccessReport.ps1`](Get-ConditionalAccessReport.ps1) | Dumps all CA policies, flags report-only, identifies exclusion creep | [`../01-conditional-access-baseline.md`](../01-conditional-access-baseline.md) |
| [`Detect-AiTMSignals.kql`](Detect-AiTMSignals.kql) | Sentinel hunting query for AiTM token replay patterns | [`../03-incident-runbooks.md`](../03-incident-runbooks.md) |

## Prerequisites

All PowerShell scripts assume:

- PowerShell 7.x
- `Microsoft.Graph` modules installed (`Microsoft.Graph.Authentication`, `Microsoft.Graph.Identity.SignIns`, `Microsoft.Graph.Identity.DirectoryManagement`)
- Account with at least `Global Reader` + `Security Reader` roles for audit-only operations

KQL queries assume:

- Microsoft Sentinel workspace or Log Analytics workspace receiving Entra diagnostic settings
- Diagnostic categories `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `AuditLogs`, `RiskyUsers` enabled

## Connecting

```powershell
# Read-only scopes for the audit scripts
Connect-MgGraph -Scopes @(
    "Directory.Read.All",
    "Policy.Read.All",
    "AuditLog.Read.All",
    "RoleManagement.Read.Directory"
)
```

> [!IMPORTANT]
> These scripts are **read-only**. They never modify tenant configuration. Remediation is your decision based on the report output.
