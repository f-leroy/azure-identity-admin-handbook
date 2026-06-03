# PowerShell Essentials

> Microsoft Graph PowerShell SDK reference for the daily work of an Identity Admin. Post-MSOnline, post-AzureAD.

---

## The state of things in 2026

The legacy modules are retired:

| Module | Status | Replacement |
|---|---|---|
| `MSOnline` | **Retired May 2025** | `Microsoft.Graph` |
| `AzureAD` | **Retired after July 2025** | `Microsoft.Graph` |
| `AzureADPreview` | Retired | `Microsoft.Graph.Beta` |
| `Microsoft.Graph` | **Current** | — |
| `Microsoft.Entra` | Preview (eventual successor in some scenarios) | — |

Any script you find on the internet that uses `Connect-MsolService`, `Connect-AzureAD`, `Get-MsolUser`, `Get-AzureADUser`, or `Set-AzureADUserPassword` is **dead code**. Refuse to ship it. The replacement is always a `Microsoft.Graph.*` cmdlet.

> [!IMPORTANT]
> `Microsoft.Graph` is a meta-module that pulls in dozens of sub-modules (`Microsoft.Graph.Users`, `Microsoft.Graph.Groups`, etc.). Installing the meta-module is several hundred MB. In production runbooks, install only the sub-modules you actually use.

## Install and connect

```powershell
# Minimal install for identity admin work
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module Microsoft.Graph.Users -Scope CurrentUser
Install-Module Microsoft.Graph.Groups -Scope CurrentUser
Install-Module Microsoft.Graph.Identity.SignIns -Scope CurrentUser
Install-Module Microsoft.Graph.Identity.DirectoryManagement -Scope CurrentUser
Install-Module Microsoft.Graph.Identity.Governance -Scope CurrentUser
Install-Module Microsoft.Graph.Reports -Scope CurrentUser

# Connect with the minimum scopes needed (least-privilege)
Connect-MgGraph -Scopes @(
    "User.Read.All",
    "Group.Read.All",
    "Directory.Read.All",
    "AuditLog.Read.All",
    "Policy.Read.All",
    "RoleManagement.Read.Directory"
)

# Verify connection and the consented scopes
Get-MgContext | Select-Object Account, TenantId, Scopes
```

> [!TIP]
> Scopes are case-sensitive and match the Graph API permission names exactly. When a cmdlet returns `Insufficient privileges`, the fix is to reconnect with the missing scope, not to elevate broadly. `Directory.Read.All` is the catch-all for read access to the directory.

## Authentication flows

| Flow | When to use |
|---|---|
| **Interactive (default)** | Manual sessions, exploration |
| **Device code** | Server with no browser, or remote PowerShell |
| **Client credentials (app)** | Automation, scheduled jobs (use Managed Identity in Azure) |
| **Managed Identity** | Scripts running in Azure resources (Function, VM, Container App) |

```powershell
# Interactive (browser pops up)
Connect-MgGraph -Scopes "User.Read.All"

# Device code (display code, user authenticates elsewhere)
Connect-MgGraph -Scopes "User.Read.All" -UseDeviceCode

# Service principal with certificate (CI/CD scenario)
Connect-MgGraph -ClientId "<app-id>" -TenantId "<tenant-id>" -CertificateThumbprint "<thumb>"

# Managed Identity in an Azure VM / Function / Container
Connect-MgGraph -Identity
```

## The 30 cmdlets you actually use

### Users

```powershell
# Find a user (filter with -Filter, supports OData)
Get-MgUser -Filter "userPrincipalName eq 'user@contoso.com'"
Get-MgUser -Filter "startsWith(displayName, 'Fred')" -Top 10
Get-MgUser -Filter "accountEnabled eq false" -All  # disabled users
Get-MgUser -Filter "userType eq 'Guest'" -All -CountVariable c -ConsistencyLevel eventual

# Get with extra properties (these require -Select because they are not in the default response)
Get-MgUser -UserId user@contoso.com `
    -Property "id,displayName,userPrincipalName,accountEnabled,createdDateTime,signInActivity,onPremisesSyncEnabled,assignedLicenses"

# Create a cloud-only user
$password = @{ ForceChangePasswordNextSignIn = $true; Password = 'Temp@Random!123' }
New-MgUser -DisplayName "Test User" -UserPrincipalName "test@contoso.com" `
    -MailNickname "test" -AccountEnabled:$true -PasswordProfile $password

# Disable, re-enable, delete
Update-MgUser -UserId test@contoso.com -AccountEnabled:$false
Remove-MgUser -UserId test@contoso.com
```

### Authentication methods

```powershell
# List MFA methods registered for a user (the gold for incident response)
Get-MgUserAuthenticationMethod -UserId user@contoso.com |
    Select-Object @{N='Type';E={$_.AdditionalProperties.'@odata.type'}}, Id

# Reset a user's password (admin reset)
# Note: the password authentication method ID is the SAME for every user
# in every Entra tenant — a user has exactly one password method.
Reset-MgUserAuthenticationMethodPassword -UserId user@contoso.com `
    -AuthenticationMethodId "28c10230-6103-485e-b985-444c60001490" `
    -NewPassword "NewTempPassword!"

# Revoke all sessions and refresh tokens (incident response)
Revoke-MgUserSignInSession -UserId user@contoso.com
```

> [!IMPORTANT]
> **Authentication method IDs — read carefully.** The ID `28c10230-6103-485e-b985-444c60001490` is the **globally constant ID** of the *password* method across all users and all tenants (because each user has exactly one password). **Every other method type has a unique per-registration ID**: Microsoft Authenticator registrations, FIDO2 keys, phone numbers, Windows Hello, etc. all generate a fresh GUID at registration time. To act on those, enumerate them first with `Get-MgUserAuthenticationMethod` and pick the right `Id` from the output.

> [!WARNING]
> `Reset-MgUserAuthenticationMethodPassword` **cannot be performed on your own account**. An admin can only reset another user's password via this cmdlet. To change your own password use the standard self-service flow.

### Groups

```powershell
# Find groups
Get-MgGroup -Filter "displayName eq 'CloudAdmins'"
Get-MgGroup -Filter "groupTypes/any(t:t eq 'DynamicMembership')" -All  # dynamic groups

# Group members and ownership
Get-MgGroupMember -GroupId <group-id> -All |
    ForEach-Object { Get-MgUser -UserId $_.Id -Property UserPrincipalName } |
    Select-Object UserPrincipalName

Get-MgGroupOwner -GroupId <group-id>

# Add and remove members
New-MgGroupMember -GroupId <group-id> -DirectoryObjectId <user-id>
Remove-MgGroupMemberByRef -GroupId <group-id> -DirectoryObjectId <user-id>

# Create a role-assignable group (cannot toggle this flag later — irreversible)
New-MgGroup -DisplayName "Tier0 Admins" -MailEnabled:$false `
    -MailNickname "tier0admins" -SecurityEnabled:$true `
    -IsAssignableToRole:$true
```

### Directory roles (post-PIM)

```powershell
# List all directory role definitions
Get-MgRoleManagementDirectoryRoleDefinition |
    Select-Object DisplayName, Id, IsBuiltIn | Sort-Object DisplayName

# Find who has the Global Administrator role (active / standing)
$gaId = (Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq 'Global Administrator'").Id
Get-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq '$gaId'" |
    ForEach-Object {
        $obj = Get-MgDirectoryObject -DirectoryObjectId $_.PrincipalId
        [PSCustomObject]@{
            User       = $obj.AdditionalProperties.userPrincipalName ?? $obj.AdditionalProperties.displayName
            Type       = $obj.AdditionalProperties.'@odata.type'
            Assignment = "Active"
        }
    }

# Find who is ELIGIBLE for Global Administrator (PIM)
Get-MgRoleManagementDirectoryRoleEligibilitySchedule -Filter "roleDefinitionId eq '$gaId'"

# Add a user as eligible (PIM assignment)
$body = @{
    action = "adminAssign"
    justification = "Onboarding new admin per ticket INC-12345"
    roleDefinitionId = $gaId
    directoryScopeId = "/"
    principalId = "<user-id>"
    scheduleInfo = @{
        startDateTime = (Get-Date).ToString("o")
        expiration = @{ type = "noExpiration" }
    }
}
New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest -BodyParameter $body
```

### Conditional Access

```powershell
# List policies, state, modified date
Get-MgIdentityConditionalAccessPolicy |
    Select-Object DisplayName, State, ModifiedDateTime |
    Sort-Object State, DisplayName | Format-Table

# Find policies in report-only mode (audit before enforcement)
Get-MgIdentityConditionalAccessPolicy |
    Where-Object State -eq 'enabledForReportingButNotEnforced'

# Find policies excluding specific users (audit exception accumulation)
Get-MgIdentityConditionalAccessPolicy |
    Where-Object { $_.Conditions.Users.ExcludeUsers.Count -gt 0 } |
    Select-Object DisplayName,
        @{N='ExcludedUsers';E={$_.Conditions.Users.ExcludeUsers -join ', '}}

# Export a policy as JSON (backup / source control)
$policy = Get-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId <id>
$policy | ConvertTo-Json -Depth 10 | Out-File "policy-backup.json"

# Restore a policy from JSON
$json = Get-Content "policy-backup.json" -Raw | ConvertFrom-Json -AsHashtable
New-MgIdentityConditionalAccessPolicy -BodyParameter $json
```

### Sign-in logs and audit logs

```powershell
# Sign-in logs (replaces Get-AzureADAuditSignInLogs)
Get-MgAuditLogSignIn -Filter "userPrincipalName eq 'user@contoso.com'" -Top 50 |
    Select-Object CreatedDateTime, AppDisplayName, IpAddress, Status, RiskLevelAggregated

# Failed sign-ins in the last 24h
$since = (Get-Date).AddHours(-24).ToString("o")
Get-MgAuditLogSignIn -Filter "createdDateTime ge $since and status/errorCode ne 0" -All |
    Group-Object UserPrincipalName | Select-Object Count, Name | Sort-Object Count -Descending

# Directory audit logs (admin actions)
Get-MgAuditLogDirectoryAudit -Filter "activityDisplayName eq 'Add member to role completed (PIM activation)'" `
    -Top 100 |
    Select-Object ActivityDateTime, ActivityDisplayName,
        @{N='Actor';E={$_.InitiatedBy.User.UserPrincipalName}},
        @{N='Target';E={$_.TargetResources[0].DisplayName}}
```

### Service principals and app registrations

```powershell
# Find a service principal
Get-MgServicePrincipal -Filter "displayName eq 'My App'"
Get-MgServicePrincipal -Filter "startsWith(appDisplayName, 'Salesforce')" -Top 20

# All SPs created in the last 30 days (consent phishing audit)
$cutoff = (Get-Date).AddDays(-30).ToString("o")
Get-MgServicePrincipal -Filter "createdDateTime ge $cutoff" -All |
    Select-Object DisplayName, CreatedDateTime, AppDisplayName,
        @{N='VerifiedPublisher';E={$_.VerifiedPublisher.DisplayName}}

# Permissions granted to a service principal (delegated)
$sp = Get-MgServicePrincipal -Filter "displayName eq 'My App'"
Get-MgOauth2PermissionGrant -Filter "clientId eq '$($sp.Id)'" |
    Select-Object ConsentType, Scope,
        @{N='Resource';E={(Get-MgServicePrincipal -ServicePrincipalId $_.ResourceId).DisplayName}}

# Application (app role) permissions granted to a service principal
Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id |
    Select-Object PrincipalDisplayName, ResourceDisplayName, AppRoleId
```

### License assignment

```powershell
# All available SKUs in the tenant
Get-MgSubscribedSku | Select-Object SkuPartNumber, ConsumedUnits,
    @{N='Available';E={$_.PrepaidUnits.Enabled - $_.ConsumedUnits}}

# Assign a license to a user
$sku = Get-MgSubscribedSku -Filter "skuPartNumber eq 'AAD_PREMIUM_P2'"
Set-MgUserLicense -UserId user@contoso.com `
    -AddLicenses @(@{ SkuId = $sku.SkuId }) -RemoveLicenses @()

# Remove a license
Set-MgUserLicense -UserId user@contoso.com `
    -AddLicenses @() -RemoveLicenses @($sku.SkuId)
```

## Common patterns

### Paging (`-All` vs `-Top`)

```powershell
# Get the first 10 results (single page)
Get-MgUser -Top 10

# Get ALL results (auto-paging, can be very slow)
Get-MgUser -All

# Get count for filtered queries (requires ConsistencyLevel)
Get-MgUser -Filter "userType eq 'Guest'" -CountVariable count -ConsistencyLevel eventual
$count
```

### Beta endpoint

Some properties and operations exist only in the beta endpoint. Switch with `Select-MgProfile` (deprecated) or use the dedicated `Microsoft.Graph.Beta.*` modules.

```powershell
Install-Module Microsoft.Graph.Beta.Identity.SignIns -Scope CurrentUser
Import-Module Microsoft.Graph.Beta.Identity.SignIns
# Cmdlets are the same name but live in the .Beta namespace
```

### Error handling

```powershell
try {
    Get-MgUser -UserId 'nonexistent@contoso.com' -ErrorAction Stop
}
catch {
    if ($_.Exception.Response.StatusCode -eq 404) {
        Write-Warning "User not found, skipping"
    }
    else { throw }
}
```

## Common traps

> [!WARNING]
> **`-Filter` is case-sensitive and OData-flavored, not PowerShell.** `$Filter "DisplayName -eq 'X'"` does not work. Use `$Filter "displayName eq 'X'"` with lowercase property names and OData operators (`eq`, `ne`, `startsWith`, etc.).

> [!WARNING]
> **`Get-MgUser` does not return all properties by default.** Properties like `signInActivity`, `assignedLicenses`, `onPremisesSyncEnabled` require `-Property` (which becomes `$select` in the underlying Graph call). The default response is minimized for performance.

> [!WARNING]
> **The `Microsoft.Graph` meta-module conflicts with individual sub-modules in some scenarios.** Choose one approach per script: either install the meta-module or install only the sub-modules you need. Mixing leads to assembly load errors at runtime.

> [!WARNING]
> **Connect-MgGraph caches credentials across PowerShell sessions if you used interactive auth.** If you connect as User A, then switch to a different identity, run `Disconnect-MgGraph` first or you may end up running operations as the cached user. Check with `Get-MgContext` before every privileged operation in scripted contexts.

## References

- [Microsoft Graph PowerShell SDK](https://learn.microsoft.com/en-us/powershell/microsoftgraph/overview) — Microsoft Learn
- [Action required: MSOnline and AzureAD PowerShell retirement](https://techcommunity.microsoft.com/blog/microsoft-entra-blog/action-required-msonline-and-azuread-powershell-retirement---2025-info-and-resou/4364991) — Microsoft Entra blog
- [Microsoft Graph PowerShell migration guide](https://learn.microsoft.com/en-us/powershell/microsoftgraph/migration-steps) — Microsoft Learn
- [Find cmdlet for Microsoft Graph PowerShell (mapping AzureAD/MSOnline to MgGraph)](https://learn.microsoft.com/en-us/powershell/microsoftgraph/azuread-msoline-cmdlet-map) — Microsoft Learn
- [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference) — Microsoft Learn
