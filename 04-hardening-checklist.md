# Entra ID Hardening Checklist

> The 12 Microsoft Entra defaults you change before going to production. Each item: risk, fix, verification.

---

## How to use this checklist

Run through each item in order. For every item:

- **Risk** explains *what an attacker does* if the default is left in place
- **Fix** is the exact configuration change
- **Verify** is the PowerShell or portal check that confirms the fix is applied

Track progress with the audit script `scripts/Get-EntraHardeningReport.ps1` which automates the verification of items 1-10.

> [!IMPORTANT]
> All fixes assume Microsoft Entra ID P1 minimum, with P2 required for items 5, 8, and 11. Without the appropriate license, the setting cannot be configured (greyed out in portal, 403 from Graph).

---

## 1. Disable Security Defaults (when adopting Conditional Access)

**Risk.** Security Defaults and Conditional Access can both run, but Security Defaults applies its own MFA and legacy auth block which can mask CA policy behavior. You think your CA policy is enforcing the block — it is Security Defaults.

**Fix.** Microsoft Entra → Properties → Manage security defaults → **Disable**. Only after at least CA01 (legacy auth block) and CA03 (mandatory MFA) are deployed.

**Verify:**
```powershell
Connect-MgGraph -Scopes "Policy.Read.All"
(Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy).IsEnabled
# Expected: False (once Conditional Access baseline is live)
```

> [!WARNING]
> Do not disable Security Defaults *before* deploying CA01-CA03. Tenant without either is wide open. Phase: enable CA baseline in report-only → verify in sign-in logs → enable CA baseline in On → only then disable Security Defaults.

---

## 2. Restrict user consent to applications

**Risk.** Users can consent to any third-party OAuth app for any delegated permission, including reading their mail, files, and contacts. Consent phishing campaigns rely on this default.

**Fix.** Microsoft Entra → Enterprise applications → Consent and permissions → User consent settings → **Do not allow user consent** (recommended) or **Allow user consent for apps from verified publishers, for selected permissions** (low-impact only).

Enable **Admin consent workflow** so users can request access via approval.

**Verify:**
```powershell
$policy = Get-MgPolicyAuthorizationPolicy
$policy.DefaultUserRolePermissions.PermissionGrantPoliciesAssigned
# Expected: empty array (no user consent allowed), or only ManagePermissionGrantsForSelf.microsoft-user-default-low
```

---

## 3. Disable user creation of tenants / app registrations / security groups

**Risk.** Default Entra settings allow any user to:
- Create new tenants (shadow IT, data residency violation)
- Register applications (which become service principals with their own permissions)
- Create security groups (governance nightmare)

**Fix.** Microsoft Entra → Users → User settings:
- **Users can register applications** → **No**
- **Users can create security groups** → **No** (allow via specific delegated group)
- **Restrict access to Microsoft Entra admin center** → **Yes**
- **Show keep user signed in** → consider No for shared devices

Microsoft Entra → External Identities → External collaboration settings:
- **Guest users have limited access to properties** → adjust per policy

**Verify:**
```powershell
$policy = Get-MgPolicyAuthorizationPolicy
@{
    UsersCanRegisterApplications     = $policy.DefaultUserRolePermissions.AllowedToCreateApps
    UsersCanCreateSecurityGroups     = $policy.DefaultUserRolePermissions.AllowedToCreateSecurityGroups
    UsersCanCreateTenants            = $policy.DefaultUserRolePermissions.AllowedToCreateTenants
}
# Expected: all three = False
```

---

## 4. Remove standing Global Admin assignments (move to PIM)

**Risk.** Permanent Global Admin assignments are the highest-value target in the tenant. Compromise of any one of them is total tenant takeover.

**Fix.** Inventory all Global Admin assignments. For every account except the two break-glass:
- Move to **eligible** in PIM
- Apply role settings from [`02-pim-playbook.md`](02-pim-playbook.md): activation max 1-2h, phishing-resistant MFA on activation, justification + approval for high-impact actions

Target: **fewer than 5 eligible Global Admins, exactly 2 permanent break-glass**.

**Verify:**
```powershell
# All Global Admin assignments (active + eligible)
$gaRoleId = (Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq 'Global Administrator'").Id
Get-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq '$gaRoleId'" |
    ForEach-Object {
        $user = Get-MgUser -UserId $_.PrincipalId -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            User       = $user.UserPrincipalName
            Assignment = "Active (standing)"
        }
    }

Get-MgRoleManagementDirectoryRoleEligibilitySchedule -Filter "roleDefinitionId eq '$gaRoleId'"
# Goal: 0-2 active (break-glass), N eligible
```

---

## 5. Enable Microsoft Entra Identity Protection and configure risk policies

**Risk.** Without Identity Protection, you have no risk-based signal feeding Conditional Access. You cannot enforce CA09/CA10/CA11.

**Fix.** Microsoft Entra → Security → Identity Protection:
- **Sign-in risk policy** → off (configure via Conditional Access CA11 instead — modern Microsoft recommendation)
- **User risk policy** → off (configure via Conditional Access CA09 instead)
- **MFA registration policy** → On (forces MFA registration for all users)

The legacy "Identity Protection policies" are replaced by Conditional Access risk-based policies, which offer the same enforcement with finer assignment control. Do not enable both.

**Requires.** Microsoft Entra ID P2 license per user.

**Verify:**
- Conditional Access policies CA09/CA10/CA11 exist and are in **On** state.
- Identity Protection → MFA registration policy → enabled.

---

## 6. Disable legacy per-user MFA, migrate to Conditional Access

**Risk.** Per-user MFA settings (the old `account.activedirectory.windowsazure.com/usermanagement/multifactorverification.aspx` page) are a parallel enforcement mechanism that does not respect Conditional Access exclusions or session controls. A user "enabled for MFA" via legacy admin will be prompted regardless of CA policies.

**Fix.** Microsoft → Microsoft 365 admin center → multi-factor authentication setup page → for every user with status `Enabled` or `Enforced`, set to **Disabled**. They will be governed by CA03 instead.

**Verify:**
```powershell
# Requires the legacy MSOnline approach via Graph beta or admin UI inspection
# Modern verification: confirm CA03 (mandatory MFA) is On and covers all users
Get-MgIdentityConditionalAccessPolicy | Where-Object {
    $_.DisplayName -like "*MFA*" -and $_.State -eq 'enabled' -and
    $_.Conditions.Users.IncludeUsers -contains 'All'
}
```

---

## 7. Block SMS and voice MFA for administrators

**Risk.** SMS interception (SIM swap, SS7) and voice phishing bypass MFA for high-value targets. Admins should not have SMS as a registered method.

**Fix.** Microsoft Entra → Security → Authentication methods → Policies:
- **SMS** → Enabled = Yes, Target = exclude admin groups
- **Voice call** → Enabled = Yes, Target = exclude admin groups
- **FIDO2 security key** → Enabled = Yes, Target = admin groups (priority)
- **Microsoft Authenticator** → Enabled = Yes, with **Require number matching** = Yes (default since 2023), **Show app context** = Yes

For admin sign-in, **Authentication Strength** = Phishing-resistant MFA in CA02 enforces FIDO2 / Windows Hello / certificate.

**Verify:**
- Authentication methods policy → SMS / Voice not allowed for admin groups
- CA02 grant requirement = Authentication Strength → Phishing-resistant MFA

---

## 8. Disable users' ability to create Microsoft 365 groups (or restrict)

**Risk.** Default allows any user to create M365 groups, which creates a SharePoint site, Teams workspace, and Planner — all with internal sharing settings the user controls. Governance and DLP coverage gap.

**Fix.** Microsoft 365 admin center → Settings → Org settings → Microsoft 365 groups → restrict creation to a specific group (e.g., `M365-Group-Creators`).

```powershell
# Uses the Microsoft.Graph.Groups module — the GA cmdlets are
# Get-MgGroupSettingTemplate and New-MgGroupSetting. (Earlier docs and
# AzureAD-module examples used DirectorySetting, which does not exist
# as a v1.0 MgGraph cmdlet.)
$template = Get-MgGroupSettingTemplate | Where-Object DisplayName -eq 'Group.Unified'
$settings = @{
    templateId = $template.Id
    values = @(
        @{ name = "EnableGroupCreation"; value = "false" }
        @{ name = "GroupCreationAllowedGroupId"; value = "<groupid-of-allowed-creators>" }
    )
}
New-MgGroupSetting -BodyParameter $settings
```

---

## 9. Configure named locations and trusted IP ranges

**Risk.** Conditional Access location-based policies and sign-in risk evaluation rely on named locations. Without them, you cannot implement CA04 (block from non-allowed countries) or trust your corporate egress.

**Fix.** Microsoft Entra → Security → Conditional Access → Named locations:
- Create **Corporate trusted IPs** (mark as trusted)
- Create **Allowed countries** (the countries you operate in)
- Optional: **High-risk countries** (for sensitive apps)

**Verify:**
```powershell
Get-MgIdentityConditionalAccessNamedLocation | Select-Object DisplayName, '@odata.type'
# Expected: at least Corporate trusted IPs (IpNamedLocation, trusted=true) and Allowed countries (CountryNamedLocation)
```

---

## 10. Configure cross-tenant access settings (inbound/outbound B2B)

**Risk.** Default cross-tenant settings allow any guest from any tenant to be invited. No MFA trust between tenants (each tenant requires its own MFA). No restriction on what your users can access in external tenants.

**Fix.** Microsoft Entra → External Identities → Cross-tenant access settings:
- **Default settings → Inbound access**: block all + create per-partner allow-list, OR allow with MFA + device compliance trust from specific tenants
- **Default settings → Outbound access**: limit which external tenants your users can access
- **Trust settings → Trust multifactor authentication from Microsoft Entra tenants** = Yes for trusted partner tenants (avoids re-MFA)
- **Trust settings → Trust compliant devices** = Yes for trusted partners

**Verify:**
```powershell
$default = Get-MgPolicyCrossTenantAccessPolicyDefault
@{
    InboundB2BCollab  = $default.B2bCollaborationInbound.UsersAndGroups.AccessType
    OutboundB2BCollab = $default.B2bCollaborationOutbound.UsersAndGroups.AccessType
    TrustMFA          = $default.InboundTrust.IsMfaAccepted
    TrustCompliant    = $default.InboundTrust.IsCompliantDeviceAccepted
}
# Expected: defaults adjusted per organization B2B policy; trust flags = true only for known partners
```

---

## 11. Enable access reviews on all privileged role memberships

**Risk.** No access review = privileged assignments accumulate over years. Joiners get added, leavers and movers never get removed.

**Fix.** Microsoft Entra → Identity Governance → Access reviews → Create:
- Scope: all role-assignable groups + PIM eligible assignments for tier-0 roles
- Frequency: quarterly
- Reviewer: the role owner (not the user being reviewed)
- **"If reviewers do not respond" → Remove access** (NOT the default "No change")
- **"Auto-apply results" → Enabled** (NOT the default off)
- **"Justification required" → Yes**

**Requires.** Microsoft Entra ID P2 or ID Governance license.

**Verify:**
- Manual review of configured access reviews in the portal
- Audit logs for `Apply review` events should appear after each cycle

> [!WARNING]
> **"No change" + "auto-apply off" is the silent failure pattern.** The default behavior of an unattended access review is "approve everyone, change nothing, log nothing useful". You must explicitly override both defaults.

---

## 12. Enable diagnostic settings → SIEM for all audit and sign-in logs

**Risk.** Without diagnostic settings forwarding to Log Analytics / Microsoft Sentinel / a SIEM, audit logs are retained 30 days (P1) or 7 days (Free), and sign-in logs are retained 30 days max. After that, post-incident forensics is impossible.

**Fix.** Microsoft Entra → Monitoring & health → Diagnostic settings → Add:
- Send to Log Analytics workspace (recommended) or Event Hub
- Categories to send (all):
  - `AuditLogs`
  - `SignInLogs`
  - `NonInteractiveUserSignInLogs`
  - `ServicePrincipalSignInLogs`
  - `ManagedIdentitySignInLogs`
  - `ProvisioningLogs`
  - `RiskyUsers`
  - `UserRiskEvents`

**Verify:**
```powershell
# Replace <subscriptionid> and <workspace-id>
Get-AzDiagnosticSetting -ResourceId "/providers/microsoft.aadiam/diagnosticSettings" |
    Select-Object Name, WorkspaceId, @{N='Categories';E={$_.Logs.Category -join ', '}}
# Expected: a diagnostic setting forwarding all categories
```

> [!IMPORTANT]
> The `ServicePrincipalSignInLogs` and `NonInteractiveUserSignInLogs` categories are the ones most teams forget. Service principal sign-in monitoring is critical for detecting workload identity abuse. Non-interactive sign-in is where token replay shows up.

---

## Bonus — Tools that audit this checklist

| Tool | What it covers | Open source |
|---|---|---|
| **[Maester](https://maester.dev)** | Modern PowerShell test framework for Microsoft 365 / Entra hardening (Pester-based). Includes CIS Microsoft 365 benchmark tests. | Yes |
| **[CISA ScubaGear](https://github.com/cisagov/ScubaGear)** | CISA-published baseline assessment for M365 / Entra. Output: HTML report graded against CISA SCB (Secure Cloud Business). | Yes |
| **[Microsoft Entra Health](https://learn.microsoft.com/en-us/entra/architecture/recover-from-deletions)** | Microsoft-managed health checks within the Entra portal — Secure Score for identity. | Built-in |
| **[EntraOps](https://github.com/Cloud-Architekt/EntraOps)** | Toolkit by Thomas Naunheim — privileged access tiering, classification, automation. | Yes |
| **[AzureADRecon](https://github.com/adrecon/AzureADRecon)** | Comprehensive AD audit dump for review. | Yes |

The audit script in [`scripts/Get-EntraHardeningReport.ps1`](scripts/) automates verification of items 1, 2, 3, 6, 9, 10, 12. Items 4, 5, 7, 8, 11 require manual review per the verification commands above.

## References

- [Microsoft Entra ID security best practices](https://learn.microsoft.com/en-us/entra/identity/architecture/security-operations-introduction) — Microsoft Learn
- [Zero Trust deployment for Microsoft Entra](https://learn.microsoft.com/en-us/security/zero-trust/deploy/identity) — Microsoft Learn
- [Common Entra ID Security Assessment Findings](https://blog.compass-security.com/category/microsoft/entra-id/) — Compass Security blog series
- [Microsoft Cloud Security Benchmark — Identity controls](https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-identity-management) — Microsoft Learn
