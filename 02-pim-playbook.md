# PIM Playbook

> Privileged Identity Management for Microsoft Entra roles and Azure resources. Eligible-by-default, MFA-on-activation, justification required, audited.

---

## The model

Three states for every privileged role:

| State | Meaning | When |
|---|---|---|
| **Not assigned** | User has no path to the role | Default for almost everyone |
| **Eligible** | User can request activation but is not currently privileged | Default for admins (PIM-managed) |
| **Active** | User has the role *right now* (standing or recently activated) | Only when actually needed, time-bound |

The whole point: **no standing privileged access**. If someone is "always Global Admin", that account is a permanent target. PIM forces a per-session, time-bound, audited activation.

> [!IMPORTANT]
> PIM requires a **Microsoft Entra ID P2** license assigned to every user you manage with PIM (eligible and approvers). This is the same license as Identity Protection. Cost it before deployment.

## Pre-deployment checklist

Before enabling PIM:

1. **Identify all current standing role assignments.** Run `Get-MgRoleManagementDirectoryRoleAssignment` and document who holds what.
2. **Decide tier-0 roles.** At minimum: Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Security Administrator, Conditional Access Administrator, User Access Administrator (Azure RBAC), Application Administrator, Cloud Application Administrator.
3. **Create two break-glass cloud-only Global Admins excluded from PIM.** They stay as permanent active assignments. Sealed envelope, FIDO2-bound, monitored by Azure Monitor alert on any sign-in.
4. **Define approvers** for the most sensitive roles. Approvers should not be able to approve their own requests.
5. **Configure Authentication Strength for activation** instead of generic MFA (see below).

## Role settings — the values that matter

For each role, PIM lets you tune activation behavior under `PIM > Microsoft Entra roles > Settings > [Role]`. Here are the values worth deviating from defaults.

### Activation maximum duration

| Tier | Recommended max |
|---|---|
| Tier-0 (Global Admin, Privileged Role Admin) | **1-2 hours** |
| Tier-1 (Security Admin, User Admin, App Admin) | **4 hours** |
| Tier-2 (Helpdesk, Reports Reader, etc.) | **8 hours** (default) |

**Default is 8 hours, slider range 1-24 hours.** Defaults are fine for low-privilege roles, never for tier-0.

### Require Authentication Strength on activation

This is the single most important setting. Under `On activation, require` choose **Microsoft Entra authentication strength** and select **Phishing-resistant MFA** (or a custom strength you defined).

> [!WARNING]
> **The "MFA already satisfied" trap.** If you choose the generic "Multi-factor authentication" option, PIM accepts any MFA method the user satisfied during their *initial sign-in*, including a 4-hour-old SMS code. By choosing **Authentication Strength → Phishing-resistant MFA** instead, PIM forces a re-authentication with a FIDO2 / Windows Hello / certificate, *at activation time*. This is the difference between actual step-up auth and theater.

### Require justification

Always **on**. The justification ends up in the audit log and is the only contemporaneous record of *why* the activation happened. For audit, this is gold.

### Require ticket information

**On for tier-0**. Forces a service ticket reference (ServiceNow, Jira, etc.). Pairs justification with an out-of-band trackable system.

### Require approval

For tier-0 roles: **on**, with at least two named approvers who are not eligible themselves. The user requesting Global Admin should not also be on the approver list for Global Admin.

### Notifications

Enable all three: **role assigned**, **eligible activation**, **role activated**. Send to a security distribution list, not a single inbox. Surface activations to the SOC.

## Activation workflow (user perspective)

```
User opens Entra portal -> PIM -> My roles -> Activate
   |
   v
[Authentication Strength challenge]  <-- phishing-resistant MFA, not cached
   |
   v
[Justification + ticket]              <-- documented reason + ticket ID
   |
   v
[Approval request]                    <-- approvers get email/notification
   |
   v
[Approver clicks Approve]             <-- audit logs both actions
   |
   v
[Role active for N hours]             <-- automatic expiry, audit on extension
```

## Audit — what to log and where

PIM generates entries in two places:

1. **Microsoft Entra audit logs** — every assignment change, settings change, role definition change.
2. **PIM-specific audit logs** — every activation request, approval, denial, expiry, justification.

Stream both to Microsoft Sentinel or your SIEM via diagnostic settings. The KQL queries that matter:

```kql
// Activations of tier-0 roles in the last 24h
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName == "Add member to role completed (PIM activation)"
| extend RoleName = tostring(TargetResources[0].displayName)
| where RoleName in ("Global Administrator", "Privileged Role Administrator",
                     "Privileged Authentication Administrator", "Security Administrator")
| project TimeGenerated, RoleName, InitiatedBy = InitiatedBy.user.userPrincipalName,
          Justification = AdditionalDetails
| order by TimeGenerated desc
```

```kql
// Failed activation attempts (potential bruteforce or misconfig)
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName startswith "Add member to role" and Result == "failure"
| project TimeGenerated, OperationName,
          InitiatedBy = InitiatedBy.user.userPrincipalName,
          ResultReason
| order by TimeGenerated desc
```

```kql
// Eligible assignments that have NEVER been activated in 90+ days
// Candidates for removal under principle of least privilege
let cutoff = now() - 90d;
AuditLogs
| where TimeGenerated > cutoff
| where OperationName == "Add member to role completed (PIM activation)"
| extend User = tostring(InitiatedBy.user.userPrincipalName)
| summarize LastActivation = max(TimeGenerated) by User
| join kind=rightanti (
    // Replace with output of Get-MgRoleManagementDirectoryRoleEligibilitySchedule
    externaldata(User:string) ["https://your-storage/eligible-users.csv"]
        with (format="csv", ignoreFirstRecord=true)
) on User
| project User, Status="Eligible 90d+ unused"
```

## Common pitfalls

> [!WARNING]
> **The Privileged Role Administrator paradox.** Only Privileged Role Admins (and Global Admins) can modify PIM settings. If you remove PIM eligibility for the Privileged Role Admin role itself and there are no Global Admins active, you have just locked yourself out of PIM management.

> [!WARNING]
> **Approver-of-yourself.** Older PIM configurations allowed a user to be both eligible for a role and on the approver list. Modern PIM blocks this in the UI, but legacy assignments persist. Audit with `Get-MgRoleManagementDirectoryRoleEligibilitySchedule` and verify no role has the same user on both lists.

> [!WARNING]
> **PIM for Azure resources vs PIM for Entra roles.** Two separate systems. PIM for Entra roles governs *directory* roles (Global Admin, etc.). PIM for Azure resources governs *RBAC* assignments at subscription/RG/resource scope (Owner, Contributor, etc.). Enable both. Audit both. A common gap on the SC-300 path and in real audits is forgetting Azure resource PIM exists.

> [!WARNING]
> **Conditional Access does NOT cover PIM activation by default.** If you have CA02 (admin MFA), the user may already be satisfying it at *sign-in*. The PIM activation MFA is a *separate* configuration in the role settings. Configure both.

> [!TIP]
> **Group-assignable roles.** Microsoft Entra supports assigning roles to security groups (`Role-assignable group` flag at group creation, irreversible). PIM can govern these groups too — a single eligibility on a group cascades to all members on activation. Useful for delegating to a team without making every member individually eligible.

## Access reviews on PIM-assigned roles

PIM should be paired with quarterly access reviews on every role assignment (eligible *and* active):

- Reviewer is the role owner or business owner, not the user themselves
- "If reviewers do not respond" should be **Remove access**, not "Approve". The default is "No change", which is a silent failure.
- "Auto-apply results to resource" must be **enabled**, otherwise reviews are decisions on paper only.

> [!WARNING]
> **The "No change" default trap.** Microsoft's default behavior when reviewers do not respond to an access review is `No change`. Always change this to `Remove access` for privileged roles. Otherwise unresponded reviews leave standing privilege in place.

## References

- [Microsoft Entra PIM overview](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) — Microsoft Learn
- [Configure role settings in PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings) — Microsoft Learn
- [Activate Microsoft Entra roles in PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-activate-role) — Microsoft Learn
- [PIM APIs in Microsoft Graph](https://learn.microsoft.com/en-us/graph/api/resources/privilegedidentitymanagementv3-overview?view=graph-rest-1.0) — Microsoft Graph reference
- [Authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths) — Microsoft Learn (configure as PIM activation requirement)
- [Common Entra ID Security Assessment Findings — Weak PIM Configuration](https://blog.compass-security.com/2026/04/common-entra-id-security-assessment-findings-part-3-weak-privileged-identity-management-configuration/) — Compass Security
