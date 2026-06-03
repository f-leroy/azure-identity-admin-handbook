# Quick Start — Rollout Checklist

> The 5-phase sequencing to bring a Microsoft Entra ID tenant to a defensible baseline. Each phase points back to the detailed chapter where the controls are explained.

---

## Rollout overview

| Phase | Duration | Goal | Detail |
|---|---|---|---|
| **0. Prerequisites** | Day 0 | Break-glass accounts, licenses, baseline tooling | [§ below](#phase-0--prerequisites) |
| **1. Fundamental hardening** | Day 1-3 | Fix the 12 unsafe defaults | [04-hardening-checklist.md](04-hardening-checklist.md) |
| **2. Conditional Access** | Day 3-14 | Ship the 15-policy baseline (report-only first) | [01-conditional-access-baseline.md](01-conditional-access-baseline.md) |
| **3. Privileged Identity Management** | Day 7-21 | Move standing tier-0 to eligible-only | [02-pim-playbook.md](02-pim-playbook.md) |
| **4. Detection & SIEM** | Day 14-30 | Forward logs, deploy KQL detections | [06-troubleshooting-kql.md](06-troubleshooting-kql.md) |
| **Continuous** | Quarterly | Access reviews, drift audits, incident drills | [02](02-pim-playbook.md), [04](04-hardening-checklist.md) |

> [!IMPORTANT]
> Phases overlap intentionally. CA policies (phase 2) ship in report-only at day 3 and only flip to enforced after one week of observation, which is why day 7-21 (PIM) and day 3-14 (CA enforcement) coexist. Do not wait for one phase to fully complete before starting the next — that approach takes 6 months and produces a fragile baseline.

---

## Phase 0 — Prerequisites

Before changing a single setting, confirm these are in place. Skipping this phase is how organizations lock themselves out of their own tenant.

### Licenses required

| Feature | License | Per-user cost notes |
|---|---|---|
| Conditional Access (any of it) | **Microsoft Entra ID P1** | Floor for the baseline |
| Identity Protection (sign-in / user risk) | **Microsoft Entra ID P2** | Needed for CA09, CA10, CA11 |
| Privileged Identity Management | **Microsoft Entra ID P2** | Mandatory for every user managed by PIM |
| Access Reviews | **Microsoft Entra ID P2** or ID Governance SKU | Needed for the quarterly governance loop |
| Workload Identities Premium | **Microsoft Entra Workload ID** | Optional; needed only for CA12 (service principal CA) |

### Break-glass accounts (mandatory)

1. **Create two** cloud-only Global Administrator accounts. Not federated. Not synced.
2. Strong randomly-generated password (32+ characters), printed and stored in a sealed envelope in two separate physical locations.
3. **Register one or two FIDO2 keys per account** (redundant hardware).
4. **Exclude from every Conditional Access policy**, including the catch-all MFA policy.
5. **Configure Azure Monitor / Sentinel alerts** that fire on **any** sign-in by either account.
6. **Test sign-in once per quarter** to confirm the credentials still work.

> [!WARNING]
> Without two functional break-glass accounts, a misconfigured CA policy, an admin's lost FIDO key, or a malicious PIM lockout can leave the tenant unrecoverable. This is non-negotiable.

### Baseline tooling

Install before any change:

| Tool | Why |
|---|---|
| **Microsoft Graph PowerShell SDK** | Every script in this handbook depends on it — see [05-powershell-essentials.md](05-powershell-essentials.md) |
| **Maester** ([maester.dev](https://maester.dev)) | Pester-based test framework that audits Entra hardening against CIS / SCB benchmarks |
| **CISA ScubaGear** ([github.com/cisagov/ScubaGear](https://github.com/cisagov/ScubaGear)) | CISA-published baseline assessment — HTML report graded against SCB |
| **Microsoft Sentinel workspace** | Receives diagnostic settings for forensic retention beyond 30 days |

### Discovery — what does the tenant look like today?

Run the discovery commands before changing anything. You cannot defend what you have not inventoried.

```powershell
Connect-MgGraph -Scopes @(
    "Directory.Read.All", "Policy.Read.All",
    "AuditLog.Read.All", "RoleManagement.Read.Directory"
)

# Tenant identity
Get-MgContext | Select Account, TenantId

# Privileged role inventory — who has tier-0 standing
$tier0Roles = @("Global Administrator", "Privileged Role Administrator",
                "Privileged Authentication Administrator", "Security Administrator",
                "Conditional Access Administrator", "User Access Administrator")
foreach ($r in $tier0Roles) {
    $roleId = (Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq '$r'").Id
    $count = (Get-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq '$roleId'").Count
    Write-Host "$r : $count standing assignments"
}

# Conditional Access policies (count, state)
Get-MgIdentityConditionalAccessPolicy | Group-Object State |
    Select Name, Count

# Run the read-only hardening audit script
./scripts/Get-EntraHardeningReport.ps1 -OutputPath ./reports/baseline.json
```

---

## Phase 1 — Fundamental hardening (Day 1-3)

Apply the 12 items in [04-hardening-checklist.md](04-hardening-checklist.md). Compressed view:

| # | What | Effort |
|---|---|---|
| 1 | Disable Security Defaults (after CA01-03 are live) | Low |
| 2 | Restrict user consent to verified-publisher low-impact only | Low |
| 3 | Disable user self-service (tenants, app registrations, security groups) | Low |
| 4 | Inventory and reduce standing Global Admin assignments | High (people work) |
| 5 | Enable Identity Protection (P2 required) | Low |
| 6 | Disable legacy per-user MFA, migrate to CA | Medium |
| 7 | Block SMS and voice MFA for administrators | Low |
| 8 | Restrict Microsoft 365 group creation | Medium |
| 9 | Configure named locations (trusted IPs, allowed countries) | Low |
| 10 | Configure cross-tenant access settings | Medium |
| 11 | Enable access reviews on all privileged role memberships | Medium |
| 12 | Diagnostic settings → forward all 8 log categories to Log Analytics | Low |

> [!TIP]
> The two items most teams forget: **item 12** (the diagnostic categories `NonInteractiveUserSignInLogs` and `ServicePrincipalSignInLogs` are off by default — turn them on) and **item 11** (the access review default "If reviewers do not respond → No change" is the silent failure pattern; set it to **Remove access**).

---

## Phase 2 — Conditional Access (Day 3-14)

Deploy the 15-policy baseline from [01-conditional-access-baseline.md](01-conditional-access-baseline.md) in this exact order:

| Day | Policies to ship (in report-only) | Why this grouping |
|---|---|---|
| Day 3 | CA01 (legacy auth block), CA03 (mandatory MFA) | Foundation — must precede everything else |
| Day 4 | CA02 (admin phishing-resistant MFA), CA09 (block high-risk users) | Tier-0 protection |
| Day 6 | CA04 (block from non-allowed countries), CA11 (MFA on med/high risk) | Geo + risk-based |
| Day 8 | CA05, CA06 (device compliance for admins / sensitive apps) | Device-bound access |
| Day 10 | CA07 (mobile MAM), CA08 (block device code), CA13 (no persistent browser) | Mobile + session hardening |
| Day 12 | CA10 (force pwd change on user risk), CA14 (sign-in frequency), CA15 (app-enforced restrictions) | Session + recovery |
| Day 14 | CA12 (workload identity CA) — requires Workload ID license | Optional final layer |

### Per-policy ritual

For every policy you ship:

1. Create in **report-only** state with the assignments and conditions from the chapter
2. **Wait one week minimum**
3. Review **Sign-in logs → Conditional Access → Policy = [Name]** for unexpected results
4. **Flip to On** only after zero unexpected blocks confirmed
5. **Document the exclusions** in the policy description field

> [!WARNING]
> Never ship two new policies in the same `git commit` of the tenant. If something breaks tomorrow, you need to know which one caused it.

---

## Phase 3 — Privileged Identity Management (Day 7-21)

Apply [02-pim-playbook.md](02-pim-playbook.md). Cascade in tiers:

### Tier-0 first (Day 7-10)

| Role | Eligible setting | Active setting |
|---|---|---|
| Global Administrator | Activation: 1h, phishing-resistant MFA, approval by 2 distinct approvers, justification + ticket | Permanent assignments: **break-glass only** (max 2) |
| Privileged Role Administrator | Activation: 1h, phishing-resistant MFA, approval, justification | Permanent: 0 |
| Privileged Authentication Administrator | Activation: 1h, phishing-resistant MFA, approval, justification | Permanent: 0 |
| Security Administrator | Activation: 2h, phishing-resistant MFA, approval, justification | Permanent: 0 |

### Tier-1 (Day 10-14)

Conditional Access Administrator, User Access Administrator (Azure RBAC), Application Administrator, Cloud Application Administrator, Authentication Administrator. Activation 4h, MFA-on-activation, justification required, approval optional.

### Tier-2 (Day 14-21)

Helpdesk Administrator, Reports Reader, Compliance Administrator, etc. Activation 8h (default), MFA-on-activation, justification required.

### PIM for Azure resources (Day 14-21)

Repeat the same tiering for **PIM for Azure resources** (not the same system as PIM for Entra roles). Common scope: Owner and Contributor at subscription and management-group level.

> [!WARNING]
> The single most-missed PIM setting: **role activation requirement = Microsoft Entra authentication strength → Phishing-resistant MFA**, NOT the generic "Multi-factor authentication" option. The latter accepts a cached MFA claim from the user's initial sign-in; the former forces a fresh phishing-resistant challenge at activation time.

---

## Phase 4 — Detection & SIEM (Day 14-30)

Apply [06-troubleshooting-kql.md](06-troubleshooting-kql.md). The work:

### 4a. Diagnostic settings (already covered in item 12 — verify)

All 8 categories forwarded to Log Analytics:
- `SignInLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`
- `AuditLogs`, `ProvisioningLogs`
- `RiskyUsers`, `UserRiskEvents`

### 4b. Sentinel connectors

| Connector | What it ingests |
|---|---|
| Microsoft Entra ID | All 8 categories above |
| Microsoft Defender XDR | Identity attack disruption signals, AiTM detections |
| Microsoft Defender for Cloud Apps | OAuth app risk, anomalous app behavior |

### 4c. Deploy the 12 KQL queries from chapter 06

Either as scheduled Sentinel analytics rules (recommended) or as workbook tiles. Priority order:

| Priority | KQL query (from ch.06) | Why first |
|---|---|---|
| P0 | Q4 — AiTM token replay detection | Active threat in 2026 |
| P0 | Q8 — Tier-0 PIM activations audit | Audit trail of privilege use |
| P0 | Q9 — New OAuth consent grants | Consent phishing detection |
| P1 | Q3 — High/medium sign-in risk | Identity Protection signal |
| P1 | Q7 — Legacy authentication still in use | Validate CA01 enforcement |
| P1 | Q10 — New MFA methods registered | Post-compromise persistence indicator |
| P2 | Q5 — SP sign-ins from new countries | Workload identity baseline drift |
| P2 | Q11 — Password spray pattern by IP | Active credential attack |

### 4d. Deploy the Sentinel KQL hunting query

`scripts/Detect-AiTMSignals.kql` — schedule as an analytics rule, or run on-demand during incident response.

---

## Continuous operations

### Quarterly

| Activity | What | Chapter |
|---|---|---|
| Access reviews execute | All PIM eligible + active assignments, role-assignable groups, app permissions. **"If reviewers do not respond → Remove access"** + **"Auto-apply → Enabled"** | [02 §Access reviews](02-pim-playbook.md) |
| Hardening audit | Re-run `scripts/Get-EntraHardeningReport.ps1`, diff against last quarter | [04](04-hardening-checklist.md) |
| Break-glass test | Sign in with each break-glass account, confirm alerts fired correctly | [§ Phase 0](#phase-0--prerequisites) |
| CA exclusion audit | `scripts/Get-ConditionalAccessReport.ps1` → review exclusion drift | [01](01-conditional-access-baseline.md) |

### Monthly

| Activity | What |
|---|---|
| Tier-0 activation review | Pull last 30 days of PIM activations of tier-0 roles, validate against tickets |
| New service principals review | Any SP created in the last 30 days from an unverified publisher → review and either revoke or document |
| Risky users summary | Identity Protection report → close investigations for resolved risk, escalate stuck ones |

### Per incident

Run the relevant runbook from [03-incident-runbooks.md](03-incident-runbooks.md):

- **AiTM** → Runbook 1
- **Token theft (post-auth)** → Runbook 2
- **Consent phishing** → Runbook 3
- **Service principal compromise** → Runbook 4

---

## Recurring gotchas — read once, never forget

> [!WARNING]
> **The 10 most common mistakes**, in priority order:
>
> 1. No break-glass accounts → one CA misconfig away from tenant lockout
> 2. Security Defaults *and* Conditional Access both enabled at the same time → unpredictable behavior
> 3. Generic "MFA" on PIM activation instead of "Authentication Strength → Phishing-resistant" → MFA theater
> 4. Access reviews default "No change" if reviewers do not respond → silent failure
> 5. `NonInteractiveUserSignInLogs` and `ServicePrincipalSignInLogs` not forwarded to SIEM → invisible token replay and SP abuse
> 6. CA policies shipped directly to On without report-only → users locked out within minutes
> 7. Standing Global Admins (5+) instead of break-glass + PIM eligibles → privilege escalation surface
> 8. Legacy per-user MFA still on → CA assignments and exclusions silently bypassed
> 9. User consent left at default → consent phishing succeeds without admin awareness
> 10. SMS / voice MFA registered for admins → AiTM phishing succeeds against phishing-non-resistant methods

---

## License inventory cheat-sheet

What you need per feature, condensed:

| You want to use | License (per affected user) |
|---|---|
| Conditional Access | Microsoft Entra ID P1 |
| Identity Protection (sign-in/user risk) | Microsoft Entra ID P2 |
| PIM (any role) | Microsoft Entra ID P2 |
| Access Reviews | Microsoft Entra ID P2 or ID Governance |
| Entitlement Management | Microsoft Entra ID P2 or ID Governance |
| Lifecycle Workflows | Microsoft Entra ID Governance |
| Conditional Access for Workload Identities | Microsoft Entra Workload ID |
| Authentication Strength (granular MFA methods) | Microsoft Entra ID P1 |
| Token Protection (session-bound tokens) | Microsoft Entra ID P1 (verify GA status) |

---

## Next chapters by depth

If this checklist is your first contact with the handbook:

1. **Read first**: [04-hardening-checklist.md](04-hardening-checklist.md) — the 12 defaults to fix
2. **Read second**: [01-conditional-access-baseline.md](01-conditional-access-baseline.md) — the 15 policies
3. **Bookmark**: [05-powershell-essentials.md](05-powershell-essentials.md) and [06-troubleshooting-kql.md](06-troubleshooting-kql.md) — daily operational reference
4. **Keep handy**: [03-incident-runbooks.md](03-incident-runbooks.md) — when (not if) something happens
