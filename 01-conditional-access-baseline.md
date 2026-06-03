# Conditional Access Baseline

> 15 policies every production Microsoft Entra ID tenant should ship. Report-only first, enforced after one week minimum.

---

## Deployment principles

Read this before creating a single policy.

1. **Report-only mode for one week minimum.** Every new policy. No exceptions. Review the sign-in logs `Conditional Access > Report-only` column and confirm zero unexpected blocks before flipping to **On**.
2. **Maintain a break-glass account excluded from every policy.** Two of them, ideally. Cloud-only, FIDO2-secured, long random password in a sealed envelope, monitored for sign-ins.
3. **Use named locations and assignment groups, never user lists.** Hard-coded users do not survive offboarding.
4. **One change at a time.** If a sign-in breaks after enabling policy 7, you need to know which one.
5. **Document the assignment exclusions in the policy description field.** Future you will not remember why `Service Account X` is excluded from MFA.

> [!WARNING]
> Microsoft Security Defaults and Conditional Access are mutually exclusive. The moment you create your first CA policy, disable Security Defaults at the tenant level. Otherwise both run and your CA policies may not behave as expected.

## The 15 policies

Policies are numbered by **deployment order**. Do not reorder.

### CA01 — Block legacy authentication

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | All cloud apps |
| Client apps | **Exchange ActiveSync clients** + **Other clients** |
| Grant | **Block access** |

**Why first.** Microsoft analysis shows over 99% of password spray attacks use legacy auth protocols (IMAP, POP3, SMTP basic, older Office). Blocking legacy auth removes the entire attack surface for these protocols. If anything breaks after enabling this policy, you have found shadow IT.

**Common exclusions.** Almost none. Modern apps speak modern auth. If you find a legacy dependency, treat it as technical debt with a deadline.

### CA02 — Require MFA for all administrators

| Setting | Value |
|---|---|
| Users | Directory role assignment → all privileged roles (Global Admin, Privileged Role Admin, Conditional Access Admin, Security Admin, etc.) |
| Cloud apps | All cloud apps |
| Grant | Require authentication strength → **Phishing-resistant MFA** |

**Why.** Admins are tier-0. SMS and voice MFA are bypassed by AiTM phishing kits at scale (Tycoon2FA, EvilProxy). Phishing-resistant authentication strength enforces FIDO2 / Windows Hello / certificate-based auth.

**Common pitfall.** Without phishing-resistant MFA, an admin's MFA session token can be relayed in real time by an AiTM proxy and replayed against admin endpoints.

### CA03 — Mandatory MFA for all users (Microsoft mandate)

| Setting | Value |
|---|---|
| Users | All users (exclude break-glass) |
| Cloud apps | All cloud apps |
| Grant | Require multifactor authentication |

**Why.** Microsoft has been enforcing mandatory MFA for Azure portal sign-ins since 2024 via the "Mandate MFA" rollout. Even without that, this is the floor of any 2026 baseline.

**Note.** This policy uses the lower bar (any MFA method) compared to CA02 (phishing-resistant only). Tiering matters: admins get phishing-resistant, all users get at least *some* MFA.

### CA04 — Block sign-ins from unsupported countries

| Setting | Value |
|---|---|
| Users | All users (exclude break-glass, travelers group if relevant) |
| Cloud apps | All cloud apps |
| Conditions | Locations → Include = `All locations`, Exclude = `Trusted` + `Travel-Approved-Countries` named location |
| Grant | **Block access** |

**Why.** Most organizations operate in 5-20 countries. Sign-ins from the other 180+ are noise or attack. Implement as **block from all locations except trusted** rather than block-list to handle new threat origins automatically.

**Named locations to define first:**
- `Corporate trusted IPs` — egress ranges of your offices and VPN
- `Allowed countries` — the countries where you have employees
- `High-risk countries` — optional, for sensitive apps

### CA05 — Require compliant or hybrid-joined device for admins

| Setting | Value |
|---|---|
| Users | All privileged role members |
| Cloud apps | All cloud apps |
| Grant | Require device to be marked as compliant **OR** Hybrid Azure AD joined |

**Why.** An admin signing in from an unmanaged personal laptop is a privileged escalation waiting to happen. Combined with CA02 (phishing-resistant MFA), this enforces the Privileged Access Workstation (PAW) pattern.

### CA06 — Require compliant device for high-risk apps

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | Office 365 Exchange Online, SharePoint, Teams, Azure Management, Microsoft Graph (specific apps with sensitive data) |
| Grant | Require device to be marked as compliant **OR** Hybrid Azure AD joined |

**Why.** Move from "any MFA, any device" to "device-bound access" for the apps that contain the crown jewels.

### CA07 — Require app protection policy for mobile access

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | Office 365 |
| Conditions | Device platforms → iOS, Android |
| Grant | Require app protection policy + Require approved client app |

**Why.** Mobile access to corporate mail without MAM (Mobile Application Management) means corporate data on personal devices with no wipe capability. App protection policies enable selective wipe and prevent copy-paste to non-corporate apps.

### CA08 — Block device code flow except where needed

| Setting | Value |
|---|---|
| Users | All users (exclude break-glass + specific approved scenarios) |
| Cloud apps | All cloud apps |
| Conditions | Authentication flows → Device code flow |
| Grant | **Block access** |

**Why.** Device code flow was designed for input-constrained devices (Teams Rooms, signage, IoT). It is also one of the most-abused flows for AiTM-style phishing because the victim authenticates to the *real* Microsoft endpoint and unwittingly authorizes the attacker's device. In 2026, block by default and allow only for documented scenarios.

### CA09 — Block sign-ins from high-risk users

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | All cloud apps |
| Conditions | User risk → **High** |
| Grant | **Block access** |

**Why.** Microsoft Entra ID Protection flags user risk based on offline detections (leaked credentials, threat intel correlation). A high-user-risk signal is an active compromise indicator. Blocking is the minimum.

**Requires.** Microsoft Entra ID P2 license.

### CA10 — Require password change on high user risk

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | All cloud apps |
| Conditions | User risk → **High** |
| Grant | Require multifactor authentication + Require password change |

**Why.** Alternative or complement to CA09 when block is too aggressive. Forces user to reset credentials after risk detection.

### CA11 — Require MFA on medium and high sign-in risk

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | All cloud apps |
| Conditions | Sign-in risk → **Medium**, **High** |
| Grant | Require multifactor authentication |

**Why.** Sign-in risk is a real-time signal (anonymous IP, unfamiliar location, atypical travel). Even users already authenticated may be challenged when a new session shows risk.

### CA12 — Block legacy authentication for service accounts (workload identity)

| Setting | Value |
|---|---|
| Workload identities | Service principals you want to govern |
| Cloud apps | All cloud apps |
| Conditions | Locations → exclude trusted IPs |
| Grant | **Block access** |

**Why.** Workload Identities Premium (Entra Workload ID licensing) lets you apply Conditional Access to service principals. Pin SPs to known IP ranges, block from anywhere else.

**Requires.** Microsoft Entra Workload ID license.

### CA13 — Session control: persistent browser disabled for unmanaged devices

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | All cloud apps |
| Conditions | Filter for devices → exclude managed |
| Session | Persistent browser session → **Never persistent** |

**Why.** Drops the "stay signed in" prompt and session token persistence on shared or BYOD devices.

### CA14 — Session control: sign-in frequency for sensitive sessions

| Setting | Value |
|---|---|
| Users | All users (admins shorter) |
| Cloud apps | Azure portal, Microsoft Graph, Exchange Admin, sensitive apps |
| Session | Sign-in frequency → **1 hour** (admins), **8 hours** (users) |

**Why.** Caps the blast radius of a stolen session token. Forces re-authentication for sensitive apps.

> [!TIP]
> Combine sign-in frequency with **Token Protection** session control (currently in preview for some scenarios) to bind tokens to the device. Tokens become useless if exfiltrated.

### CA15 — Application enforced restrictions for SharePoint and Exchange

| Setting | Value |
|---|---|
| Users | All users |
| Cloud apps | SharePoint Online, Exchange Online |
| Session | Use app enforced restrictions |

**Why.** Lets SharePoint and Exchange apply limited-experience modes (e.g., browser-only access, no download) for unmanaged devices. Requires configuration on the SharePoint side via `Set-SPOTenant` (or equivalent in Exchange admin) — Conditional Access just signals the device state.

---

## Common pitfalls

> [!WARNING]
> **The "admin locked out" classic.** You enforce CA02 (admin phishing-resistant MFA), the admin's FIDO key fails, no break-glass exists, you cannot disable the policy because you cannot sign in. Always have two cloud-only break-glass accounts excluded from every policy and monitored via Azure Monitor alerts on any sign-in.

> [!WARNING]
> **External / guest blast radius.** Most CA policies target `All users`, which includes B2B guests. If your CA02 (admin MFA) hits a guest from a partner tenant, that guest needs to register MFA in *your* tenant. Configure Cross-tenant access settings to trust the partner's MFA claim, or exclude guests from policies where their home tenant already enforces controls.

> [!WARNING]
> **The "All cloud apps" trap.** `All cloud apps` does include the Azure portal, Microsoft Graph, but does *not* include some Microsoft first-party apps that use legacy flows. Verify with sign-in logs after enabling.

## Verifying the baseline

After deployment, run the audit script `scripts/Get-ConditionalAccessReport.ps1` (see [`scripts/`](scripts/)) or manually verify:

```powershell
# List all policies and their state
Connect-MgGraph -Scopes "Policy.Read.All"
Get-MgIdentityConditionalAccessPolicy | Select-Object DisplayName, State, CreatedDateTime |
    Sort-Object DisplayName | Format-Table -AutoSize

# Find policies still in report-only mode
Get-MgIdentityConditionalAccessPolicy | Where-Object State -eq 'enabledForReportingButNotEnforced' |
    Select-Object DisplayName, ModifiedDateTime
```

## References

- [Conditional Access overview](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview) — Microsoft Learn
- [Plan a Conditional Access deployment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access) — Microsoft Learn
- [Conditional Access policy templates](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-common) — Microsoft Learn (Microsoft-managed templates)
- [Microsoft-managed Conditional Access policies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/managed-policies) — Microsoft now ships some default policies automatically
- [Zero Trust identity and device access policies](https://learn.microsoft.com/en-us/security/zero-trust/zero-trust-identity-device-access-policies-common) — Microsoft Learn
- [Authentication methods strength](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths) — Microsoft Learn
