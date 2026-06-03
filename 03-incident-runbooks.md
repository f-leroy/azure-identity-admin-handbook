# Incident Runbooks

> Four identity incident types you will face. What to do in the first 60 minutes.

---

## Runbook structure

Every runbook follows the same five sections:

1. **Recognize** — the signals that tell you this is happening
2. **Contain** — stop the bleeding (first 15 minutes)
3. **Eradicate** — remove attacker persistence (first 60 minutes)
4. **Recover** — restore the user / app
5. **Lessons** — what to fix so this does not happen again

> [!IMPORTANT]
> All runbooks assume Microsoft Entra ID P2 (Identity Protection) and Microsoft Defender XDR are licensed and connected. Without these, several detection and containment steps require manual log analysis instead of automation.

---

## Runbook 1 — AiTM (Adversary-in-the-Middle) phishing

### What it is

The attacker stands up a reverse proxy (Evilginx, Modlishka, Tycoon2FA, EvilProxy) that mirrors the real Microsoft sign-in page. The victim authenticates against the real Microsoft endpoint *through* the proxy. The attacker harvests the resulting **session token** and replays it from their own infrastructure, bypassing the MFA the user already completed.

Microsoft Threat Intelligence reported campaigns affecting 35,000+ users across 13,000+ organizations in April-May 2026 alone, including the "Code of Conduct" phishing campaign and the Tycoon2FA platform-as-a-service operating at industrial scale.

### Recognize

Sign-in log signals (Microsoft Entra portal → Monitoring → Sign-in logs):

- **Same user, same time window, two distant IP addresses** — one legitimate (victim's real IP), one suspicious (attacker's relay)
- **User-Agent mismatch** — the legitimate sign-in shows the victim's browser, the attacker session shows a different browser or version
- **Token issued from one IP, used from another** — the most reliable signal
- **Sign-in risk = Medium or High** with a reason of "Unfamiliar sign-in properties" or "Anomalous Token"
- **MailItemsAccessed audit event** at high volume from an unusual IP (post-compromise)

### Contain (first 15 minutes)

1. **Revoke the user's refresh tokens** immediately:
   ```powershell
   Connect-MgGraph -Scopes "User.RevokeSessions.All"
   Revoke-MgUserSignInSession -UserId user@contoso.com
   ```
   This invalidates all refresh tokens. Existing access tokens remain valid for up to 1 hour. **You cannot revoke access tokens individually.**

2. **Block sign-in for the user account** at the directory level:
   ```powershell
   Update-MgUser -UserId user@contoso.com -AccountEnabled:$false
   ```

3. **Force password reset** at next sign-in:
   ```powershell
   Update-MgUser -UserId user@contoso.com `
       -PasswordProfile @{ ForceChangePasswordNextSignIn = $true; Password = "TempRandomPassword!" }
   ```

### Eradicate (first 60 minutes)

4. **Check for newly registered MFA methods** on the account. AiTM operators frequently add their own authenticator as a persistence backdoor:
   ```powershell
   Get-MgUserAuthenticationMethod -UserId user@contoso.com
   ```
   Remove any method registered around the time of the incident that the user does not recognize. Authenticator app methods registered seconds after a suspicious sign-in are red flags.

5. **Audit mailbox forwarding rules.** AiTM operators set up forwarding rules to exfiltrate ongoing email:
   ```powershell
   Get-InboxRule -Mailbox user@contoso.com | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo }
   Remove-InboxRule -Mailbox user@contoso.com -Identity <rule-id>
   ```

6. **Check OAuth consents the user granted in the last 30 days.** AiTM operators sometimes consent to a malicious app from the compromised session:
   ```powershell
   Get-MgUserOauth2PermissionGrant -UserId user@contoso.com |
       Where-Object { $_.ConsentType -eq "Principal" }
   ```
   Revoke suspicious grants with `Remove-MgOauth2PermissionGrant`.

7. **Check for newly created application passwords or service principals** owned by the user (if user is admin).

### Recover

8. Re-enable account, force password reset, register new MFA via FIDO2 (replacing whatever was abused).
9. Communicate with the user: explain what happened, why their access was revoked, and that they need to use a fresh device or guided re-registration.

### Lessons (post-incident)

- **Enforce phishing-resistant MFA via Conditional Access** (CA02 in [`01-conditional-access-baseline.md`](01-conditional-access-baseline.md)) for the affected user group.
- **Enable Token Protection session control** (preview at the time of writing — verify GA status).
- **Roll out FIDO2 / Windows Hello for Business** as the default authentication method.
- **Subscribe to Defender XDR Attack Disruption**, which automatically applies mitigations (forces password reset, disables account) when AiTM is detected with high confidence.

---

## Runbook 2 — Token theft (post-authentication)

### What it is

The attacker obtains a valid access or refresh token via malware (info-stealer), an unmanaged device, a browser session leak, or an abusive OAuth grant. Unlike AiTM, the user never sees a phishing page — the token is stolen from a legitimately authenticated session.

### Recognize

- **Sign-in from a new IP/device using an existing token** without a new authentication event
- **Sign-in risk = "Anomalous Token" or "Token issuer anomaly"**
- **Sign-in success without an MFA challenge in a context where MFA should have been required** — strong signal of token replay
- **Browser User-Agent mismatch** between the original sign-in and subsequent activity

### Contain

Same as AiTM containment: revoke refresh tokens, disable account, force password reset. Then:

```powershell
# Revoke all refresh tokens AND continuous access evaluation propagation
Revoke-MgUserSignInSession -UserId user@contoso.com
```

> [!IMPORTANT]
> Token revocation propagation. Refresh token revocation is immediate, but **existing access tokens remain valid until expiry** (default 1 hour, or up to 28 hours under CAE long-lived sessions). With **Continuous Access Evaluation (CAE)** enabled in your tenant, the following critical events trigger near-real-time token revocation (up to 15 min latency on event propagation; instant for IP-location policy) for CAE-aware applications (Exchange, SharePoint, Teams, Graph):
>
> - User account deactivation or deletion
> - Password reset or change
> - MFA enabled for the user
> - Network location change (instant enforcement, no 15-min latency)
> - Admin revocation of all refresh tokens (the `Revoke-MgUserSignInSession` call above)
> - High user risk detected by Identity Protection (except SharePoint Online)
>
> Without CAE, or for non-CAE-aware applications, you wait until existing access tokens expire.

### Eradicate

- Identify the device/host where the token leaked (Endpoint advanced hunting → process injection, suspicious browser extensions, info-stealer indicators).
- Isolate the device via Microsoft Defender for Endpoint if confirmed compromised.
- Rotate any secrets the user had access to during the token's validity window.

### Lessons

- **Token Protection (binding tokens to a device)** in Conditional Access session controls.
- **Compliant device requirement** in Conditional Access for the affected app (CA05/CA06).
- **Endpoint protection coverage** — token theft via info-stealer means EDR is missing or evaded.

---

## Runbook 3 — Consent phishing (illicit consent grant)

### What it is

The attacker tricks a user into clicking an OAuth consent prompt for a malicious application. The user "signs in with Microsoft" to a third-party app and grants delegated permissions (Mail.Read, Files.Read.All, Calendars.ReadWrite, etc.). No password is stolen. No MFA is bypassed. The attacker obtains a refresh token tied to those permissions and uses it to exfiltrate data on the user's behalf.

### Recognize

- **New OAuth grant** appears under Microsoft Entra → Enterprise applications → User consent (Microsoft Entra audit log: `Consent to application`)
- **Unfamiliar application name** — often impersonating legitimate brand names (e.g., "Microsoft Office HD")
- **Permissions consented** include high-risk delegated scopes (Mail.Read, Files.ReadWrite.All, offline_access)
- **Application reply URL** points to an unknown domain
- **Sign-in to the suspicious app** from many users in a short period

### Contain

1. **Disable the malicious enterprise application:**
   ```powershell
   $app = Get-MgServicePrincipal -Filter "displayName eq 'Microsoft Office HD'"
   Update-MgServicePrincipal -ServicePrincipalId $app.Id -AccountEnabled:$false
   ```

2. **Revoke all delegated permission grants for this app:**
   ```powershell
   Get-MgOauth2PermissionGrant -Filter "clientId eq '$($app.Id)'" |
       ForEach-Object { Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $_.Id }
   ```

3. **Revoke refresh tokens for all users who consented:**
   ```powershell
   # Get list of users who consented to the malicious app
   $consents = Get-MgOauth2PermissionGrant -Filter "clientId eq '$($app.Id)'"
   $consents | ForEach-Object { Revoke-MgUserSignInSession -UserId $_.PrincipalId }
   ```

### Eradicate

4. **Block re-consent** by hardening tenant-wide user consent settings:
   - Microsoft Entra → Enterprise applications → Consent and permissions
   - **User consent settings → Do not allow user consent**, or restrict to **verified publishers, low-impact permissions**
5. **Enable admin consent workflow** so users can request access but cannot grant directly.
6. **Audit other suspicious enterprise applications** registered in the last 30 days using `Get-MgServicePrincipal -Filter "createdDateTime ge ..."`.

### Lessons

- **Disable user consent globally**, force admin consent workflow.
- **Permission Classifications**: only allow user consent to "low-impact" classifications (User.Read, openid, profile).
- **Verified Publisher requirement**: only allow consent to apps from publishers Microsoft has verified.
- **Defender for Cloud Apps** OAuth app governance detects risky app consent at scale.

---

## Runbook 4 — Service Principal compromise

### What it is

A service principal (workload identity) is abused, either via:
- A leaked client secret or certificate (e.g., pushed to GitHub)
- An attacker creating a new credential on an existing SP (post-compromise persistence — Storm-0558 pattern)
- An attacker adding themselves as an owner of an SP

The SP has its own permissions (often broad — Mail.Read.All, Directory.Read.All, etc.) and operates outside of Conditional Access by default unless Workload Identities Premium is licensed.

### Recognize

- **New client secret or certificate added** to a service principal (Audit log: `Update application — Certificates and secrets management`)
- **New owner added** to a service principal
- **Service principal sign-in from a new IP/country** (Sign-in logs → Service principal sign-ins)
- **Unusual permission consent grants** to a service principal
- **High-volume Graph API calls** from the service principal (Microsoft Defender XDR advanced hunting)

### Contain

1. **Remove all credentials from the service principal:**
   ```powershell
   $sp = Get-MgServicePrincipal -ServicePrincipalId <sp-id>
   # Remove all password credentials (client secrets)
   $sp.PasswordCredentials | ForEach-Object {
       Remove-MgServicePrincipalPassword -ServicePrincipalId $sp.Id -KeyId $_.KeyId
   }
   # Remove all certificate (key) credentials.
   # NOTE: Remove-MgServicePrincipalKey requires a JWT 'proof of possession'
   # generated with one of the EXISTING keys before removal — this is a
   # Microsoft anti-tampering control. In an incident scenario where you
   # do not control the keys, the practical path is to disable the SP
   # (step 2 below) and remediate the credentials via the portal under
   # 'App registrations > Certificates & secrets', or rotate them by
   # adding a new credential first and then removing the old ones.
   $sp.KeyCredentials | ForEach-Object {
       # Replace <jwt-proof> with a proof JWT signed with an existing key
       Remove-MgServicePrincipalKey -ServicePrincipalId $sp.Id -KeyId $_.KeyId -Proof "<jwt-proof>"
   }
   ```

2. **Disable the service principal:**
   ```powershell
   Update-MgServicePrincipal -ServicePrincipalId $sp.Id -AccountEnabled:$false
   ```

### Eradicate

3. **Audit recent activity** for the SP via Microsoft Graph activity logs and any application-specific logs (Exchange MailItemsAccessed, SharePoint FileAccessed, etc.).
4. **Check ownership of related applications** — attackers add themselves as owners as a persistence mechanism.
5. **Review consent grants** to the SP and revoke anything the application does not legitimately need.

### Lessons

- **Workload Identities Premium** — apply Conditional Access to service principals (CA12 in baseline).
- **Federated credentials** instead of secrets where possible (GitHub OIDC, AKS workload identity).
- **Secret scanning** in source control (GitHub Advanced Security, Defender for DevOps).
- **Defender for Cloud Apps** OAuth governance detects SP credential abuse patterns.
- **Service principal sign-in monitoring** — most teams forget SPs even produce sign-in logs.

---

## Cross-cutting tooling

Three tools that pay for themselves on the first incident:

| Tool | What it gives you |
|---|---|
| **Microsoft Defender XDR Attack Disruption** | Automatic mitigation for known AiTM, BEC, and identity compromise patterns. Disables accounts and forces password reset without analyst action when high-confidence detection fires. |
| **Microsoft Sentinel + UEBA** | Behavior baselining per user/SP. Detects anomalous sign-in patterns that signature-based detection misses. |
| **Microsoft Entra Identity Protection** | Risk-based detections (leaked credentials, atypical travel, anomalous token, etc.) fed into Conditional Access. The risk scoring referenced by CA09/CA10/CA11 comes from here. |

## References

- [Defending against evolving identity attack techniques](https://www.microsoft.com/en-us/security/blog/2025/05/29/defending-against-evolving-identity-attack-techniques/) — Microsoft Security Blog
- [Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/) — Microsoft Security Blog
- [Breaking the code: Multi-stage 'code of conduct' phishing](https://www.microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise/) — Microsoft Security Blog (May 2026)
- [Protecting tokens in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/devices/protecting-tokens-microsoft-entra-id) — Microsoft Learn
- [Continuous Access Evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation) — Microsoft Learn
- [Microsoft Threat Intelligence — actor naming](https://learn.microsoft.com/en-us/unified-secops-platform/microsoft-threat-actor-naming) — Microsoft Learn
- [AzureAD-Attack-Defense — AiTM playbook](https://github.com/Cloud-Architekt/AzureAD-Attack-Defense/blob/main/Adversary-in-the-Middle.md) — Community reference (Thomas Naunheim)
