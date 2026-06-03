# Troubleshooting & KQL Reference

> Sign-in logs, AADSTS error codes, and the 12 KQL hunting queries that solve 80% of identity tickets.

---

## Sign-in log anatomy

Microsoft Entra ID produces five distinct sign-in log streams. Most teams only look at the first one, which is why they miss most of the interesting events.

| Stream | What it contains | Where it shows in portal |
|---|---|---|
| **Interactive user sign-ins** | A human typed credentials | Sign-in logs → User sign-ins (interactive) |
| **Non-interactive user sign-ins** | Token refresh, app-on-behalf-of, silent SSO | Sign-in logs → User sign-ins (non-interactive) |
| **Service principal sign-ins** | Daemon apps using client credentials | Sign-in logs → Service principal sign-ins |
| **Managed identity sign-ins** | Azure resources authenticating with their MI | Sign-in logs → Managed identity sign-ins |
| **ADFS sign-ins** | Federated tenants with on-prem ADFS | Sign-in logs → ADFS sign-ins |

> [!IMPORTANT]
> When a user says "I can't sign in" and the interactive log shows no failure, check the non-interactive stream. Token refresh failures and silent SSO errors hide there. The diagnostic settings category `NonInteractiveUserSignInLogs` must be enabled for Sentinel/Log Analytics to receive them.

## Triage flow — "user can't sign in"

```
                  User reports failure
                          |
              +-----------+-----------+
              v                       v
       Interactive log?         Non-interactive log?
              |                       |
              +-----------+-----------+
                          v
                  Error code AADSTS?
                          |
              +-----------+-----------+
              v                       v
        Status = success?        Status = failure?
              |                       |
        Check session             Decode error code
        controls                  (see table below)
              |                       |
        Check CAE events          Check Conditional
        (token revoked)           Access result
                                  (which policy?)
```

## AADSTS error codes — the top 20

The full list is in the Microsoft Learn AADSTS error reference. These are the codes you will actually see.

| Code | Meaning | First check |
|---|---|---|
| `AADSTS50034` | User does not exist in directory | UPN typo, or user from a different tenant trying to sign in |
| `AADSTS50053` | Account locked due to invalid sign-ins | Smart Lockout triggered, wait or unlock |
| `AADSTS50056` | Invalid or null password | Password reset needed |
| `AADSTS50057` | User account disabled | `accountEnabled = false` in directory |
| `AADSTS50058` | Application not consented by user | Admin consent missing or user consent disabled (intentional after hardening #2) |
| `AADSTS50076` | MFA required but not satisfied | CA policy fired, MFA challenge incomplete |
| `AADSTS50105` | Signed-in user not assigned to application | Enterprise app requires user assignment, user is not assigned |
| `AADSTS50126` | Invalid username or password | Standard wrong credentials |
| `AADSTS50158` | External security challenge not satisfied | Identity Protection blocked due to risk |
| `AADSTS500011` | Resource principal not found in tenant | App/SP missing or deleted |
| `AADSTS530002` | Compliant device required | CA policy on device compliance, device not compliant |
| `AADSTS530003` | Hybrid Azure AD-joined device required | CA policy requires hybrid join (device must be managed) |
| `AADSTS53000` | Device is not in required device state | Generic 530xx device-state failure — open the sign-in log to see the specific sub-requirement that failed |
| `AADSTS700016` | Application not found in tenant | App not in tenant (multi-tenant app not consented) |
| `AADSTS700082` | Refresh token expired due to inactivity | Long-unused account; user signs in again normally |
| `AADSTS70008` | Refresh token expired | Forced sign-in needed |
| `AADSTS90072` | Pass-through MFA configuration issue | ADFS federated tenant, MFA not flowing |
| `AADSTS90100` | Login is invalid for federated tenant | Federation issue, check ADFS or external IdP |
| `AADSTS900561` | Endpoint method not supported | Old client or unsupported flow (often legacy auth being blocked — CA01) |
| `AADSTS9002313` | Invalid token issuer | Token from wrong tenant or fake issuer |

> [!TIP]
> Microsoft maintains a searchable AADSTS error tool at [https://login.microsoftonline.com/error](https://login.microsoftonline.com/error). Paste any AADSTS code, get the documentation.

## The 12 KQL queries

These run against the `SigninLogs`, `AuditLogs`, and related tables in a Log Analytics workspace receiving Entra diagnostic settings.

### Q1 — All failed sign-ins for a user in the last 24h

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where UserPrincipalName == "user@contoso.com"
| where ResultType != 0
| project TimeGenerated, AppDisplayName, IPAddress, ResultType, ResultDescription,
          ConditionalAccessStatus, ConditionalAccessPolicies
| order by TimeGenerated desc
```

### Q2 — Which Conditional Access policy blocked a specific sign-in

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where UserPrincipalName == "user@contoso.com"
| where ConditionalAccessStatus == "failure"
| mv-expand caPolicy = ConditionalAccessPolicies
| where tostring(caPolicy.result) == "failure"
| project TimeGenerated, AppDisplayName, IPAddress,
          PolicyName = tostring(caPolicy.displayName),
          PolicyResult = tostring(caPolicy.result),
          EnforcedGrantControls = tostring(caPolicy.enforcedGrantControls)
```

### Q3 — Sign-ins with sign-in risk = High or Medium

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where RiskLevelAggregated in ("medium", "high")
| project TimeGenerated, UserPrincipalName, IPAddress, Location, RiskLevelAggregated,
          RiskState, RiskEventTypes_V2, AppDisplayName
| order by TimeGenerated desc
```

### Q4 — Detect AiTM session token replay (same user, two distant IPs)

```kql
let window = 5m;
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, IPAddress, Location, UserAgent, AppDisplayName
| summarize SignInCount = count(),
            IPs = make_set(IPAddress),
            UserAgents = make_set(UserAgent),
            Apps = make_set(AppDisplayName)
            by UserPrincipalName, bin(TimeGenerated, window)
| where array_length(IPs) > 1 and array_length(UserAgents) > 1
| order by TimeGenerated desc
```

### Q5 — Service principal sign-ins from new countries

```kql
let baseline = AADServicePrincipalSignInLogs
| where TimeGenerated between (ago(30d) .. ago(7d))
| summarize KnownCountries = make_set(LocationDetails.countryOrRegion) by ServicePrincipalName;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d)
| extend Country = tostring(LocationDetails.countryOrRegion)
| join kind=inner baseline on ServicePrincipalName
| where Country !in (KnownCountries)
| project TimeGenerated, ServicePrincipalName, IPAddress, Country, ResultType
| order by TimeGenerated desc
```

### Q6 — Top failed sign-ins by error code (where to focus remediation)

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType != 0
| summarize Count = count(), Users = dcount(UserPrincipalName)
            by ResultType, ResultDescription
| order by Count desc
| take 20
```

### Q7 — Legacy authentication still in use (should be zero post-CA01)

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where ClientAppUsed in ("Exchange ActiveSync", "Authenticated SMTP", "POP",
                          "IMAP", "Other clients", "Exchange Web Services",
                          "Exchange Online PowerShell", "AutoDiscover",
                          "Offline Address Book", "Reporting Web Services")
| summarize Count = count() by UserPrincipalName, ClientAppUsed, AppDisplayName
| order by Count desc
```

### Q8 — Privileged role activations (PIM audit)

```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName == "Add member to role completed (PIM activation)"
| extend RoleName = tostring(TargetResources[0].displayName)
| where RoleName in ("Global Administrator", "Privileged Role Administrator",
                     "Privileged Authentication Administrator", "Security Administrator",
                     "Conditional Access Administrator", "User Access Administrator")
| project TimeGenerated, RoleName,
          Actor = tostring(InitiatedBy.user.userPrincipalName),
          Justification = tostring(AdditionalDetails[0].value)
| order by TimeGenerated desc
```

### Q9 — New OAuth consent grants (consent phishing detection)

```kql
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName in ("Consent to application", "Add app role assignment grant to user")
| extend AppName = tostring(TargetResources[0].displayName)
| extend ConsentedBy = tostring(InitiatedBy.user.userPrincipalName)
| extend ModifiedProps = TargetResources[0].modifiedProperties
| project TimeGenerated, AppName, ConsentedBy, ModifiedProps, OperationName
| order by TimeGenerated desc
```

### Q10 — Users adding new MFA methods (post-incident persistence check)

```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ("User registered security info",
                          "Admin registered security info",
                          "User registered all required security info",
                          "Update user")
| where Result == "success"
| project TimeGenerated, OperationName,
          Actor = tostring(InitiatedBy.user.userPrincipalName),
          Target = tostring(TargetResources[0].userPrincipalName),
          Details = AdditionalDetails
| order by TimeGenerated desc
```

### Q11 — Sign-in failures grouped by IP (potential password spray)

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in (50126, 50053, 50056, 50057)  // wrong password / lockout
| summarize Targets = dcount(UserPrincipalName),
            Attempts = count(),
            UniqueErrors = make_set(ResultType)
            by IPAddress, Location
| where Targets > 5
| order by Targets desc
```

### Q12 — Risky users summary (Identity Protection feed)

```kql
AADRiskyUsers
| where TimeGenerated > ago(7d)
| where RiskLevel in ("high", "medium")
| where RiskState in ("atRisk", "confirmedCompromised")
| project TimeGenerated, UserPrincipalName, RiskLevel, RiskState, RiskDetail, RiskLastUpdatedDateTime
| order by RiskLastUpdatedDateTime desc
```

## Common troubleshooting patterns

### Pattern 1 — "I just enabled a CA policy and users are locked out"

1. Open Sign-in logs → Failures
2. Filter by **Conditional Access** = Failure
3. Open one failed sign-in → **Conditional Access** tab → identify the failing policy
4. If wrong policy fired: scope or exclusion issue in the policy → review and amend in **Report-only** state first

### Pattern 2 — "User says MFA prompt loops"

1. Sign-in logs → filter by user
2. Check `ResultType` — if `50097`, device authentication required (Hybrid join or compliance missing)
3. If `50079`, MFA must be set up before sign-in (registration policy)
4. If success with repeated entries every few seconds, check session controls (sign-in frequency too aggressive or conflicting policies)

### Pattern 3 — "Service principal stopped working at 3 AM"

1. Service principal sign-in logs → filter by SP name
2. Check `ResultType` — `7000222` means client secret expired
3. Check `ResultType` — `700003` means token issuer mismatch (multi-tenant SP not consented in target tenant)
4. Check Audit logs → `Update application — Certificates and secrets management` to see when the secret expired

### Pattern 4 — "I want to know who deleted user X"

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Delete user"
| where TargetResources[0].userPrincipalName == "deleteduser@contoso.com"
| project TimeGenerated, OperationName,
          Actor = tostring(InitiatedBy.user.userPrincipalName),
          ActorIP = tostring(InitiatedBy.user.ipAddress)
```

### Pattern 5 — "Trace what an admin did during their PIM activation window"

```kql
let activation = AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName == "Add member to role completed (PIM activation)"
| where InitiatedBy.user.userPrincipalName == "admin@contoso.com"
| project ActivationTime = TimeGenerated,
          RoleName = tostring(TargetResources[0].displayName);
AuditLogs
| where TimeGenerated > ago(7d)
| where InitiatedBy.user.userPrincipalName == "admin@contoso.com"
| join kind=inner activation on $left.TimeGenerated > $right.ActivationTime
                              and $left.TimeGenerated < datetime_add('hour', 4, $right.ActivationTime)
| project TimeGenerated, OperationName,
          Target = tostring(TargetResources[0].displayName),
          DuringRoleActivation = RoleName
| order by TimeGenerated asc
```

## Diagnostic settings checklist

For these queries to work, the tenant diagnostic settings must forward all eight log categories to Log Analytics. See [item 12 in the hardening checklist](04-hardening-checklist.md#12-enable-diagnostic-settings--siem-for-all-audit-and-sign-in-logs).

Quick check:

```kql
search "SigninLogs"
| where TimeGenerated > ago(1h)
| count
// If 0 -> diagnostic settings not forwarding SigninLogs

search "AADNonInteractiveUserSignInLogs"
| where TimeGenerated > ago(1h)
| count
// If 0 -> NonInteractiveUserSignInLogs not enabled (the most common gap)

search "AADServicePrincipalSignInLogs"
| where TimeGenerated > ago(1h)
| count
// If 0 -> ServicePrincipalSignInLogs not enabled
```

## References

- [Microsoft Entra sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins) — Microsoft Learn
- [AADSTS error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes) — Microsoft Learn
- [Microsoft Sentinel Entra ID connector](https://learn.microsoft.com/en-us/azure/sentinel/data-connectors/microsoft-entra-id) — Microsoft Learn
- [Microsoft Entra workbook gallery](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/workbook-conditional-access-gap-analyzer) — pre-built KQL dashboards
- [Hunting queries on GitHub — Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel/tree/master/Hunting%20Queries) — community + Microsoft KQL library
