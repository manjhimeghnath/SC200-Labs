# NextGen SOC Operations | Microsoft Sentinel + Defender XDR

**Principal Security Evangelist & SC-200 Architect operating manual**  
**Audience:** L1 analysts, L2 incident responders, L3 hunters/detection engineers, SOC managers, platform engineers, security architects.  
**Purpose:** A GitHub-ready, actionable reference architecture and SOC runbook demonstrating the migration from fragmented SIEM alert queues to unified incident correlation, risk-controlled SOAR, ASIM-normalized hunts and AI-assisted analyst decisions.

> **Lab scenario:** All incidents and targets in this manual refer to **Asterion Global Industries (AGI)**, a **fictional** manufacturing and digital-commerce enterprise operating Microsoft 365, hybrid Entra ID/AD, Azure, AWS, some GCP workloads and a third-party SASE/PAM stack. This is a model operating manual, **not evidence of an actual deployment**. Table names, fields, API integrations and licensing must be verified in the deploying tenant. **Never enable disruptive actions in production without authority, testing and a rollback plan.**

## Contents

1. [Executive transformation narrative](#1-executive-transformation-narrative)
2. [Architecture, prerequisites and responsibilities](#2-architecture-prerequisites-and-responsibilities)
3. [Master SOC runbook matrix](#3-master-soc-runbook-matrix)
4. [KQL and playbook reference patterns](#4-kql-and-playbook-reference-patterns)
5. [KPIs, validation and portfolio proof](#5-kpis-validation-and-portfolio-proof)
6. [Microsoft documentation](#6-microsoft-documentation)

---

## 1. Executive transformation narrative

### Why a legacy alert-queue SOC fails

Legacy SOCs often optimize **number of alerts closed** rather than **attack chains interrupted**. AGI's hypothetical legacy arrangement has independent endpoint, email, firewall, cloud and identity consoles; analysts manually copy indicators, miss cross-product context, maintain static suppressions, and escalate without complete evidence. The most damaging failure isn't merely slow triage: a credential-theft alert, suspicious mailbox activity and an unusual cloud permission change can look unrelated when handled as separate tickets.

**Target operating model:** Microsoft Defender XDR correlates supported Microsoft security signals into richer incidents; Microsoft Sentinel brings additional SIEM-source visibility, security analytics, hunting and SOAR; ASIM normalizes cross-vendor events; MITRE ATT&CK guides prioritized detection validation. AI-assisted summaries may accelerate hypothesis generation, but humans remain accountable for evidence, authorization and disruptive response. [Defender XDR integration](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-365-defender-sentinel-integration) · [Sentinel best practices](https://learn.microsoft.com/en-us/azure/sentinel/best-practices)

| Modernization dimension | Legacy pattern | NextGen target | Operational proof |
|---|---|---|---|
| Detection | Isolated signature alerts | Entity-linked incidents and multi-signal analytics | Validated attack chains detected |
| Context | Analysts pivot across consoles | Defender XDR investigation + Sentinel enrichment | Reduced time to qualified triage |
| Data | Proprietary vendor fields | ASIM parsing for cross-source hunts | One validated hunt spans multiple sources |
| Response | Repeated manual ticket work | Logic Apps enrichment, approval-gated containment | Complete action and rollback audit |
| Engineering | Rules seldom tested | Detection-as-code, Observe/Active promotion | Replayable true/false-positive tests |
| Direction | Reactive closure counts | MITRE-informed coverage + service-risk prioritization | Lower MTTD/MTTR with stable business operations |

### Transformation roadmap: proposed AGI delivery waves

1. **Wave 0: Baseline and ownership.** Inventory exposed critical services, existing incident metrics, health of telemetry, control-plane administrators, escalation contacts and high-impact containment restrictions.
2. **Wave 1: Unify.** Connect Sentinel to the Defender portal; enable Defender XDR integration as applicable; onboard Entra, Azure activity and critical cloud/network feeds. Verify event freshness and incident-sync behavior; eliminate duplicate ticket generation.
3. **Wave 2: Normalize and detect.** Map available sources into ASIM; deploy reviewed scheduled/NRT rules and supported vendor-native detections; annotate MITRE mapping and business criticality; run simulations.
4. **Wave 3: Orchestrate.** Introduce enrichment-only playbooks, then approval-gated reversible control actions; integrate service desk, incident command and change processes.
5. **Wave 4: Proactively hunt and optimize.** Use hypothesis-driven hunts, AI-assisted analyst review where licensed, detection-as-code, failure drills and cost/performance measures. **No invented improvement claims**: establish a baseline before reporting a percentage gain.

**Executive evangelist message:** “Our goal is not fewer alerts at any cost. It is faster, evidence-based containment of verified threats without breaking production, while proving that the controls reduce business risk.”

> **Platform lifecycle:** Microsoft documentation states that Sentinel use in the Azure portal ends after **March 31, 2027**; design the durable operating experience for the Microsoft Defender portal. Query surfaces differ: workspace KQL commonly uses `TimeGenerated`, while Defender advanced hunting uses `Timestamp` for its schema. Validate migration and content compatibility. [Portal guide](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-defender-portal) · [Playbook query migration](https://learn.microsoft.com/en-us/azure/sentinel/transition-logic-app-playbooks)

## 2. Architecture, prerequisites and responsibilities

### 2.1 Integrated architecture

```mermaid
flowchart TD
 A[Entra / M365 / Defender Endpoint / Defender Cloud] --> X[Microsoft Defender XDR incidents]
 B[Azure Activity / AWS / GCP / CEF / SASE / PAM] --> I[Sentinel connectors + analytics workspace]
 I --> N[ASIM parsers and custom normalization]
 N --> D[Scheduled / NRT / TI / anomaly detections]
 X <-->|incident and investigation integration| U[Microsoft Defender portal: unified SOC]
 D --> U
 U --> L[L1 triage + optional AI-assisted summary]
 L --> R[L2 investigation and human approval]
 R --> H[L3 hunts + detection engineering]
 U --> A[Sentinel automation rule]
 A --> P[Logic Apps playbook: enrich + evidence + approval]
 P --> G{Authorized and within scope?}
 G -->|Yes| C[Scoped containment API]
 G -->|No / timeout| E[Escalate without disruptive action]
 C --> V[Verify + rollback readiness + audit]
 H --> T[Detection feedback and ATT&CK validation]
 T --> D
```

**Interpretation:** Logical architecture only, not a promise that every vendor or trigger automatically correlates. AI-generated assessments must include source context and a confidence/uncertainty note; an AI recommendation is **never** the approval credential.

### 2.2 Data connectors and acceptance tests

| Priority / source | Connector or ingestion approach | Validation / assumptions |
|---|---|---|
| P0 Defender XDR | Microsoft Defender portal/Sentinel integration and associated Defender services | Verify incident sync, entities and advanced hunting coverage; avoid re-creating mirrored incidents. Requires appropriate Defender capabilities. |
| P0 Entra ID | Microsoft Entra ID connector, diagnostic sign-in/audit log streams | Verify `SigninLogs` and `AuditLogs` existence/latency; retention and permissions as licensed. |
| P0 Azure administration | Azure Activity connector; Defender for Cloud alerts and relevant resource diagnostics | Test `AzureActivity` operation records and cloud alert routing; avoid double-counting through XDR. |
| P1 AWS | Sentinel AWS S3 connector for CloudTrail/VPC Flow/GuardDuty sources as applicable | Requires S3/SQS/OIDC/IAM setup and correct log format; verify `AWSCloudTrail` in workspace before using queries. |
| P1 GCP | **Assumption: environment-specific** GCP audit/security logs via supported connector/collection path | Inspect Content hub for the deployed GCP connector, mapped table and supported response API; no uniform table name assumed. |
| P1 Firewalls / SD-WAN / SASE | CEF via AMA, Syslog or verified vendor connector | Validate appliance mapping, time sync, parser and unique event ID; actions require vendor-specific APIs. |
| P1 PAM / privileged session | Entra PIM audit + **custom/third-party** PAM ingestion | Check event taxonomy, session IDs, administrative approval network and vendor API availability. |
| P1 Threat intelligence | Supported TI ingestion (for example STIX/TAXII content solution) | Verify indicator freshness, confidence and TTL; never block solely on an unvetted IOC. |
| P2 Asset criticality | Watchlists maintained from CMDB; high-value service and exception records | `SOC_CriticalAssets` and `SOC_ApprovedEgress` are **proposed custom watchlist aliases**, not built-ins. |

**Minimum sign-off:** 24-hour sample has expected source volume, correct UTC timestamps, stable entity keys, documented gaps, connector owner, parsers/retention and access scopes. Do not report a source as covered merely because its connector is enabled. Reference: [Connector deployment](https://learn.microsoft.com/en-us/azure/sentinel/configure-data-connector) · [AWS connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-aws) · [Data collection choices](https://learn.microsoft.com/en-us/azure/sentinel/connect-data-sources).

### 2.3 Analytics rule families

| Rule type | Fit and design caution |
|---|---|
| **Scheduled** | KQL over defined lookup and cadence; handle ingestion delay, deduplication, entity mapping and alert grouping. |
| **Near-real-time (NRT)** | Responsive, minute-oriented query checks for supported query patterns; validate ingestion time before promising latency. |
| **Fusion** | Microsoft-provided multi-stage correlation; not a user-authored arbitrary KQL rule. Review dependencies and incident overlap. |
| **Anomaly / UEBA** | Baseline deviations; use as enrichment unless confirmed by higher-fidelity context. |
| **Threat Intelligence** | Match curated indicators to telemetry; TTL, confidence, indicator context and false-positive handling are mandatory. |
| **Microsoft Security** | Legacy/product-alert creation family and templates where exposed: prefer authoritative Defender XDR incident integration to avoid duplicates. |
| **Defender custom detections** | Evaluate as the preferred unified detection route where eligible; not identical to classic Sentinel scheduled rules. |

Rule families and availability are product/version-dependent; use [Threat detection](https://learn.microsoft.com/en-us/azure/sentinel/threat-detection) and [Microsoft security content configuration](https://learn.microsoft.com/en-us/azure/sentinel/configure-content) as the implementation source of truth.

### 2.4 Watchlists, ASIM and rule hygiene

- `SOC_CriticalAssets`: `SearchKey` = normalized asset ID or hostname; columns `Owner`, `BusinessService`, `Criticality`, `ResponseRestriction`.
- `SOC_ApprovedEgress`: `SearchKey` = exact approved public IPv4 address; columns `Owner`, `Reason`, `ExpiresUTC`, `ChangeRef`. **Use for narrowly scoped enrichment/exclusion only**, not blanket trusted-network bypass.
- `SOC_ChangeWindows`: approved change IDs, accountable owners and expiry; correlate to asset scope before suppressing alerts.
- `SOC_BreakGlassAccounts`: emergency account identifiers; **raise special-oversight incidents**, not suppressions.
- Maintain an expiry review and a second-approver process for exception edits. Never put secrets in a watchlist.
- Prefer ASIM fields/parsers (`_Im_Authentication`, `_Im_Dns`, `_Im_NetworkSession`) for cross-source analytics; confirm parser coverage by source. Ensure parser parameters are used when available. [ASIM](https://learn.microsoft.com/en-us/azure/sentinel/normalization) · [Unifying parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-parsers) · [Watchlist joins](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries).

### 2.5 Tier permissions, safety and escalation

| Role | Allowed work | Restricted work |
|---|---|---|
| L1 triage | Read cases, contextual lookup, accurate notes, evidence preservation, acknowledgement, assignment | No blanket blocking, user disablement, device isolation, mass mail purge or production firewall changes |
| L2 incident response | Advanced scoping, verified incident declaration, preapproved low-risk response, request gated actions | High-risk infrastructure or privileged identity action without designated approval |
| L3 hunting/engineering | Hunting, root cause, malicious persistence cleanup with change/IR governance; detection testing and coding | Unreviewed rule or playbook promotion; irrevocable destructive actions outside change authority |
| SOC duty manager / incident commander | Authorize escalations and business impact communication; coordinate legal, OT, cloud and application owners | Override safety/privacy policy without delegated authority |
| Automation principal | Only narrowly delegated API operations for its approved playbook | Global Administrator, broad Owner or broad tenant consent as a convenience |

**Implementation RBAC:** evaluate Sentinel Reader/Responder/Contributor, Sentinel Playbook Operator, Sentinel Automation Contributor, Logic Apps roles and **Defender unified RBAC** separately. Microsoft Sentinel workspace access does not automatically grant Defender workload privileges. Emergency, cloud Owner, privileged-account and production network changes use approval plus independently testable rollback. [Sentinel roles](https://learn.microsoft.com/en-us/azure/sentinel/roles) · [Defender RBAC transition](https://learn.microsoft.com/en-us/azure/sentinel/transition-unified-rbac) · [Playbook roles](https://learn.microsoft.com/en-us/azure/sentinel/automation/tutorial-respond-threats-playbook).

### 2.6 Standard incident sequence and stop conditions

1. **L1, first look:** Confirm rule/source health, timestamp, severity, precise affected entity, related Defender incident and business criticality; attach the raw evidence and evidence-derived hypothesis.
2. **L1, escalation:** Tag `Suspected True Positive`, `Benign with Evidence`, or `Needs Data`; notify L2 immediately for privileged accounts, active exfiltration, production disruption, ransomware behavior or OT exposure.
3. **L2:** Build the earliest-known/last-known timeline; scope identities, endpoints and cloud resources; verify benign-change evidence and affected owners; choose the narrowest authorized containment action.
4. **L3:** Trace initial access, permissions, persistence, lateral movement and data impact; validate eradication, restore service, add detection regression tests and feed lessons to engineering.
5. **Close:** Record classification, MITRE behavior observed (not just guessed), all actions/approvals, rollback state, owner, and next test. **Stop automatic response** on stale/ambiguous identity, missing owner, API errors, excessive target count or approval timeout.

---

## 3. Master SOC runbook matrix

**Legend:** `Full` = enrichment, tagging, safe ticketing or other approved non-disruptive workflows only; `Semi-Automated (Approval Gate)` = response possible after human approval **and** bounded scope; `Advisory Only` = no automatic containment. MITRE mappings are **analyst hypotheses**, not assertions that a given alert always proves that technique. Severity/FP are **initial AGI tuning judgments**. **All playbook/API paths are design patterns, not deployed assets.**

| Alert & metadata | Tiered actions (L1 / L2 / L3) | Automation feasibility | SOAR implementation and guardrails |
|---|---|---|---|
| **01. High-risk Entra sign-in**<br>Source: Entra ID Protection / Defender XDR; Microsoft Security/incident ingest<br>ATT&CK: Initial Access, T1078 Valid Accounts<br>**High**; FP: travel/proxy/shared egress, medium | **L1:** confirm identity, device, risk, geo, session and business app; check recent changes.<br>**L2:** pivot `SigninLogs`, `AuditLogs`, concurrent sessions and mailbox actions; revoke session **only after approval**.<br>**L3:** hunt token abuse, credential origin, persistence; tune policy/tests. | **Semi-Automated (Approval Gate)**<br>Blast radius: executive/session disruption | `AR-ID-RISK` on tagged incident → `PB-IdentityRisk`: Entra/Graph context + Defender evidence → incident task/approval → narrowly scoped session revoke via approved Graph action; log session ID; remediation requires reauthentication. No auto-disable from risk score alone. |
| **02. Suspicious MFA method registration**<br>Source: Entra `AuditLogs`; Scheduled<br>ATT&CK: Persistence, T1098 Account Manipulation<br>**High**; FP: legitimate device enrollment, medium | **L1:** map actor, target, auth method, enrollment time and verified service ticket.<br>**L2:** check recent logins, risky sessions and admin changes; temporarily restrict suspect account after authorization.<br>**L3:** trace takeover, revoke malicious method with IAM owner, add conditional logic. | **Semi-Automated (Approval Gate)**<br>Blast radius: lockout/user impact | `AR-AUTH-METHOD` → `PB-AuthMethodReview`: Graph audit enrichment + ticket lookup → IAM approver → supported Graph reversal under least privilege; preserve original method state and rollback route. |
| **03. Privileged PIM activation outside change window**<br>Source: PIM/Entra Audit; Scheduled<br>ATT&CK: Privilege Escalation, T1098<br>**High**; FP: emergency support, medium | **L1:** verify principal, role, duration, ticket, approver and break-glass status.<br>**L2:** scope commands/resource writes; ask IAM to terminate suspect elevation upon approval.<br>**L3:** review privilege chain and assignment governance; update exception review. | **Semi-Automated (Approval Gate)**<br>Blast radius: admin outage | `AR-PIM-UNSCHEDULED` → `PB-PIMAudit`: Entra audit + ServiceNow/ITSM lookup + Teams approval; authorized responders use supported PIM/Graph workflow; no generic role-removal API assumed. |
| **04. Endpoint ransomware-like behavior**<br>Source: Defender for Endpoint / Defender XDR<br>ATT&CK: Impact, T1486 Data Encrypted for Impact<br>**Critical**; FP: backup/encryption tools, low-medium | **L1:** verify alert evidence, device criticality, protected workload and concurrent incidents; page IR.<br>**L2:** investigate process tree, file activity, remote connections; seek urgent isolation permission where safe.<br>**L3:** determine initial access/lateral spread, eradicate persistence, approve clean rebuild and recovery. | **Semi-Automated (Approval Gate)**<br>Blast radius: high for servers/OT | `AR-RANSOMWARE` → `PB-EndpointContain`: Defender incident enrichment + CMDB criticality → immediate duty-manager approval, with **OT/industrial servers always manual** → Defender for Endpoint machine-isolation action as licensed; check device state, offer controlled release. |
| **05. Suspicious PowerShell / LOLBin execution**<br>Source: Defender Endpoint process events; Defender custom detection / Scheduled<br>ATT&CK: Execution, T1059.001 PowerShell<br>**Medium-High**; FP: management scripts, high | **L1:** confirm parent/child process, signer, command line, host owner and automation job.<br>**L2:** hunt sibling devices, outbound destinations and privileged identities; contain only on corroboration.<br>**L3:** reverse engineer safe indicators, trace persistence and write suppression-by-signed-task tests. | **Full** (enrichment only)<br>Blast radius: low; high if killing processes | `AR-LOLBIN` → `PB-EnrichProcess`: Defender hunting/asset reputation + signed change inventory → annotate incident and assign L2; **no auto process kill**. |
| **06. Credential dumping indication**<br>Source: Defender XDR endpoint incident<br>ATT&CK: Credential Access, T1003 OS Credential Dumping<br>**Critical**; FP: admin troubleshooting/security tools, low-medium | **L1:** attach process/device evidence, flag privileged identities and escalate immediately.<br>**L2:** scope LSASS-related detections, lateral logins, impacted tokens; validate isolation/credential reset sequence with IR.<br>**L3:** build identity compromise timeline, hunt other hosts and validate eradication. | **Semi-Automated (Approval Gate)**<br>Blast radius: very high for DCs | `AR-CRED-DUMP` → `PB-CredentialIncident`: Defender incident + identity context → incident commander approval → supported Defender endpoint containment / identity response; domain controllers and Tier-0 never casually isolated. |
| **07. Azure privilege escalation / Owner assignment**<br>Source: `AzureActivity`; Scheduled/NRT where supported<br>ATT&CK: Persistence, T1098<br>**Critical**; FP: infrastructure deployment, medium | **L1:** check caller, scope, role, target and CAB approval.<br>**L2:** correlate sign-in, subscription activity and service principal grants; freeze suspect automation via approved process.<br>**L3:** trace control-plane blast radius, remove unauthorized assignments with cloud owner and update IaC policy. | **Semi-Automated (Approval Gate)**<br>Blast radius: cloud access outage | `AR-AZ-RBAC` → `PB-RoleGrantReview`: Azure Resource Manager activity + CMDB + CAB lookup → cloud security approval; Azure RBAC mutation only with narrow resource scope, pre-change role snapshot and emergency restore path. |
| **08. AWS CloudTrail logging disabled**<br>Source: Sentinel AWS connector / `AWSCloudTrail`; Scheduled<br>ATT&CK: Defense Evasion, T1562.008 Disable Cloud Logs<br>**Critical**; FP: planned changes, low-medium | **L1:** verify eventName/action, AWS account, actor, time and pipeline health.<br>**L2:** scope related AWS IAM, console and data events; contact account owner to restore logging.<br>**L3:** investigate control-plane compromise and prevent future disablement with AWS-native guardrails. | **Advisory Only**<br>Blast radius: high if blind remediation | `AR-AWS-LOGGING` → `PB-CloudAuditGap`: AWS record enrichment + ticket + pager; read-only default. **Assumption:** AWS remediation requires separately authorized AWS role/API and is not implemented by a default Sentinel connector. |
| **09. GCP service-account key minted unexpectedly**<br>Source: GCP Audit logs through verified/custom ingestion; Scheduled<br>ATT&CK: Persistence, T1098.001 Additional Cloud Credentials<br>**High**; FP: CI key rotations, medium | **L1:** resolve service-account ID, principal, workload and change record.<br>**L2:** trace key operations, IAM bindings and API use; request owner-authorized key disablement.<br>**L3:** examine workload federation migration and control-plane abuse; close telemetry gaps. | **Advisory Only**<br>Blast radius: production workload outage | `AR-GCP-SAKEY` → `PB-GCPKeyReview`: normalize custom GCP log fields, create investigation task, contact cloud owner. **Assumption:** GCP API key-management integration and response identity must be built and separately approved. |
| **10. Phishing delivered + suspicious click**<br>Source: Defender for Office 365 / Defender XDR<br>ATT&CK: Initial Access, T1566.002 Spearphishing Link<br>**High**; FP: safe simulations/training, medium | **L1:** verify message IDs, recipients, verdicts, URLs and possible simulation.<br>**L2:** locate similar mail, post-delivery actions and sign-ins; propose affected-message remediation.<br>**L3:** determine campaign origin, account compromise and policy failures. | **Semi-Automated (Approval Gate)**<br>Blast radius: broad mailbox removal | `AR-PHISH` → `PB-MailCampaign`: Defender email evidence and message trace → scope unique message identifiers → mail security approval before purge/quarantine if supported; log all affected mailboxes and restore pathway. |
| **11. Mass sensitive-file download / OAuth abuse**<br>Source: Defender for Cloud Apps / Purview + Entra logs<br>ATT&CK: Collection, T1213 Data from Information Repositories<br>**High**; FP: approved exports/migrations, high | **L1:** confirm actor, app, number/classification of files, recipient and approved export record.<br>**L2:** correlate OAuth grants, session/device risk and external transfer; ask data owner/IAM to constrain access.<br>**L3:** check exfiltration scope, legal requirements and DLP/detection updates. | **Semi-Automated (Approval Gate)**<br>Blast radius: team collaboration | `AR-DATA-EXPORT` → `PB-CloudAppReview`: Defender for Cloud Apps + Purview classification + ticket system; approval before revoking app consent/session; legal hold takes precedence over cleanup. |
| **12. Firewall/SASE high-confidence malicious beacon**<br>Source: CEF/Syslog/vendor; ASIM DNS/Network parser + TI/Scheduled<br>ATT&CK: Command and Control, T1071 Application Layer Protocol<br>**High**; FP: CDNs/shared destinations, medium | **L1:** validate normalized source, host, destination, TI age/confidence and network owner.<br>**L2:** pivot DNS, proxy and endpoint process/network records; corroborate before blocking.<br>**L3:** hunt sibling hosts, persistence and C2 patterns; tune multi-signal threshold. | **Semi-Automated (Approval Gate)**<br>Blast radius: shared network/DNS | `AR-BEACON` → `PB-EdgeBlockReview`: ASIM-derived entity + reputation + ITSM → scoped IP/FQDN block proposal → network owner approval → **vendor-specific** firewall/SASE API; TTL, scope limit and rollback rule ID required. |
| **13. ZTNA impossible application access**<br>Source: third-party ZTNA/SASE connector; ASIM Authentication custom parser<br>ATT&CK: Initial Access, T1078 Valid Accounts<br>**Medium-High**; FP: split tunnel/PoP routing, high | **L1:** review account, app, policy decision, PoP, device posture and timestamp.<br>**L2:** correlate Entra sessions and target app events; revalidate session / access policy.<br>**L3:** map identity-session trust failures and improve parser correlation. | **Full** (enrich + notify only)<br>Blast radius: low; session quarantine higher | `AR-ZTNA-ANOMALY` → `PB-ZTNAContext`: custom API lookup for ZTNA session + Entra identity; add enrichment and owner callback. **Assumption:** third-party connector/API and stable session ID are available. |
| **14. PAM vault checkout by unauthorized operator**<br>Source: third-party PAM custom logs / Entra PIM; Scheduled<br>ATT&CK: Privilege Escalation, T1078<br>**Critical**; FP: emergency break-fix, medium | **L1:** verify account, vault, requested target, approval, recording ID and session time.<br>**L2:** check commands and cross-system changes; coordinate approved session revoke or credential rotation.<br>**L3:** trace use of privileged secret and controls bypassed; improve PAM policy. | **Semi-Automated (Approval Gate)**<br>Blast radius: service credential breakage | `AR-PAM` → `PB-PAMSessionReview`: PAM logs + change system → IAM/PAM owner approval → **custom vendor API** for scoped session termination/rotation; preserve recording and stage service recovery. |
| **15. Break-glass account sign-in**<br>Source: Entra `SigninLogs`; NRT/Scheduled<br>ATT&CK: Initial Access, T1078.004 Cloud Accounts<br>**Critical**; FP: authorized emergencies, low but material | **L1:** page incident commander, verify emergency protocol and original sign-in evidence.<br>**L2:** correlate all admin activity; require independent confirmation of authorized use; scope suspicious changes.<br>**L3:** assess privileged trust, review emergency account protections and rotate credentials after event. | **Advisory Only**<br>Blast radius: catastrophic if emergency access disabled | `AR-BREAKGLASS` → `PB-EmergencyAccess`: page duty manager + security executive via independent channel; audit every action. **Never automatically disable the only recovery identity.** |

### Case-routing policy (recommended)

- **Critical:** incident commander plus L2 immediately; include cloud/IT/OT service owner as relevant; preserve evidence and do not wait for an AI summary.
- **High:** L1 validates source and opens L2 case with entity timeline; approval policy controls containment.
- **Medium:** correlate with existing incidents and watchlists; escalate on critical-asset match or related high-confidence signal.
- **Auto-close prohibition:** do not close confirmed data-exfiltration, Tier-0, break-glass, safety-related or logging-disablement alerts simply because a watchlist matches.
- **False-positive documentation:** record exact benign cause, supporting change reference, legitimate owner, time scope, reviewer and expiry. Broad suppression is treated as a controlled security change.

---

## 4. KQL and playbook reference patterns

> **Query surface warning:** The following **workspace queries** target Microsoft Sentinel Log Analytics tables and use `TimeGenerated`. The **Defender advanced hunting** query later uses `Timestamp` and requires that hunting tables be available. Validate schema with your connector and portal before production use. Examples are readable starting patterns, not turnkey analytics-rule packages.

### 4.1 Entra privileged role changes with narrow watchlist enrichment

`AuditLogs` and `SigninLogs` require Entra diagnostic ingestion. Object differences by operation are common; treat the `TargetResources` output as evidence to inspect, not a fixed universally complete schema.

```kusto
let critical = _GetWatchlist('SOC_CriticalAssets')
    | project CriticalKey = tostring(SearchKey), Criticality = tostring(Criticality);
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName has_any ('Add member to role', 'Add eligible member to role', 'Add member to role completed')
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend Target = tostring(TargetResources[0].displayName)
| lookup kind=leftouter critical on $left.Target == $right.CriticalKey
| project TimeGenerated, OperationName, Actor, Target, Criticality, Result, CorrelationId
| order by TimeGenerated desc
```

### 4.2 Approved egress watchlist (bounded anti-join)

The proposed `SOC_ApprovedEgress` watchlist contains exact IPs, an expiry date in `ExpiresUTC` and a change reference. This example identifies **unapproved outbound flows**, not malicious traffic by itself. ASIM parser source coverage must be checked.

```kusto
let activeApproved = _GetWatchlist('SOC_ApprovedEgress')
    | extend Expires = todatetime(ExpiresUTC)
    | where isnotnull(Expires) and Expires > now()
    | distinct ApprovedIp = tostring(SearchKey);
_Im_NetworkSession(starttime=ago(1h))
| where isnotempty(DstIpAddr)
| join kind=leftanti activeApproved on $left.DstIpAddr == $right.ApprovedIp
| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)
    by SrcIpAddr, DstIpAddr
| where Events >= 20
| order by Events desc
```

> **Validation:** Verify that `_Im_NetworkSession` and the expected normalized fields exist for your parser version and that `ExpiresUTC` parses as a UTC datetime. Do **not** use IP exclusions for user or admin anomalies unless the actual risk decision requires and reviews that exclusion.

### 4.3 Cross-source DNS potential beacon (ASIM)

```kusto
_Im_Dns(starttime=ago(6h))
| where isnotempty(DnsQuery)
| summarize QueryCount=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
            DistinctWindows=dcount(bin(TimeGenerated, 10m))
  by SrcIpAddr, DnsQuery
| where QueryCount >= 30 and DistinctWindows >= 5
| order by QueryCount desc
```

**Interpretation:** periodic access is an investigation lead; scheduling services and health checks can look similar. Confirm `DnsQuery` and supported parser schema. Relationship to malicious activity requires additional context.

### 4.4 Azure role-assignment pivot

```kusto
AzureActivity
| where TimeGenerated > ago(48h)
| where OperationNameValue has 'MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE'
| project TimeGenerated, Caller, ResourceId, OperationNameValue,
          ActivityStatusValue, CorrelationId, Properties
| order by TimeGenerated desc
```

Use L2 to review `Properties` structure and join related sign-in/time windows; **do not** assume every assignment is an Owner grant without parsing the actual role definition and scope.

### 4.5 Defender advanced hunting: suspicious command execution

Run this in **Microsoft Defender advanced hunting**, not in a Log Analytics workspace unless the relevant Defender hunting table has actually been ingested and mapped.

```kusto
DeviceProcessEvents
| where Timestamp > ago(24h)
| where FileName in~ ('powershell.exe', 'pwsh.exe')
| where ProcessCommandLine has_any ('EncodedCommand', 'DownloadString', 'FromBase64String')
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

[Defender process schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) · [Advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)

### 4.6 Microsoft Sentinel incident KPI query

```kusto
let latest = SecurityIncident
| where CreatedTime > ago(30d)
| summarize arg_max(LastModifiedTime, *) by IncidentNumber;
latest
| extend HoursToClose = iff(isnotnull(ClosedTime),
                              datetime_diff('minute', ClosedTime, CreatedTime) / 60.0,
                              real(null))
| summarize IncidentCount=count(), ClosedCount=countif(isnotnull(ClosedTime)),
            MeanHoursToClose=avg(HoursToClose), P90HoursToClose=percentile(HoursToClose,90)
  by Severity
```

**Caution:** `SecurityIncident` contains updates, not just unique incidents. This computes **creation-to-closure**, **not true MTTR** if restoration occurred earlier/later; adapt to your outcome definition and validate field names and retention. [Incident metrics](https://learn.microsoft.com/en-us/azure/sentinel/manage-soc-with-incident-metrics)

### 4.7 Logic Apps: approval-gated containment pattern

```mermaid
flowchart LR
 I[Sentinel incident created/updated] --> F[Automation rule filters severity + tag + source]
 F --> E[Logic App: fetch entities, asset owner, recent evidence]
 E --> S{Entity ID unique? fresh? in scope?}
 S -->|No| M[Incident task + page L2, stop]
 S -->|Yes| R[Create approval request with incident + action + expiry]
 R --> V{Authorized named approver accepts in time?}
 V -->|No| M
 V -->|Yes| G{Re-check permissions, scope, allowlist and target count}
 G -->|No| M
 G -->|Yes| X[Execute scoped API action with managed identity]
 X --> Q[Verify target state + append audit + rollback reference]
 Q --> Z[Notify L2 + service owner; post-incident review]
```

**Concrete build pattern** (example `PB-EndpointContain`, for a single AGI employee workstation):

1. In Sentinel, create an **incident-created** automation rule filtering the agreed incident title/severity/source/tag; run an incident-trigger Logic App playbook. Configure execution permissions; use *one* authoritative incident path rather than duplicate Defender and Sentinel triggers.
2. In Logic Apps, retrieve incident entities via the supported **Microsoft Sentinel connector** or current **Microsoft Defender SOC connector** as applicable; enrich against CMDB, Microsoft Defender device inventory and asset-criticality lookup. Return `Stop` on zero/multiple device IDs, stale device records, Tier-0, OT-tagged, VIP/business-critical machine or dependent production workloads.
3. Add an incident task with exact device ID, evidence links, reason, scope and proposed TTL. Send a Teams/Approvals or ITSM approval under the SOC duty-manager identity, **with a bounded timeout and approval identity audit**. Teams Approvals integration details depend on tenant configuration.
4. On approval, **revalidate the target**; call the supported Defender for Endpoint device isolation action via approved API/connector permissions. Use a *scoped* automation identity and idempotency key constructed from immutable incident ID + device ID + action type; store execution state securely to avoid repeated isolation.
5. Confirm API success **and** device state; write action ID, approver, timestamps and before/after state to the incident. On failure, escalate and do **not** retry indefinitely. The release-isolation response is approval-controlled and executed through the relevant supported Defender action.
6. Record operational rollback instructions, a limited re-evaluation window and service owner contact. A closed ticket does **not** imply verified device recovery.

**Permissions:** authenticated connectors must have explicit Sentinel actions and Defender workload access; Logic Apps identity permissions are separate. Never insert tenant secrets into code/playbook parameters if a managed identity works. [Automation rules and playbooks](https://learn.microsoft.com/en-us/azure/sentinel/automation/run-playbooks) · [Create playbooks](https://learn.microsoft.com/en-us/azure/sentinel/automation/create-playbooks) · [Connector authentication](https://learn.microsoft.com/en-us/azure/sentinel/automation/authenticate-playbooks-to-sentinel).

### 4.8 Observe → Active detection and SOAR promotion

| Gate | Observe phase (non-disruptive) | Active phase | Exit / rollback criteria |
|---|---|---|---|
| Data | Verify parser mapping, timestamp lag, volumes and missing sources | Health-alert connector/parser drift | Undo source-specific transformation causing incorrect entities |
| Detection | Run hunting queries, simulation/replay, compare analyst adjudication; avoid auto-close | Enable reviewed scheduled/NRT/custom detection with documented ownership | Roll back if high-severity FP or missed-known-positive testing fails |
| Enrichment | Attach context and proposed decisions; read-only APIs | Enrich automatically with maximum runtime, retry and cost limits | Disable playbook on excessive API errors or unknown identities |
| Containment | Generate approval card but **do not call mutation API** | Invoke narrow action only after identity/safety/approval guard | Disable action, not telemetry; preserve evidence; complete rollback |
| Monthly review | Review benign causes, ATT&CK gaps, source latency and watchlists | Tune thresholds and update version-controlled detections | Same golden test corpus passes before promotion |

**Detection engineering contract:** Store rule logic, data requirements, product/schema versions, MITRE IDs, entity mappings, severity and test cases in Git. Peer review any change to KQL, suppression, automation privileges or entity parsing. Report why a benign exception remains safe and when it expires.

### 4.9 AI-assisted triage: permitted and prohibited use

- **Permitted:** Summarize incident chronology and related entities; propose KQL pivots; highlight missing evidence, analogues and detection gaps; help draft a stakeholder update. If Microsoft Security Copilot or other AI assistance is used, record tool/license availability, data access and human review.
- **Required review:** The analyst checks every asserted indicator against raw data, source time and permission scope; labels speculation and handles prompt-injection/untrusted source content as untrusted.
- **Prohibited by AGI control policy:** AI output alone is never sufficient to disable an Entra account, isolate critical infrastructure, rotate a shared secret, purge mailbox content or submit a cloud-admin role change. Disruptive actions require deterministic controls, owner context and named human authorization.

---

## 5. KPIs, validation and portfolio proof

### 5.1 KPI definitions (measure with traceable incident data)

| KPI | Operational definition | Evidence / caveat |
|---|---|---|
| **MTTD** | Mean(`first qualified detection timestamp - earliest confirmed malicious activity`) over incident cohort | Requires L3-confirmed attack start; telemetry gaps cause bias. Label estimates separately. |
| **MTTT** | Mean(`first analyst qualified-triage timestamp - incident availability timestamp`) | Capture explicit triage milestone, not just first UI visit. |
| **MTTR (response)** | Mean(`confirmed containment timestamp - incident opened timestamp`) for eligible confirmed incidents | State whether R means respond, contain or resolve. Distinguish from full service restoration. |
| **Service restoration** | Mean(`business service verified restored - disruption began`) | Validated by service owner, not inferred from ticket closure. |
| **Automation-assisted rate** | Cases with successful approved automated step / eligible cases | Split read-only enrichment from disruptive actions; count retries/cancellations. |
| **False-positive rate** | Independently adjudicated benign detections / adjudicated detections | Do not reduce numerator by auto-closing without evidence. Track per rule/segment. |
| **ATT&CK validated coverage** | Critical modeled techniques covered by **tested** detections / critical modeled techniques | Map coverage against prioritized threat scenarios; page coverage alone is not proof. |
| **Data freshness and reliability** | Percent of agreed feeds inside ingestion SLO; failures per rule/connector/playbook | Necessary precondition for meaningful MTTD and analytic SLAs. |
| **Containment safety** | Unauthorized actions, failed reversals, or production disruptions caused by SOAR | Target zero unsafe actions; publish all exceptions to the risk owner. |

### 5.2 Proposed portfolio evidence structure

```text
README.md
architecture/
  unified-soc-trust-boundaries.md
  data-flow-and-rbac.md
runbooks/
  incident-command-charter.md
  detection-to-response-test-cases.md
detections/
  identity/
  cloud/
  network/
playbooks/
  observe-mode-test-results.md
  approval-gated-design.md
evidence/
  connector-health-redacted.md
  asim-field-validation.md
  simulation-results-redacted.md
  kpi-baseline-and-comparison.md
  exception-audit-log-redacted.md
```

These are **suggested future portfolio paths**, not files included in this single README deliverable. In published screenshots, redact real tenant IDs, UPNs, IPs, incident URLs, secrets, customer data and internal detection exceptions.

### 5.3 Demonstration / acceptance plan

| Demonstration | Steps / observable proof | Pass condition |
|---|---|---|
| Identity takeover simulation | Generate authorized lab risk event, correlate sign-ins and audit activity, submit approval-gated request | Entity fidelity, approver identity and no automatic account disable |
| Malware detection | Use sanctioned lab/test telemetry from Defender for Endpoint; inspect multi-entity incident and approval workflow | Full lineage recorded; isolation only on approved, noncritical test endpoint |
| Cross-vendor normalization | Replay authorized DNS and firewall sample events into isolated test tables/parsers | One ASIM query returns normalized entity/time/field values across sources |
| Cloud privilege escalation | Test benign/suspicious Azure RBAC event with sandbox scope | Correct role/scope context, CAB cross-check and no unapproved rollback |
| SOAR failure injection | Expire approval, return 429/API timeout, remove device ID, duplicate incident event | No mutation; escalation and audit trail; retries bounded/idempotent |
| Detection-engineering gate | Test known benign/positive datasets before and after change | No missed golden positive; expected FP trend clearly explained |
| Executive view | Compare real or clearly labeled **synthetic lab** baseline/current cohorts | Reproducible metric calculations, limitations and business-service outcomes |

### 5.4 Portfolio executive talking points

1. **Risk-first work selection:** prioritize identities, cloud control-plane modifications, ransomware behavior and exfiltration against AGI's critical services, not raw alert volume.
2. **Human-centered automation:** automate information gathering broadly; bound disruptive actions with approval, asset sensitivity, logging and rollback.
3. **Reusable detection engineering:** source-normalized KQL, ATT&CK tagging and documented tests mean a new signal can improve existing hunts without rebuilding every rule.
4. **AI with accountability:** analyst acceleration is useful only when outputs are evidence-linked and never substitute for independent authorization.
5. **Measurable transformation:** show baseline/retest data, incident timelines, connector freshness, controlled user impact and the unresolved risks alongside architectural diagrams.

### 5.5 SC-200 competency map

- **Manage security operations environment:** workspace/Defender portal integration, RBAC, connector health, intake, incident ownership, rules, playbook permissions.
- **Configure protections and detections:** Sentinel analytics, KQL, ASIM, Microsoft Defender XDR, identity, endpoint, email/cloud/network detections and automated response guardrails.
- **Manage incident response:** investigate, correlate, scope, contain (with approval), document, restore and learn.
- **Threat hunting:** hypothesis-led KQL, MITRE ATT&CK validation, multi-source pivots, historical/ongoing telemetry quality checks.

*SC-200 learning alignment is conceptual; consult the current official exam study guide for the assessed skills and weighting.*

---

## 6. Microsoft documentation

Official Microsoft Learn material used for technical grounding; follow each page's actual version and support notes before deployment.

1. [Microsoft Sentinel in Microsoft Defender portal](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-defender-portal)
2. [Defender XDR and Sentinel integration](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-365-defender-sentinel-integration)
3. [Sentinel detection and analytics rule types](https://learn.microsoft.com/en-us/azure/sentinel/threat-detection)
4. [Configure detection content](https://learn.microsoft.com/en-us/azure/sentinel/configure-content)
5. [Data connectors](https://learn.microsoft.com/en-us/azure/sentinel/connect-data-sources)
6. [AWS connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-aws)
7. [ASIM normalized parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-parsers)
8. [Watchlist joins](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries)
9. [MITRE coverage](https://learn.microsoft.com/en-us/azure/sentinel/mitre-coverage)
10. [Automation and playbooks](https://learn.microsoft.com/en-us/azure/sentinel/automation/run-playbooks)
11. [Playbook authentication](https://learn.microsoft.com/en-us/azure/sentinel/automation/authenticate-playbooks-to-sentinel)
12. [Sentinel incident metrics](https://learn.microsoft.com/en-us/azure/sentinel/manage-soc-with-incident-metrics)
13. [Sentinel RBAC](https://learn.microsoft.com/en-us/azure/sentinel/roles)
14. [Defender RBAC transition](https://learn.microsoft.com/en-us/azure/sentinel/transition-unified-rbac)
15. [Defender advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
16. [Migrating hunting-backed Logic Apps](https://learn.microsoft.com/en-us/azure/sentinel/transition-logic-app-playbooks)
17. [SC-200 exam scope](https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-200)

---

**Author positioning:** Principal Security Evangelist / Microsoft Sentinel and SC-200 Security Operations Architect. **Status:** illustrative proposal and analyst-training reference, not a claim of customer delivery or current tenant connectivity. **Change management:** validate connector availability, licensing, schema, incident portal experience, API permissions and clinical/OT safety restrictions before implementation.
