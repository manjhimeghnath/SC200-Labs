# Microsoft SC-200 Complete Study Roadmap & Lab 1 Guide
`[SC-200 | Microsoft Security Operations Analyst | Exam Topics, 4-Week Plan, Lab 1 & KQL]`

> A single-page GitHub reference covering the SC-200 exam topics across **Manage a security operations environment (40–45%)**, a structured **4-week hands-on lab and KQL practice schedule**, and the complete **Lab 1 — Defender XDR Policies, Automation, and Sentinel Platform** walkthrough.

---

## Table of Contents

1. [SC-200 Exam Scope (Domain 1 Focus)](#sc-200-exam-scope-domain-1-focus)
2. [4-Week SC-200 Hands-On Lab & KQL Schedule](#4-week-sc-200-hands-on-lab--kql-schedule)
3. [Lab 1 — Defender XDR Policies, Automation, and Sentinel Platform](#lab-1--defender-xdr-policies-automation-and-sentinel-platform)
   - [Executive Summary](#executive-summary)
   - [Prerequisites](#prerequisites)
   - [Step-by-Step Lab Execution](#step-by-step-lab-execution)
   - [KQL Practice & Daily Drills](#kql-practice--daily-drills)
   - [PowerShell Automation Snippets](#powershell-automation-snippets)
   - [Best Practices for Saving Lab Costs](#best-practices-for-saving-lab-costs)
   - [Architecture & Workflow Diagrams](#architecture--workflow-diagrams)
   - [Screenshot Evidence Placeholders](#screenshot-evidence-placeholders)
   - [Reference Resources](#reference-resources)

---

## SC-200 Exam Scope (Domain 1 Focus)

### Manage a Security Operations Environment (40–45%)

* **Configure automation for Microsoft Defender XDR and Microsoft Sentinel:**
  * Configure email notifications in Microsoft Defender XDR (incidents, actions, and threat analytics).
  * Configure alert notifications in Microsoft Defender XDR (tuning, suppression, and correlation).
  * Configure Microsoft Defender for Endpoint advanced features and rules settings.
  * Configure custom data collection in Microsoft Defender for Endpoint.
  * Configure security policies for Microsoft Defender for Endpoint, including Attack Surface Reduction (ASR) rules.
  * Manage Automated Investigation and Response (AIR) capabilities and configure automatic attack disruption in Microsoft Defender XDR.
  * Configure and manage device groups, permissions, and automation levels in Microsoft Defender for Endpoint.
  * Create and configure automation rules and playbooks in Microsoft Sentinel.
* **Configure the Microsoft Sentinel SIEM and platform:**
  * Specify Microsoft Sentinel roles.
  * Manage data retention for XDR and Microsoft Sentinel tables, including **Analytics**, **Data lake**, and **XDR** tiers.
  * Create and configure Microsoft Sentinel workbooks.
  * Optimize the Microsoft Sentinel platform, including **SOC optimization** recommendations.
* **Ingest data into the Microsoft Sentinel SIEM and platform:**
  * Select data connectors based on data source requirements, including Windows logs and security events.
  * Configure collection of Windows Security events via AMA (including Data Collection Rules) and plan/configure Windows Event Forwarding (WEF).
  * Plan and configure Syslog via AMA and Common Event Format (CEF) via AMA connectors.
  * Configure collection of Azure activity logs by using Azure Policy and resource diagnostic settings.
  * Ingest threat indicators into Microsoft Sentinel and create custom log tables in the workspace.
* **Configure detections:**
  * Create and manage custom detection rules by using Advanced Hunting in Microsoft Defender XDR.
  * Configure and manage analytics rules in Microsoft Sentinel SIEM (scheduled, near-real time / NRT, threat intelligence, and machine learning).
  * Analyze attack vector coverage by using the MITRE ATT&CK matrix and configure anomalies in Microsoft Sentinel.

---

## 4-Week SC-200 Hands-On Lab & KQL Schedule

Aligned to the **October 21, 2026** exam blueprint across **Manage a security operations environment (40–45%)**, **Respond to security incidents (35–40%)**, and **Perform threat hunting (20–25%)**.

### Week 1 — Defender XDR Policies, Automation, and Sentinel Platform
*Domain 1: Manage a Security Operations Environment (40–45%)*

* **Hands-On Labs:** Configure Defender XDR email and alert notifications (tuning, suppression, correlation), Defender for Endpoint advanced features, indicators/rules, and custom data collection via dynamic tags; deploy Attack Surface Reduction (ASR) policies (Audit before Block), manage AIR automation levels and device groups, and verify automatic attack disruption; build Sentinel automation rules and Logic App playbooks, configure RBAC roles, set table retention across **Analytics**, **Data lake**, and **XDR** tiers, build a workbook, and apply **SOC optimization** recommendations.
* **KQL Practice Focus:** Master `where`, `project`, `extend`, `summarize`, `join`, `ago()`, `between()`, and `has` vs. `contains`.
* **Daily Drill:** Query `DeviceEvents` for ASR audit/block entries and `SigninLogs` for failed sign-ins aggregated with `summarize count()` by user and IP.

### Week 2 — Data Connectors, Custom Logs, Analytics Rules, and Anomalies
*Domain 1: Ingestion & Detections (40–45%)*

* **Hands-On Labs:** Configure **Windows Security Events via AMA** with Data Collection Rules (DCRs) and plan **Windows Event Forwarding (WEF)** (`ForwardedEvents`); configure **Syslog via AMA**, **CEF via AMA**, and **Azure Activity Logs** via Azure Policy and diagnostic settings; ingest threat indicators, create a custom log table (`*_CL`), build a Defender XDR **Custom detection rule** from Advanced Hunting, create **Scheduled**, **NRT**, **Threat intelligence**, and **Machine learning** analytics rules, check the **MITRE ATT&CK** matrix, and configure **Anomalies**.
* **KQL Practice Focus:** Time-window filtering, field extraction (`parse`, `extract`), and single-event NRT vs. aggregation-based Scheduled detection queries.
* **Daily Drill:** Write a Scheduled rule query joining `SecurityEvent` (or `WindowsEvent`) with `ThreatIntelligenceIndicator` and map `Account`, `IP`, and `Host` entities.

### Week 3 — Incident Triage, Endpoint Forensics, M365, and AI Investigation
*Domain 2: Respond to Security Incidents (35–40%)*

* **Hands-On Labs:** Triage and correlate multi-stage, multi-domain, and lateral movement incidents in Microsoft Sentinel and Defender XDR using case management and embedded **Microsoft Security Copilot** / agentic AI workflows; investigate device timelines, run Live Response commands, collect investigation packages, and review automatic attack disruption incidents; investigate Microsoft 365 activity using **Microsoft Purview Audit**, **Content search in eDiscovery**, and **Microsoft Graph activity logs**.
* **KQL Practice Focus:** Correlate cross-table timelines (`DeviceProcessEvents`, `DeviceNetworkEvents`, `IdentityLogonEvents`, `EmailEvents`, `EmailAttachmentInfo`) using shared keys such as `DeviceId`, `AccountUpn`, or `NetworkMessageId`.
* **Daily Drill:** Reconstruct a suspect process chain from initial execution in `DeviceProcessEvents` to outbound network connections in `DeviceNetworkEvents` within a 30-minute window.

### Week 4 — Advanced Hunting, Sentinel Graph, Data Lake Jobs, and Mock Exams
*Domain 3: Perform Threat Hunting (20–25%) & Exam Readiness*

* **Hands-On Labs:** Build Advanced Hunting queries, interpret **Threat analytics** in Defender XDR, create **hunting graphs** (including blast radius), and map entity relationships using **Sentinel Graph**; create and manage **KQL jobs in Data lake** and **Summary rule tables**, and practice threat hunting with **Notebooks** connected to the **Sentinel MCP Server**; run a timed full-length practice exam, score by domain, drill your lowest-scoring domain, and complete a second practice test 48 hours before exam day.
* **KQL Practice Focus:** Multi-table joins (`inner`, `leftouter`), dynamic arrays (`mv-expand`), anomaly/baseline comparisons, and queries tailored to Data lake / summary tables.
* **Daily Drill:** Hunt for rare parent-child process pairs or abnormal outbound destinations over a 14-day lookback and save reusable hunting queries and bookmarks in Sentinel.

### Weekly Cadence & Key Exam Traps

| Cadence / Rule | What to Do |
|---|---|
| **Weekday Sessions (60–90 min)** | 30 min lab configuration + 30–45 min KQL writing + 15 min notes on table/schema differences. |
| **Weekend Review (2–3 hrs)** | Rebuild key labs from scratch without notes and test scenario-based decisions (**Automation rule** vs. **Playbook**, **NRT** vs. **Scheduled**, **AMA** vs. legacy agents). |
| **Table & Timestamp Watch-Outs** | Use `TimeGenerated` in Sentinel workspaces and `Timestamp` in Defender XDR Advanced Hunting; verify exact column names before writing `summarize` or `join`. |

---

## Lab 1 — Defender XDR Policies, Automation, and Sentinel Platform
`[SC-200 | Domain 1 | Unified SecOps, Policies, SOAR, Retention & KQL Fundamentals]`

### Executive Summary

This lab walks you through configuring baseline security operations controls across the **Microsoft Defender portal** (`security.microsoft.com`) and **Microsoft Sentinel**. You will configure Defender XDR email and alert notifications (including tuning, suppression, and correlation), enable Defender for Endpoint advanced features and custom indicators, scope custom data collection via dynamic tags, deploy Attack Surface Reduction (ASR) rules starting in **Audit** mode before moving to **Block**, manage Automated Investigation and Response (AIR) and device groups, and verify automatic attack disruption. You will then build Microsoft Sentinel Logic App playbooks and automation rules, assign Sentinel RBAC roles, manage table retention across **Analytics**, **Data lake**, and **XDR** tiers, create a workbook, apply **SOC optimization** recommendations, and run foundational KQL drills.

### Prerequisites

* **Tenant & Licenses:** Microsoft Entra ID tenant with Microsoft 365 E5 / Microsoft Defender XDR / Microsoft Defender for Endpoint / Microsoft Sentinel enabled on a Log Analytics workspace.
* **Privileges:** **Global Administrator** or **Security Administrator** in Microsoft Entra ID / Defender portal, plus **Contributor** or **User Access Administrator** on the Azure Resource Group and Log Analytics workspace.
* **Test Endpoints & Identity:** At least one onboarded Windows endpoint (e.g., Windows 10/11 or Windows Server) and test sign-in activity generating `SigninLogs` and `DeviceEvents`.
* **Local Tooling (for Automation & KQL):** PowerShell with `Az` and `Microsoft.Graph` (or REST/CLI) modules installed, plus access to **Microsoft Sentinel** and **Advanced Hunting**.

### Step-by-Step Lab Execution

1. **Configure Defender XDR Email and Alert Notifications**
   - Open the **Microsoft Defender portal** and navigate to **Settings** > **Microsoft Defender XDR** > **Email notifications** (and **Alert notifications** / **Rules** where available).
   - Create notification rules for **Incidents**, **Automated investigation actions**, and **Threat analytics**, scoping recipients and severity levels.
   - Configure alert tuning, suppression, and correlation behavior so low-value alerts are grouped or suppressed rather than creating alert fatigue.
   - Trigger a test alert or simulated event and confirm notification delivery and correlation grouping.

2. **Configure Defender for Endpoint Advanced Features and Indicators**
   - Go to **Settings** > **Endpoints** > **General** > **Advanced features**.
   - Enable key features needed for operations (such as **Automated investigation and response**, **Live Response**, and **Custom network indicators**), then save changes.
   - Go to **Settings** > **Endpoints** > **Rules** > **Indicators** and create a test indicator (file hash, IP address, or URL/domain) set to **Audit** or **Warn/Block** for a scoped device group.

3. **Configure Dynamic Tags and Custom Data Collection**
   - Navigate to **Settings** > **Microsoft Defender XDR** > **Asset Rule Management** and create a dynamic tag rule matching target device attributes or groups.
   - Configure **Custom Data Collection** scoped to your dynamic tag so targeted endpoints collect additional telemetry without blanket overhead.
   - Assign or verify the dynamic tag on a test endpoint and confirm the rule is active.

4. **Deploy Attack Surface Reduction (ASR) Policies** *(Always validate ASR rules in Audit mode first)*
   - Open **Endpoint security** > **Attack surface reduction** in your endpoint management console (Defender/Intune).
   - Create an ASR policy targeting a dedicated test device group and set rules initially to **Audit** mode.
   - Review ASR audit events on the test endpoint to verify no legitimate business applications are disrupted.
   - Switch selected high-confidence ASR rules to **Block** mode and verify enforcement.

5. **Manage AIR Automation Levels, Device Groups, and Attack Disruption**
   - Go to **Settings** > **Endpoints** > **Device groups**, create or edit a device group, and configure its **Automation level** (e.g., *Full* vs. *Semi-automated* or *No automated response*).
   - Assign user/role permissions to the device group so access matches least privilege.
   - Go to **Settings** > **Microsoft Defender XDR** > **Automatic attack disruption** and verify it is enabled to automatically contain active multi-stage attacks.

6. **Build Microsoft Sentinel Logic App Playbooks and Automation Rules**
   - In **Microsoft Sentinel**, go to **Automation** > **Create** > **Playbook with incident trigger** (Azure Logic App).
   - Configure actions (such as adding a comment, updating incident severity/status, or posting an alert notification) and grant the Logic App identity/connection **Microsoft Sentinel Responder** permissions on the target scope.
   - Go to **Automation** > **Create** > **Automation rule**, define incident conditions (severity, analytic rule, or title), assign an owner/status, and select your playbook.
   - Generate a test incident and verify both the **Automation rule** execution and **Logic App** run history.

7. **Configure RBAC Roles, Retention Tiers, and a Workbook**
   - In Azure / Sentinel, assign **Microsoft Sentinel Reader**, **Microsoft Sentinel Responder**, and **Microsoft Sentinel Contributor** roles appropriately across test users/service principals.
   - Review table retention across **Analytics**, **Data lake**, and **XDR** tiers, adjusting interactive and archive/data lake retention settings on a non-production table.
   - Go to **Workbooks**, open or clone a template, add or edit a KQL chart/metric tile, and save the workbook to your workspace.

8. **Apply SOC Optimization Recommendations**
   - In the **Microsoft Defender portal**, open **SOC optimization**.
   - Review recommendations across data value, threat coverage, and cost optimization.
   - Apply a recommended configuration or enable a suggested detection rule, then verify the recommendation status updates.

9. **Run KQL Practice & Daily Drills**
   - Open **Microsoft Sentinel > Logs** and **Microsoft Defender > Hunting > Advanced hunting**.
   - Practice filtering with `where`, selecting fields with `project`, adding calculated columns with `extend`, aggregating with `summarize`, joining tables with `join`, using `ago()` and `between()`, and comparing `has` (word/token match) against `contains` (substring match).
   - Run the **Daily Drill** queries below for ASR events in `DeviceEvents` and failed sign-ins in `SigninLogs`.

### KQL Practice & Daily Drills

#### Core Operator Reference
* **`where` & Time Windows:** Filter early using `TimeGenerated >= ago(24h)` or `Timestamp between (datetime(2026-12-10T00:00:00Z) .. datetime(2026-12-11T10:00:00Z))` in Sentinel (`TimeGenerated`) or Defender XDR (`Timestamp`).
* **`project` & `extend`:** Use `project` to keep only relevant columns and `extend` to compute new fields (e.g., failure counts or ratios).
* **`summarize` & `join`:** Group metrics with `summarize count() by ...` and correlate tables via `join kind=inner` or `join kind=leftouter` on a shared key.
* **`has` vs. `contains`:** Prefer `has` for whole-term/token matching (faster and cleaner); use `contains` only when matching partial substrings inside words.

#### Daily Drill 1 — ASR Audit and Block Entries (`DeviceEvents` in Advanced Hunting)
```kusto
DeviceEvents
| where Timestamp >= ago(7d)
| where ActionType startswith "Asr"
| extend Mode = iff(ActionType endswith "Audited", "Audit", iff(ActionType endswith "Blocked", "Block", "Other"))
| summarize EventCount = count(), DistinctDevices = dcount(DeviceId) by Mode, ActionType, FileName, FolderPath
| order by EventCount desc
```

#### Daily Drill 2 — Failed Sign-Ins by User and IP (`SigninLogs` in Microsoft Sentinel)
```kusto
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType != "0"
| summarize FailedAttempts = count(), DistinctApps = dcount(AppDisplayName) by UserPrincipalName, IPAddress, ResultType
| where FailedAttempts >= 3
| order by FailedAttempts desc
```

### PowerShell Automation Snippets

> **Note:** Portal settings such as Defender XDR notification rules, ASR policy authoring, dynamic tags, and SOC optimization recommendations are primarily managed in the Defender/Intune portals; the PowerShell snippets below automate Azure/Sentinel RBAC, table retention, Logic App deployment/role assignments, and KQL query execution.

```powershell
# 1. Connect to Azure and select target subscription/workspace
Connect-AzAccount
$SubscriptionId = "<your-subscription-id>"
$ResourceGroup  = "<your-rg-name>"
$WorkspaceName  = "<your-law-name>"
$Location       = "eastus"
Set-AzContext -SubscriptionId $SubscriptionId

# 2. Assign Microsoft Sentinel RBAC roles (Reader, Responder, Contributor)
$Workspace = Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroup -Name $WorkspaceName
New-AzRoleAssignment -ObjectId "<user-or-sp-object-id>" `
  -RoleDefinitionName "Microsoft Sentinel Responder" `
  -Scope $Workspace.ResourceId

# 3. Update table retention (interactive Analytics retention in days)
Update-AzOperationalInsightsTable `
  -ResourceGroupName $ResourceGroup `
  -WorkspaceName $WorkspaceName `
  -TableName "SecurityEvent" `
  -RetentionInDays 30

# 4. Deploy a basic Logic App playbook skeleton and grant Sentinel Responder role
$PlaybookName = "soc-lab1-incident-comment-playbook"
$Playbook = New-AzLogicApp `
  -ResourceGroupName $ResourceGroup `
  -Name $PlaybookName `
  -Location $Location `
  -Definition @{
      '$schema' = "[https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#](https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#)"
      contentVersion = "1.0.0.0"
      triggers = @{
          manual = @{
              type = "Request"
              kind = "Http"
              inputs = @{ schema = @{} }
          }
      }
      actions = @{}
      outputs = @{}
  } `
  -AssignIdentity

New-AzRoleAssignment `
  -ObjectId $Playbook.Identity.PrincipalId `
  -RoleDefinitionName "Microsoft Sentinel Responder" `
  -Scope "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"

# 5. Execute Daily Drill KQL against the Sentinel Log Analytics workspace
$KqlQuery = @"
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType != "0"
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress, ResultType
| order by FailedAttempts desc
"@

Invoke-AzOperationalInsightsQuery `
  -WorkspaceId $Workspace.CustomerId `
  -Query $KqlQuery | Select-Object -ExpandProperty Results
```

### Best Practices for Saving Lab Costs

* **Use Short Retention & Archive/Data Lake Tiers:** Keep short interactive retention (e.g., 7–30 days) on lab tables and avoid ingesting noisy verbose logs continuously when testing.
* **Filter Before Ingestion:** Scope Data Collection Rules (DCRs) to required event IDs/levels and test custom log ingestion with small sample payloads rather than high-volume streams.
* **Stop Idle VMs & Clean Up Lab Resources:** Deallocate test virtual machines when not actively running ASR, AMA, or attack simulation labs, and remove temporary playbooks, rules, and test tables after grading/verification.
* **Avoid Over-Provisioning:** Stick to single-node test endpoints and minimal test schedules for automation rules and playbooks so run counts stay low.

### Architecture & Workflow Diagrams

```mermaid
flowchart LR
    subgraph Endpoints["Endpoints & Identity"]
        EP["Windows Endpoint\n(ASR Audit/Block + Dynamic Tag)"]
        IDP["Entra ID\n(SigninLogs)"]
    end

    subgraph Defender["Microsoft Defender XDR"]
        AIR["AIR & Automatic\nAttack Disruption"]
        NOTIF["Email/Alert Rules,\nTuning & SOC Opt."]
        AH["Advanced Hunting\n(DeviceEvents)"]
    end

    subgraph Sentinel["Microsoft Sentinel & LAW"]
        CONN["AMA / Connectors /\nCustom Tables"]
        SOAR["Automation Rules &\nLogic App Playbooks"]
        TIERS["Analytics / Data Lake /\nXDR Tiers & Workbooks"]
    end

    EP --> AIR
    EP --> CONN
    IDP --> CONN
    AIR --> NOTIF
    AIR --> AH
    CONN --> TIERS
    TIERS --> SOAR
```

```mermaid
sequenceDiagram
    participant Test as Lab Simulation / Alert
    participant Rule as Sentinel Automation Rule
    participant PB as Logic App Playbook
    participant LAW as Log Analytics / Sentinel

    Test->>LAW: Generate alert / incident condition
    LAW->>Rule: Evaluate matching severity & rule filters
    Rule->>PB: Trigger playbook (via Managed Identity / connection)
    PB->>LAW: Update incident tag / comment / status
```

### Screenshot Evidence Placeholders

* `[Screenshot 1 — Defender XDR Email & Alert Notifications: Show configured incident/action/threat analytics rules and tuning/suppression settings.]`
* `[Screenshot 2 — Defender for Endpoint Advanced Features & Indicators: Show enabled advanced features and a test indicator rule.]`
* `[Screenshot 3 — Dynamic Tag & Custom Data Collection: Show the dynamic asset tag rule and scoped custom data collection configuration.]`
* `[Screenshot 4 — ASR Policy & AIR/Attack Disruption: Show ASR rule mode (Audit/Block) and device group automation/attack disruption settings.]`
* `[Screenshot 5 — Sentinel Automation Rule, Playbook, RBAC, Retention & Workbook: Show the automation rule, playbook run history, RBAC assignment, table retention tier, and saved workbook.]`
* `[Screenshot 6 — SOC Optimization & KQL Drill Results: Show applied SOC optimization items and query output from DeviceEvents and SigninLogs.]`

### Reference Resources

* [Microsoft Sentinel Documentation](https://learn.microsoft.com/azure/sentinel/)
* [Microsoft Defender XDR Documentation](https://learn.microsoft.com/defender-xdr/)
* [Attack Surface Reduction (ASR) Rules Reference](https://learn.microsoft.com/microsoft-365/security/defender-endpoint/attack-surface-reduction)
* [Kusto Query Language (KQL) Overview](https://learn.microsoft.com/kusto/query/)
* [Exam SC-200: Microsoft Security Operations Analyst Study Guide](https://learn.microsoft.com/credentials/certifications/security-operations-analyst/)
