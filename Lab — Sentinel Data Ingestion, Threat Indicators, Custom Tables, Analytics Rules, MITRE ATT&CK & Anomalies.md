# Lab — Sentinel Data Ingestion, Threat Indicators, Custom Tables, Analytics Rules, MITRE ATT&CK & Anomalies
`[SC-200 | Domain 1 | AMA & WEF Windows Logs, Syslog/CEF, Azure Activity, TI, Custom Tables & Detections]`

> A single-page GitHub lab guide for **Exam SC-200 (Microsoft Security Operations Analyst)** covering **Windows Security events via AMA** (with Data Collection Rules) and **Windows Event Forwarding (WEF)**, **Syslog via AMA** and **Common Event Format (CEF) via AMA**, **Azure activity logs** via Azure Policy and diagnostic settings, **threat indicator ingestion**, **custom log tables** (`*_CL`), **Microsoft Sentinel analytics rules** (Scheduled, Near-Real-Time / NRT, Threat intelligence, Machine learning), **MITRE ATT&CK matrix** coverage analysis, and **Anomalies**, complete with KQL drills, PowerShell automation snippets, cost-saving practices, Mermaid diagrams, and screenshot placeholders.

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Prerequisites](#prerequisites)
3. [Step-by-Step Lab Execution](#step-by-step-lab-execution)
4. [KQL Practice & Daily Drills](#kql-practice--daily-drills)
5. [PowerShell Automation Snippets](#powershell-automation-snippets)
6. [Best Practices for Saving Lab Costs](#best-practices-for-saving-lab-costs)
7. [Architecture & Workflow Diagrams](#architecture--workflow-diagrams)
8. [Screenshot Evidence Placeholders](#screenshot-evidence-placeholders)
9. [Reference Resources](#reference-resources)

---

## Executive Summary

This lab covers core **Ingest data into the Microsoft Sentinel SIEM and platform** and **Configure detections** objectives in **Manage a security operations environment (40–45%)** for Exam SC-200. You will configure **Windows Security events via Azure Monitor Agent (AMA)** with **Data Collection Rules (DCRs)**, plan and validate **Windows Event Forwarding (WEF)** (`ForwardedEvents`), deploy **Syslog via AMA** and **CEF via AMA** collection, onboard **Azure activity logs** using **Azure Policy** and resource **Diagnostic settings**, ingest **threat indicators** (`ThreatIntelligenceIndicator`), create a **custom log table** (`*_CL`), author **Scheduled**, **Near-Real-Time (NRT)**, **Threat intelligence**, and **Machine learning** analytics rules with entity mapping, inspect **MITRE ATT&CK** coverage gaps, and configure **Anomalies**.

---

## Prerequisites

* **Azure & Sentinel Environment:** Active Azure subscription with a **Log Analytics workspace** and **Microsoft Sentinel** enabled, plus **Contributor** or **Log Analytics Contributor** / **Security Admin** permissions on the target resources.
* **Endpoints & Collectors:** At least one Windows VM/host (for AMA Windows Security events and WEF testing) and one Linux VM/collector (for AMA Syslog and CEF testing).
* **Data Collection Infrastructure:** **Azure Monitor Agent (AMA)** installed on test VMs, a **Data Collection Rule (DCR)** (and **Data Collection Endpoint (DCE)** where required for custom logs/ingestion), and a test Azure resource or subscription for Azure Activity logs.
* **Local Tooling (for Automation & KQL):** PowerShell with `Az` modules installed and access to **Microsoft Sentinel > Logs**.

---

## Step-by-Step Lab Execution

1. **Configure Windows Security Events via AMA (with DCRs) and Plan WEF**
   - In **Microsoft Sentinel > Data connectors**, select the **Windows Security Events via AMA** connector and create or edit a **Data Collection Rule (DCR)** scoped to your Windows target(s) and event selection (*All events*, *Common*, or *Minimal* / custom XPath).
   - Confirm the **Azure Monitor Agent (AMA)** is associated with the DCR and verify events arrive in `SecurityEvent` or `WindowsEvent`.
   - Plan and configure **Windows Event Forwarding (WEF)** on a Windows collector/forwarder architecture (collector subscription, source-initiated vs. collector-initiated pull, WinRM/subscription configuration, and forwarding `ForwardedEvents` into Sentinel via AMA).

2. **Configure Syslog via AMA and Common Event Format (CEF) via AMA**
   - In **Microsoft Sentinel > Data connectors**, open **Syslog via AMA** and **Common Event Format (CEF) via AMA**.
   - Create DCRs specifying target Linux hosts/collectors, facilities, and severity levels.
   - Verify incoming records in the `Syslog` and `CommonSecurityLog` tables using KQL.

3. **Configure Collection of Azure Activity Logs via Azure Policy and Diagnostic Settings**
   - Configure **Diagnostic settings** on an Azure resource or subscription to stream **Azure Activity** logs to your Log Analytics workspace (`AzureActivity`).
   - Assign or review an **Azure Policy** initiative/definition that audits or deploys diagnostic settings for Azure Activity logs across subscriptions/resources so coverage stays standardized.

4. **Ingest Threat Indicators and Create a Custom Log Table**
   - Enable a **Threat Intelligence** connector (such as **Threat Intelligence Platforms** or **TAXII**) or create a sample indicator in **Threat intelligence**, then confirm it appears in `ThreatIntelligenceIndicator`.
   - Create a **Custom log table** (`*_CL`) in the Log Analytics workspace (via DCR / Logs Ingestion API or custom table creation workflow), ingest sample records, and query the custom table in **Logs**.

5. **Configure Analytics Rules (Scheduled, NRT, Threat Intelligence, Machine Learning)**
   - In **Microsoft Sentinel > Analytics > Create**, build and verify:
     - A **Scheduled** analytics rule (aggregation over a lookback window, e.g., every 5 minutes looking back 1 hour).
     - A **Near-Real-Time (NRT)** analytics rule (runs every minute on single-event / near-real-time conditions without time-window aggregations).
     - A **Threat intelligence** analytics rule matching indicators against workspace telemetry.
     - A **Machine learning** (or built-in behavioral/ML) analytics rule where applicable in your workspace.
   - Configure **Entity mapping** (`Account`, `Host`, `IP`, `URL`, `FileHash`), **Incident settings** (alert grouping), and **Automated response** (automation rules).

6. **Analyze MITRE ATT&CK Coverage and Configure Anomalies**
   - Open **MITRE ATT&CK** in **Microsoft Sentinel** to inspect active analytics rule coverage across tactics and techniques and spot unmonitored gaps.
   - Open **Anomalies** in **Microsoft Sentinel** to review anomaly detection rules, adjust thresholds/status where supported, and validate how anomalies surface in investigation workflows.

7. **Run KQL Practice & Daily Drills**
   - Open **Microsoft Sentinel > Logs** and practice time-window filtering (`ago()`, `between()`), field extraction (`parse`, `extract`), and comparing single-event NRT queries against aggregation-based Scheduled queries.
   - Run the **Daily Drill** query below joining `SecurityEvent` (or `WindowsEvent`) with `ThreatIntelligenceIndicator` and mapping `Account`, `IP`, and `Host` entities.

---

## KQL Practice & Daily Drills

### Detection & Extraction Reference

* **NRT vs. Scheduled Rules:** NRT rules evaluate every minute and do not support time-window aggregations (`summarize` across sliding windows / `make_set` history joins) in the same way Scheduled rules do; keep NRT logic lightweight and single-event or tightly bounded.
* **Field Extraction (`parse` & `extract`):** Use `extract` with a regex pattern or `parse` with literal delimiters to pull structured values out of raw `SyslogMessage`, `AdditionalFields`, or custom `*_CL` strings.

### Daily Drill — Scheduled Rule Joining `SecurityEvent` with `ThreatIntelligenceIndicator`

```kusto
let Lookback = 1h;
let ActiveTiIPs =
    ThreatIntelligenceIndicator
    | where TimeGenerated >= ago(14d)
    | where Active == true and ExpirationDateTime > now()
    | where isnotempty(NetworkIP)
    | summarize arg_max(TimeGenerated, *) by NetworkIP;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where isnotempty(IpAddress)
| join kind=inner ActiveTiIPs on $left.IpAddress == $right.NetworkIP
| project
    TimeGenerated,
    Computer,
    Account,
    IpAddress,
    EventID,
    Activity,
    ThreatType,
    ConfidenceScore,
    Description
| order by TimeGenerated desc
```

---

## PowerShell Automation Snippets

> **Note:** Visual MITRE ATT&CK matrix inspection, WEF Group Policy/subscription authoring, and certain portal connector/anomaly UI blades are primarily managed in the Azure/Sentinel portals; the PowerShell snippets below automate DCR/connector checks, Azure Activity diagnostic settings, custom table/query execution, and analytics rule listing.

```powershell
# 1. Connect to Azure and target Sentinel workspace
Connect-AzAccount
$SubscriptionId = "<your-subscription-id>"
$ResourceGroup  = "<your-rg-name>"
$WorkspaceName  = "<your-law-name>"
Set-AzContext -SubscriptionId $SubscriptionId

$Workspace = Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroup -Name $WorkspaceName

# 2. List Data Collection Rules (DCRs) in the resource group
Get-AzDataCollectionRule -ResourceGroupName $ResourceGroup |
  Select-Object Name, Location, @{N="Destinations";E={$_.Destination.LogAnalytics.WorkspaceResourceId -join ", "}}

# 3. Configure Azure Activity diagnostic setting on the current subscription
$SubScope = "/subscriptions/$SubscriptionId"
Set-AzDiagnosticSetting `
  -ResourceId $SubScope `
  -Name "sentinel-activity-diag" `
  -WorkspaceId $Workspace.ResourceId `
  -Category @("Administrative", "Security", "Policy", "Alert", "ServiceHealth") `
  -Enabled $true

# 4. Run the Daily Drill query against the Sentinel Log Analytics workspace
$DrillQuery = @"
let ActiveTiIPs =
    ThreatIntelligenceIndicator
    | where TimeGenerated >= ago(14d)
    | where Active == true
    | where isnotempty(NetworkIP)
    | summarize arg_max(TimeGenerated, *) by NetworkIP;
SecurityEvent
| where TimeGenerated >= ago(24h)
| where isnotempty(IpAddress)
| join kind=inner ActiveTiIPs on $left.IpAddress == $right.NetworkIP
| project TimeGenerated, Computer, Account, IpAddress, EventID, ThreatType, ConfidenceScore
"@

Invoke-AzOperationalInsightsQuery `
  -WorkspaceId $Workspace.CustomerId `
  -Query $DrillQuery | Select-Object -ExpandProperty Results

# 5. List Microsoft Sentinel analytics rules via Azure REST API
$Token = (Get-AzAccessToken -ResourceUrl "[https://management.azure.com/](https://management.azure.com/)").Token
$Headers = @{ Authorization = "Bearer $Token" }
$RulesUri = "[https://management.azure.com](https://management.azure.com)$($Workspace.ResourceId)/providers/Microsoft.SecurityInsights/alertRules?api-version=2024-03-01"

$AlertRules = Invoke-RestMethod -Method Get -Uri $RulesUri -Headers $Headers
$AlertRules.value | Select-Object name,
                              kind,
                              @{N="DisplayName";E={$_.properties.displayName}},
                              @{N="Severity";E={$_.properties.severity}},
                              @{N="Enabled";E={$_.properties.enabled}}
```

---

## Best Practices for Saving Lab Costs

* **Filter Logs Inside DCRs Before Ingestion:** Only collect required Windows event IDs, Syslog facilities/severities, or CEF sources rather than ingesting verbose debug/audit noise into `Analytics` tier.
* **Keep Custom Table & Test Data Small:** Use small test payloads when validating `*_CL` custom tables and delete temporary test tables/rules after lab sign-off.
* **Deallocate Test VMs When Idle:** Stop/deallocate Windows and Linux test VMs whenever you are not actively testing AMA, WEF, Syslog/CEF, or analytics rules.
* **Avoid Overlapping Duplicate Connectors:** Do not run redundant legacy and AMA connectors for the same data source during lab exercises.

---

## Architecture & Workflow Diagrams

```mermaid
flowchart LR
    subgraph Sources["Log & Threat Sources"]
        WIN["Windows VMs & WEF\n(SecurityEvent / WindowsEvent)"]
        LNX["Linux / Appliances\n(AMA Syslog & CEF)"]
        AZ["Azure Subscription\n(Policy & Diagnostic Settings)"]
        TI["Threat Intelligence\n(TAXII / TIP / Indicators)"]
        CUST["Custom Ingestion\n(*_CL Tables)"]
    end

    subgraph Sentinel["Microsoft Sentinel Workspace"]
        DCR["Data Collection Rules\n& Connectors"]
        TABLES["Workspace Tables &\nThreatIntelligenceIndicator"]
        RULES["Analytics Rules\n(Scheduled, NRT, TI, ML)"]
        COV["MITRE ATT&CK Matrix\n& Anomalies"]
    end

    WIN --> DCR
    LNX --> DCR
    AZ --> TABLES
    TI --> TABLES
    CUST --> TABLES
    DCR --> TABLES
    TABLES --> RULES
    RULES --> COV
```

```mermaid
sequenceDiagram
    participant Src as Telemetry / Threat Intel
    participant LAW as Log Analytics Workspace
    participant Eng as Sentinel Detection Engine
    participant SOC as SOC Analyst

    Src->>LAW: Stream logs via AMA DCR / Diag Settings / Custom Table / TI
    LAW->>Eng: Evaluate Scheduled, NRT, TI & ML analytics rules
    Eng->>SOC: Generate alerts, incidents, anomalies & MITRE coverage view
    SOC->>LAW: Validate via KQL correlation & entity mapping
```

---

## Screenshot Evidence Placeholders

* `[Screenshot 1 — Windows AMA DCR, WEF & Syslog/CEF: Show configured DCRs and sample rows in SecurityEvent/WindowsEvent, Syslog, and CommonSecurityLog.]`
* `[Screenshot 2 — Azure Activity Logs, Threat Intel & Custom Table: Show diagnostic/policy setup, ThreatIntelligenceIndicator entries, and a queried *_CL custom log table.]`
* `[Screenshot 3 — Analytics Rules & Entity Mapping: Show configured Scheduled, NRT, Threat intelligence, or ML analytics rules with Account, IP, and Host entity mappings.]`
* `[Screenshot 4 — MITRE ATT&CK Matrix, Anomalies & KQL Drill: Show the MITRE ATT&CK coverage view, Anomalies blade, and query output from the TI + SecurityEvent join.]`

---

## Reference Resources

* [Send Windows Security Events to Microsoft Sentinel Using AMA](https://learn.microsoft.com/azure/sentinel/connect-windows-security-events-ama)
* [Collect Syslog and CEF Data with AMA in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/connect-syslog-ama-overview)
* [Connect Azure Activity Logs to Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/connect-azure-activity)
* [Create Custom Logs in Microsoft Sentinel with Logs Ingestion API](https://learn.microsoft.com/azure/sentinel/create-custom-log-table)
* [Create Analytics Rules to Detect Threats in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/detect-threats-built-in)
