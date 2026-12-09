# 🎯 SC-200 Lab 5: Proactive Threat Hunting, Sentinel Graph & Data Lake Analytics

> **Domain Alignment:** Domain 3 — Perform Threat Hunting *(20–25% Exam Weight)*
>
> **Target Portals:** Microsoft Defender Unified Security Operations Portal (`https://security.microsoft.com`) & Azure Portal (`https://portal.azure.com`)
>
> **Estimated Duration:** 120 Minutes

## 1. Executive Summary

Reactive alert triage alone cannot catch novel Living-off-the-Land (LotL) binaries, zero-day exploits, or low-and-slow lateral movement. **Proactive Threat Hunting** combines hypothesis-driven **Kusto Query Language (KQL)** analytics, **Threat Analytics** intelligence, visual entity relationship mapping via **Hunting Graphs** and **Sentinel Graph**, large-scale historical queries using **Data Lake KQL Jobs** and **Summary Rule Tables**, and programmatic/AI-assisted investigation through **Microsoft Sentinel Notebooks** and the **Sentinel MCP (Model Context Protocol) Server**.

In this lab, you will act as a **Lead Threat Hunter**. You will execute multi-table KQL hunting queries correlating `DeviceProcessEvents`, `DeviceNetworkEvents`, and `IdentityLogonEvents`, pivot from **Threat Analytics** directly into active hunting queries, map lateral movement blast radius using **Hunting Graphs** and **Sentinel Graph**, schedule a **Data Lake KQL Job** and a **Summary Rule Table** for long-term behavioral baselining, and run an interactive **Sentinel Notebook** connected to **Sentinel MCP Server** tools.

> 💡 **SC-200 Exam Alignment Note:** Expect scenario questions testing your ability to choose the right KQL operator (`join kind=leftanti` for rare/new anomalies, `arg_max()` for latest entity state, `make_set()` for lateral movement fan-out), distinguish between **Summary Rule Tables** (scheduled aggregation of high-volume Data Lake/Analytics logs into lightweight Analytics-tier summary tables) and **Data Lake KQL Jobs** (ad-hoc/scheduled asynchronous queries over long-term Data Lake storage), and leverage **Sentinel Graph** / **Hunting Graphs** for blast-radius discovery.

## 2. Threat Hunting, Graph & Data Lake Architecture Diagram

The diagram below illustrates how raw telemetry across XDR, Analytics, and Data Lake tiers feeds your KQL hunts, graph models, summary tables, and AI-enabled notebooks.

```mermaid
flowchart TB
    subgraph Telemetry["1. Multi-Tier Security Telemetry"]
        XDR_T[("Defender XDR Tables<br/>DeviceProcessEvents, DeviceNetworkEvents,<br/>IdentityLogonEvents, EmailEvents")]
        ANA_T[("Sentinel Analytics Tier<br/>SigninLogs, SecurityEvent,<br/>CommonSecurityLog")]
        LAKE_T[("Sentinel Data Lake Tier<br/>Long-Term & High-Volume Verbose Logs")]
    end

    subgraph HuntingEngine["2. KQL Hunting & Aggregation Layer"]
        ADV_KQL["Advanced KQL Hunting<br/>join, parse, extract, arg_max, make_set"]
        TA["Threat Analytics<br/>Emerging Threat Reports & Hunting Queries"]
        KQL_JOB["Data Lake KQL Jobs<br/>Asynchronous Deep Historical Scans"]
        SUM_RULE["Summary Rule Tables<br/>Scheduled Aggregation to Analytics Tier"]
    end

    subgraph GraphNotebooks["3. Visual Graph & Programmatic Investigation"]
        H_GRAPH["Hunting Graphs<br/>Visual Blast Radius & Pivot Exploration"]
        S_GRAPH["Sentinel Graph<br/>Unified Security Entity Relationship Model"]
        NB_MCP["Sentinel Notebooks + MCP Server<br/>Jupyter/Python & AI Agent Tool Context"]
    end

    XDR_T --> ADV_KQL
    ANA_T --> ADV_KQL
    TA --> ADV_KQL
    LAKE_T --> KQL_JOB
    LAKE_T --> SUM_RULE
    ANA_T --> SUM_RULE
    SUM_RULE --> ANA_T
    ADV_KQL --> H_GRAPH
    ADV_KQL --> S_GRAPH
    S_GRAPH <--> NB_MCP
    KQL_JOB --> NB_MCP

    classDef storeNode fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef huntNode fill:#1E3A8A,stroke:#60A5FA,stroke-width:2px,color:#FFFFFF;
    classDef graphNode fill:#4C1D95,stroke:#C084FC,stroke-width:2px,color:#FAF5FF;

    class XDR_T,ANA_T,LAKE_T storeNode;
    class ADV_KQL,TA,KQL_JOB,SUM_RULE huntNode;
    class H_GRAPH,S_GRAPH,NB_MCP graphNode;
```

## 3. Prerequisites & Lab Environment Checklist

Verify the following before executing your hunting workflows:

| Requirement | Specification / Minimum Access | Purpose | 
| ----- | ----- | ----- | 
| **Defender XDR & Sentinel Access** | `https://security.microsoft.com` with **Security Operator** or **Microsoft Sentinel Contributor** | Running Advanced Hunting, Threat Analytics, Hunting Graphs, and Summary Rules | 
| **Sentinel Data Lake Enabled** | Workspace `law-sc200-sentinel-prod` with Data Lake / Auxiliary tier configured (from Lab 1) | Running Data Lake KQL jobs and Summary rule aggregations | 
| **Azure ML / Notebooks Workspace** | Azure Machine Learning workspace (or local VS Code / GitHub Copilot with Sentinel MCP Server) | Executing Sentinel Jupyter Notebooks and MCP Server tool queries | 
| **Ingested Lab Telemetry** | Endpoint, Identity, and Sentinel logs generated during Labs 1–4 | Ensuring realistic query matches during cross-table KQL joins | 

## 4. Step-by-Step Lab Instructions

### Task 1: Execute Advanced KQL Threat Hunting Queries Across XDR & Sentinel

In **Defender XDR Advanced Hunting** (`Hunting > Advanced hunting`), you can correlate endpoint, identity, email, and Sentinel tables in a single query.

#### Step 1.1: Hunt for Living-off-the-Land (LotL) Execution Followed by Outbound C2 (`join` + `parse`)

1. Open the **Microsoft Defender portal** (`https://security.microsoft.com`) and go to **Hunting > Advanced hunting**.

2. Paste and run the following query to correlate suspicious scripting/LotL processes (`DeviceProcessEvents`) with outbound external network connections (`DeviceNetworkEvents`) within a 5-minute window:

```kql
let SuspiciousBinaries = dynamic(["powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe"]);
let ProcEvents = DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ (SuspiciousBinaries)
| parse ProcessCommandLine with * "http" UrlProtocol "://" TargetDomain "/" *
| project ProcTime = Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessId, ProcessCommandLine, ParsedDomain = TargetDomain;
let NetEvents = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess"
| where not(ipv4_is_private(RemoteIP))
| project NetTime = Timestamp, DeviceId, InitiatingProcessId, RemoteIP, RemotePort, RemoteUrl;
ProcEvents
| join kind=inner (NetEvents) on DeviceId, $left.ProcessId == $right.InitiatingProcessId
| where NetTime between (ProcTime .. (ProcTime + 5m))
| summarize ConnectionCount = count(), RemoteIPs = make_set(RemoteIP, 10), RemotePorts = make_set(RemotePort, 10)
    by DeviceName, AccountName, FileName, ProcessCommandLine, bin(ProcTime, 15m)
| order by ProcTime desc
```

#### Step 1.2: Hunt for Lateral Movement Fan-Out & First-Time Logons (`make_set`, `arg_max`, `leftanti`)

1. Run a second hunting query to identify user accounts authenticating to **3 or more distinct hosts** over SMB/RDP (`IdentityLogonEvents`) and isolate **first-time logon anomalies** using `leftanti`:

```kql
// Baseline known user-to-device pairs over the prior 14 days (excluding last 24h)
let HistoricalBaseline = IdentityLogonEvents
| where Timestamp between (ago(14d) .. ago(1d))
| where ActionType == "LogonSuccess"
| distinct AccountUpn, DeviceName;
// Recent 24h logons never seen in the 14-day baseline
IdentityLogonEvents
| where Timestamp > ago(1d)
| where ActionType == "LogonSuccess"
| join kind=leftanti (HistoricalBaseline) on AccountUpn, DeviceName
| summarize
    LatestLogon = arg_max(Timestamp, Protocol, IPAddress),
    NewTargetHosts = make_set(DeviceName, 15),
    TargetHostCount = dcount(DeviceName)
    by AccountUpn
| where TargetHostCount >= 1
| order by TargetHostCount desc
```

2. Click **Save > Save as query** and name it `SC200 - Anomalous First-Time Lateral Logons`.

> 📸 **\[SCREENSHOT PLACEHOLDER 1.1\]**
> *Capture the **Advanced hunting** query editor showing the KQL results with `make_set` target hosts and `arg_max` latest logon details.*

### Task 2: Operationalize Threat Analytics & Map Blast Radius with Hunting Graphs

#### Step 2.1: Pivot from Threat Analytics to Active Hunting

1. In the **Microsoft Defender portal**, navigate to **Threat intelligence > Threat analytics**.

2. Open a high-impact active threat report (e.g., an active ransomware campaign or identity token-theft advisory).

3. Review the **Analyst report** tabs:

   * **Overview & Executive summary:** Attack vector and MITRE ATT&CK TTPs.

   * **Impacted assets:** Exposed or vulnerable devices in your tenant.

   * **Mitigations:** Missing security configurations (such as ASR rules or unpatched CVEs).

4. Switch to the **Hunting & detections** tab inside the Threat Analytics report, locate a published hunting query, and click **Run query in Advanced hunting** to execute it immediately against your tenant telemetry.

#### Step 2.2: Build a Visual Hunting Graph to Map Blast Radius

**Hunting Graphs** allow analysts to pivot visually from KQL query results across connected devices, users, IPs, and files to uncover hidden lateral movement paths.

```mermaid
flowchart LR
    U["Compromised User<br/>alex.morgan@contoso.com"] -->|Signed in from| IP["External Malicious IP<br/>198.51.100.42"]
    U -->|Logged onto| D1["Initial Host<br/>win-sc200-target"]
    D1 -->|Spawned Process| P1["powershell.exe -enc ..."]
    D1 -->|SMB / RDP Lateral Logon| D2["Secondary Host<br/>srv-sc200-app01"]
    D2 -->|Accessed File| F1["Sensitive_Credentials.xlsx"]

    classDef userNode fill:#312E81,stroke:#818CF8,color:#FFFFFF;
    classDef ipNode fill:#7F1D1D,stroke:#FCA5A5,color:#FFFFFF;
    classDef devNode fill:#0F172A,stroke:#38BDF8,color:#F8FAFC;
    classDef artNode fill:#065F46,stroke:#6EE7B7,color:#ECFDF5;

    class U userNode;
    class IP ipNode;
    class D1,D2 devNode;
    class P1,F1 artNode;
```

1. In **Advanced hunting**, run a query returning entity columns (`DeviceName`, `AccountUpn`, `RemoteIP`, `SHA256`):

```kql
union DeviceNetworkEvents, DeviceLogonEvents
| where Timestamp > ago(7d)
| where isnotempty(DeviceName) and (isnotempty(AccountName) or isnotempty(RemoteIP))
| project Timestamp, ActionType, DeviceName, AccountName, RemoteIP, InitiatingProcessFileName
| take 50
```

2. Above the results table, switch the view from **Table** to **Graph** (or click **Visualize in Hunting Graph**).

3. In the interactive **Hunting Graph** canvas:

   * Select a compromised **User** or **Device** node, right-click (or click the `+` expand icon), and select **Expand connected entities** (e.g., *Devices logged onto by this user* or *IPs contacted by this device*).

   * Inspect how the graph exposes multi-hop **blast radius** relationships that are difficult to spot in flat tabular logs.

   * Click **Save graph** (`SC200-Blast-Radius-Graph`) so Tier-3 responders can attach it to an incident investigation.

> 📸 **\[SCREENSHOT PLACEHOLDER 2.1\]**
> *Capture the **Hunting Graph** canvas showing connected User, Device, and IP nodes expanded during a blast-radius investigation.*

### Task 3: Explore Sentinel Graph Entity Relationships

**Sentinel Graph** builds a persistent, unified security knowledge graph across Microsoft Sentinel and Defender XDR entities—connecting cloud resources, identities, devices, network endpoints, and threat indicators into queryable relationship paths.

#### Step 3.1: Explore Entity Relationships in Sentinel Graph

1. In the **Microsoft Defender portal** (`https://security.microsoft.com`), navigate to **Microsoft Sentinel > Threat management > Sentinel Graph** (or **Investigation & response > Graph exploration**).

2. Search for a core entity from your lab environment (such as `win-sc200-target` or your test Entra ID user `alex.morgan@...`).

3. Inspect the unified relationship map:

   * View **Identity-to-Resource** permissions (Entra ID roles, Azure RBAC assignments, and OAuth app grants).

   * View **Host-to-Network** and **Alert-to-Entity** edges linking historical Sentinel alerts (`SecurityAlert`) with Defender XDR device telemetry.

4. Use the **Path Finding / Exposure** filter to check whether any compromised lab entity has a direct or multi-hop privilege path to a **Tier-0 / Critical Asset** (such as a Domain Controller or Key Vault).

> 📸 **\[SCREENSHOT PLACEHOLDER 3.1\]**
> *Capture the **Sentinel Graph** view illustrating multi-hop relationships between an identity, an endpoint, and an Azure/M365 resource.*

### Task 4: Run Data Lake KQL Jobs & Configure Summary Rule Tables

When organizations retain verbose firewall, DNS, or proxy logs in the **Sentinel Data Lake** tier for 1–12 years, scanning terabytes of raw data repeatedly with standard Analytics queries is slow and costly. **Data Lake KQL Jobs** and **Summary Rule Tables** solve this challenge.

| Capability | Data Lake KQL Job | Summary Rule Table | 
| ----- | ----- | ----- | 
| **Purpose** | Run asynchronous, deep historical KQL hunts across massive Data Lake datasets | Continuously aggregate high-volume raw logs into a compact **Analytics-tier** summary table (`_CL` / summary table) | 
| **Execution Model** | On-demand or scheduled asynchronous background job writing results to a target table | Scheduled recurring aggregation (e.g., hourly/daily) powering real-time alerts, workbooks, and fast hunts | 
| **Best Use Case** | Retroactive IOC sweeps over 6–12 months of archived Data Lake logs | Summarizing billions of DNS/firewall flows into hourly `(SourceIP, DestDomain, BytesSent)` baselines | 

#### Step 4.1: Submit a Data Lake KQL Job for Historical IOC Hunting

1. In the **Microsoft Defender portal**, navigate to **Microsoft Sentinel > Data lake > KQL jobs** (or **Logs > Data lake exploration**).

2. Click **+ New KQL job**:

   * **Job name:** `job-sc200-historical-ioc-sweep`

   * **Destination table:** `SC200_Historical_Hunt_Results_CL`

   * **Time range:** Last `90 days` (spanning both Analytics and Data Lake retention windows).

   * **Query:**

```kql
CommonSecurityLog
| where DestinationIP in ("198.51.100.42", "203.0.113.88") or DeviceAction =~ "blocked"
| summarize HitCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
    SourceHosts = make_set(SourceIP, 20)
    by DestinationIP, DestinationPort, DeviceProduct
```

3. Click **Run / Submit job** and monitor the job status until it transitions from `Running` to `Succeeded`.

4. Query `SC200_Historical_Hunt_Results_CL` in **Logs** to inspect the materialized results.

#### Step 4.2: Create a Summary Rule Table for Long-Term Behavioral Baselining

1. Navigate to **Microsoft Sentinel > Configuration > Summary rules** (or **Data lake > Summary rules**) and click **+ Create**.

2. Configure the Summary Rule:

   * **Rule name:** `sum-sc200-hourly-network-baseline`

   * **Destination table:** `NetworkTrafficHourlySummary_CL` *(stored in the **Analytics** tier for fast alerting and workbook visualizations)*.

   * **Aggregation schedule:** Every `1 hour` (bin size `1h`).

   * **KQL Aggregation Query:**

```kql
CommonSecurityLog
| summarize
    TotalConnections = count(),
    TotalBytesSent = sum(SentBytes),
    UniqueDestIPs = dcount(DestinationIP),
    UniqueDestPorts = dcount(DestinationPort)
    by SourceIP, DeviceVendor, bin(TimeGenerated, 1h)
```

3. Click **Review + create** > **Save**.

> 📸 **\[SCREENSHOT PLACEHOLDER 4.1\]**
> *Capture the **Data Lake KQL Jobs** status blade showing `Succeeded` alongside the **Summary rules** configuration for `NetworkTrafficHourlySummary_CL`.*

### Task 5: Execute a Sentinel Notebook & Explore Sentinel MCP Server Integration

For advanced statistical anomaly detection, external Threat Intelligence API enrichment, and graph analytics, analysts use **Microsoft Sentinel Notebooks** (powered by Jupyter/Python and `msticpy`) as well as the **Microsoft Sentinel MCP (Model Context Protocol) Server** to expose Sentinel tools, schemas, and hunting capabilities directly to AI coding/investigation agents.

#### Step 5.1: Launch and Run a Microsoft Sentinel Notebook

1. In the **Azure Portal** (`https://portal.azure.com`), open **Microsoft Sentinel (`law-sc200-sentinel-prod`) > Threat management > Notebooks**.

2. Select a built-in template such as **Guided Investigation - Process Alerts** (or click **Launch notebook** to open your linked **Azure Machine Learning** compute instance).

3. In the Jupyter Notebook cell, initialize `msticpy` and authenticate to your Sentinel workspace to pull recent alerts and visualize IP geolocation/threat intel:

```python
import msticpy as mp
from msticpy.data import QueryProvider

# Initialize msticpy configuration for Microsoft Sentinel
mp.init_notebook()
qry_prov = QueryProvider("AzureSentinel")
qry_prov.connect(workspace="law-sc200-sentinel-prod")

# Execute a hunting query directly from Python into a Pandas DataFrame
df_alerts = qry_prov.exec_query("""
    SecurityAlert
    | where TimeGenerated > ago(7d)
    | summarize AlertCount = count() by AlertName, AlertSeverity, ProviderName
    | order by AlertCount desc
""")
display(df_alerts.head(10))
```

#### Step 5.2: Connect an AI Agent to the Microsoft Sentinel MCP Server

The **Microsoft Sentinel MCP Server** allows AI clients (such as VS Code Copilot, Security Copilot agents, or custom agentic workflows) to securely discover Sentinel table schemas, inspect Sentinel Graph entities, and run read-only KQL hunting queries using natural language backed by Entra ID RBAC.

1. In your local development environment (or Azure Cloud Shell / VS Code), configure your MCP client configuration (`mcp.json`) to connect to the **Microsoft Sentinel MCP Server** endpoint using your Entra ID tenant and workspace context:

```json
{
  "servers": {
    "microsoft-sentinel-mcp": {
      "type": "http",
      "url": "https://sentinel.microsoft.com/mcp",
      "headers": {
        "x-ms-workspace-id": "<YOUR_LOG_ANALYTICS_WORKSPACE_ID>"
      }
    }
  }
}
```

2. Authenticate with your Entra ID analyst identity (enforcing least-privilege **Microsoft Sentinel Reader** RBAC) and issue a natural-language hunting prompt through the MCP-connected agent:

   > *"Using the Sentinel MCP tools, inspect the schema of `MicrosoftGraphActivityLogs` and `DeviceProcessEvents`, then generate and execute a KQL hunt for encoded PowerShell processes spawned within 10 minutes of a high-volume Graph API mail enumeration burst."*

3. Verify how the MCP Server translates the request into structured tool calls (`list_tables`, `get_table_schema`, `run_kql_query`), executes the query under your RBAC permissions, and returns grounded telemetry without manual copy-pasting.

> 📸 **\[SCREENSHOT PLACEHOLDER 5.1\]**
> *Capture the **Sentinel Jupyter Notebook** executing the `msticpy` query DataFrame or the **Sentinel MCP Server** tool execution output.*

## 5. Threat Hunting & SC-200 Best Practices

* **Master Key KQL Hunting Operators for the Exam:**

  * **`join kind=leftanti`:** Returns rows from the left table that have *no match* in the right table—the gold standard for hunting **first-time anomalies** (new processes, new ASN logins, new user-to-host lateral connections).

  * **`arg_max(Timestamp, *)`:** Deduplicates repeated events by returning the *single most recent row* per entity along with all its columns.

  * **`make_set()` vs. `make_list()`:** Use `make_set()` to build an array of *unique* values (e.g., distinct target hosts contacted) and `make_list()` when duplicate counts/ordering matter.

  * **`parse` vs. `extract`:** Use `parse` when extracting multiple structured fields from predictable log strings, and `extract` when matching a specific Regular Expression (Regex) pattern.

* **Always Filter Time First (`where Timestamp > ago(...)`):** In KQL, place time filters and equality filters (`==`, `in~`) immediately after the table name before running `join`, `extend`, or regex `matches regex` operations to avoid query timeouts.

* **Use Summary Rules to Bridge Data Lake & Real-Time Detections:** Analytics rules cannot directly query Data Lake tables on a 5-minute schedule. Always configure a **Summary Rule** to aggregate key metrics from the **Data Lake** tier into an **Analytics-tier** summary table, then attach your scheduled Analytics rule to that summary table.

* **Enforce Least Privilege on Notebooks & MCP Server:** Both Sentinel Notebooks and the Sentinel MCP Server execute with the **user's Entra ID RBAC identity**. Grant hunters **Microsoft Sentinel Reader** on production workspaces unless they explicitly require write access to update incidents or create rules.

## 6. Lab Cleanup Checklist

1. Stop or deallocate your **Azure Machine Learning compute instance** used for Sentinel Notebooks so you do not incur hourly VM compute charges.

2. Disable or delete the scheduled Summary Rule (`sum-sc200-hourly-network-baseline`) if you are finished testing Data Lake aggregations.

3. Review all saved queries (`SC200 - Anomalous First-Time Lateral Logons`) and Hunting Graphs (`SC200-Blast-Radius-Graph`) to confirm your Week 1–5 lab portfolio is documented for Week 6 final exam review.

## 7. Further Study & Official Documentation Resources

* **KQL for Threat Hunting & Defender XDR:** [Proactively hunt for threats with advanced hunting in Microsoft Defender](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview) & [KQL quick reference](https://learn.microsoft.com/en-us/kusto/query/kql-quick-reference)

* **Threat Analytics in Defender XDR:** [Track emerging threats with Threat Analytics](https://learn.microsoft.com/en-us/defender-xdr/threat-analytics)

* **Hunting Graphs & Sentinel Graph:** [Investigate with hunting graphs in Microsoft Defender](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-graph) & [Overview of Microsoft Sentinel Graph](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-graph-overview)

* **Sentinel Data Lake, KQL Jobs & Summary Rules:** [Microsoft Sentinel data lake overview](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-data-lake-overview) & [Aggregate data with summary rules in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/summary-rules)

* **Sentinel Notebooks & Sentinel MCP Server:** [Use Jupyter notebooks to hunt for security threats](https://learn.microsoft.com/en-us/azure/sentinel/notebooks) & [Microsoft Sentinel MCP Server overview](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-mcp-overview)
