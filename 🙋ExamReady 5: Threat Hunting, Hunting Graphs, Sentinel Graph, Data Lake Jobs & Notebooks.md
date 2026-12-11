# Lab 3 — Threat Hunting, Hunting Graphs, Sentinel Graph, Data Lake Jobs & Notebooks
`[SC-200 | Domain 3 | Advanced Hunting, Threat Analytics, Graph Exploration, Data Lake & Notebooks]`

> A single-page GitHub lab guide covering **Perform threat hunting (20–25%)** for Exam SC-200: **Advanced Hunting** in Microsoft Defender XDR, **Threat analytics**, **hunting graphs** (including blast radius), **Sentinel Graph**, **KQL jobs in Data lake** and **Summary rule tables**, **Notebooks** connected to the **Sentinel MCP Server**, KQL hunting drills, PowerShell automation snippets, cost-saving practices, Mermaid diagrams, and evidence placeholders.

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

This lab covers **Perform threat hunting (20–25%)** for Exam SC-200 across the **Microsoft Defender portal** (`security.microsoft.com`) and **Microsoft Sentinel**. You will write proactive **Advanced Hunting** KQL queries, interpret **Threat analytics** reports and exposure/mitigation guidance, build and explore **hunting graphs** (including blast radius), map multi-entity relationships in **Sentinel Graph**, configure **KQL jobs in Data lake** and **Summary rule tables**, hunt using **Notebooks** connected to the **Sentinel MCP Server**, save reusable hunting queries and bookmarks, and run a 14-day rare parent-child process / outbound destination hunt.

---

## Prerequisites

* **Tenant & Licenses:** Microsoft Entra ID tenant with Microsoft Defender XDR / Microsoft Defender for Endpoint and Microsoft Sentinel enabled on a Log Analytics workspace (with Data lake / summary tables and Notebook / MCP capabilities where configured).
* **Privileges:** **Security Reader** or **Threat Hunter** / **Security Administrator** in the Defender portal and **Microsoft Sentinel Reader** / **Contributor** on the Sentinel workspace and Azure storage/data lake resources as required.
* **Test Data & Endpoints:** At least one active endpoint generating `DeviceProcessEvents` and `DeviceNetworkEvents`, plus identity/alert/entity activity for graph exploration.
* **Local Tooling (for Automation & KQL):** PowerShell with `Az` modules installed, access to **Advanced hunting**, **Microsoft Sentinel**, and **Notebooks**.

---

## Step-by-Step Lab Execution

1. **Build Advanced Hunting Queries and Save Reusable Hunts/Bookmarks**
   - Open **Hunting > Advanced hunting** in the **Microsoft Defender portal** (and **Hunting / Logs** in **Microsoft Sentinel**).
   - Write proactive hunting queries using multi-table joins (`inner`, `leftouter`), dynamic arrays (`mv-expand`), and time-window filters (`Timestamp >= ago(14d)` or `TimeGenerated >= ago(14d)`).
   - Save reusable queries as custom hunting queries and create investigation **bookmarks** on notable rows/entities for incident follow-up.

2. **Interpret Threat Analytics in Microsoft Defender XDR**
   - Navigate to **Threat intelligence > Threat analytics** in the **Microsoft Defender portal**.
   - Open an active threat report and review **Analyst report**, **Affected assets / Exposure**, **Preventive controls / Mitigations**, and **Related hunting queries**.
   - Run the report's embedded or adapted hunting query against your environment to check whether indicators, processes, or configurations are present.

3. **Create and Explore Hunting Graphs and Sentinel Graph**
   - Use **Hunting graphs** to visualize relationships across identities, devices, files, IPs, and actions, and evaluate **blast radius** for a compromised or high-value node.
   - Explore **Sentinel Graph** to trace entity connections, attack paths, and related context across your security graph.
   - Pivot from graph nodes directly into underlying events or incident/hunting workflows.

4. **Configure KQL Jobs in Data Lake and Summary Rule Tables**
   - In **Microsoft Sentinel**, review **Data lake** storage and create/manage a **KQL job** to transform or aggregate historical/data-lake telemetry over a defined schedule or lookback.
   - Create or inspect a **Summary rule table** to pre-aggregate high-volume telemetry for faster, lower-cost hunting and trend analysis.
   - Query the resulting summary/data-lake output with KQL to verify schema, cadence, and row counts.

5. **Hunt with Notebooks Connected to the Sentinel MCP Server**
   - Open **Notebooks** in **Microsoft Sentinel** (or your connected notebook environment).
   - Verify or configure connectivity to the **Sentinel MCP Server** so AI/agentic notebook workflows can query Sentinel data and context safely.
   - Execute a notebook cell that queries Sentinel/Defender data, summarizes findings, and records hunt conclusions.

6. **Run KQL Practice & Daily Drills**
   - Practice dynamic array unpacking (`mv-expand`, `bag_unpack`), baseline comparisons, and `inner` vs. `leftouter` joins across Defender XDR and Sentinel tables.
   - Execute the **Daily Drill** query below to hunt for rare parent-child process pairs and abnormal outbound destinations over a 14-day lookback.

---

## KQL Practice & Daily Drills

### Hunting Techniques Reference

* **Joins (`inner` vs. `leftouter`):** Use `join kind=inner` when both sides must match (e.g., matching process execution to network activity); use `join kind=leftouter` when you want all primary events preserved even if enrichment/secondary rows are absent.
* **Dynamic Arrays (`mv-expand`):** Use `mv-expand` to split multi-valued JSON/dynamic arrays or comma/list fields into individual rows for per-item filtering and `summarize` counts.
* **Rare / Baseline Hunting:** Compute frequency over a 14-day window (`ago(14d)`) and filter for low-count (`<= 2` or `== 1`) pairs or destinations to surface anomalies.

### Daily Drill — Rare Parent-Child Processes & Outbound Destinations (14-Day Lookback)

```kusto
let Lookback = 14d;
let RareProcessPairs =
    DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | where isnotempty(InitiatingProcessFileName) and isnotempty(FileName)
    | extend ParentChild = strcat(tolower(InitiatingProcessFileName), " -> ", tolower(FileName))
    | summarize TotalExecs = count(), DistinctDevices = dcount(DeviceId),
                SampleCmd = any(ProcessCommandLine), LastSeen = max(Timestamp)
      by ParentChild, InitiatingProcessFileName, FileName
    | where TotalExecs <= 3;
RareProcessPairs
| join kind=leftouter (
    DeviceNetworkEvents
    | where Timestamp >= ago(Lookback)
    | where RemoteIPType != "Private"
    | summarize OutboundConnCount = count(), DistinctRemoteIPs = dcount(RemoteIP),
                SampleTargets = make_set(coalesce(RemoteUrl, RemoteIP), 10)
      by InitiatingProcessFileName
) on InitiatingProcessFileName
| project LastSeen, ParentChild, TotalExecs, DistinctDevices, OutboundConnCount,
          DistinctRemoteIPs, SampleTargets, SampleCmd
| order by TotalExecs asc, OutboundConnCount desc
```

---

## PowerShell Automation Snippets

> **Note:** Visual hunting graphs, Sentinel Graph exploration, Threat analytics report panels, and interactive Notebook cells are primarily operated in the Defender portal, Sentinel portal, and Notebook UI; the PowerShell snippets below automate Azure/Sentinel workspace queries, KQL job/summary-rule inspection, and saved hunt query management.

```powershell
# 1. Connect to Azure and target Sentinel Log Analytics workspace
Connect-AzAccount
$SubscriptionId = "<your-subscription-id>"
$ResourceGroup  = "<your-rg-name>"
$WorkspaceName  = "<your-law-name>"
Set-AzContext -SubscriptionId $SubscriptionId

$Workspace = Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroup -Name $WorkspaceName

# 2. Run the 14-day rare parent-child & outbound hunting query via PowerShell
$HuntQuery = @"
let Lookback = 14d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where isnotempty(InitiatingProcessFileName) and isnotempty(FileName)
| extend ParentChild = strcat(tolower(InitiatingProcessFileName), " -> ", tolower(FileName))
| summarize TotalExecs = count(), DistinctDevices = dcount(DeviceId) by ParentChild
| where TotalExecs <= 3
| order by TotalExecs asc
"@

Invoke-AzOperationalInsightsQuery `
  -WorkspaceId $Workspace.CustomerId `
  -Query $HuntQuery | Select-Object -ExpandProperty Results

# 3. List Microsoft Sentinel saved hunting queries via Azure REST API
$Token = (Get-AzAccessToken -ResourceUrl "[https://management.azure.com/](https://management.azure.com/)").Token
$Headers = @{ Authorization = "Bearer $Token" }
$SavedQueriesUri = "[https://management.azure.com](https://management.azure.com)$($Workspace.ResourceId)/providers/Microsoft.SecurityInsights/savedHuntingQueries?api-version=2024-03-01"

$SavedHunts = Invoke-RestMethod -Method Get -Uri $SavedQueriesUri -Headers $Headers
$SavedHunts.value | Select-Object name,
                              @{N="DisplayName";E={$_.properties.displayName}},
                              @{N="Category";E={$_.properties.category}},
                              @{N="Tags";E={$_.properties.tags -join ", "}}

# 4. Query a Sentinel Summary rule table (replace <SummaryTableName_CL> with your table name)
$SummaryTable = "<SummaryTableName_CL>"
$SummaryQuery = "$SummaryTable | where TimeGenerated >= ago(14d) | take 50"

Invoke-AzOperationalInsightsQuery `
  -WorkspaceId $Workspace.CustomerId `
  -Query $SummaryQuery | Select-Object -ExpandProperty Results
```

---

## Best Practices for Saving Lab Costs

* **Bound Lookback Windows:** Restrict ad-hoc and scheduled hunting queries to `ago(14d)` or narrower rather than scanning unlimited historical data when testing.
* **Use Summary Rule Tables for Repeated Hunts:** Pre-aggregate high-volume telemetry into summary rule tables so recurring dashboards and hunts scan compact rows instead of raw event logs.
* **Stop Compute & Notebooks When Idle:** Pause or shut down notebook compute sessions and deallocate test VMs as soon as a lab session finishes.
* **Clean Up Test Jobs & Artifacts:** Disable or delete temporary Data lake KQL jobs, summary rules, and test bookmarks/queries after completing lab validation.

---

## Architecture & Workflow Diagrams

```mermaid
flowchart LR
    subgraph HuntSources["Telemetry & Threat Context"]
        XDRT["Defender XDR Tables\n(DeviceProcessEvents,\nDeviceNetworkEvents)"]
        THREAT["Threat Analytics &\nIOCs"]
        DL["Sentinel Data Lake &\nSummary Rule Tables"]
    end

    subgraph HuntEngine["Threat Hunting & Graph Exploration"]
        AH["Advanced Hunting\n(Joins & mv-expand)"]
        HG["Hunting Graphs\n(Blast Radius)"]
        SG["Sentinel Graph\n(Entity Relationships)"]
        NB["Notebooks +\nSentinel MCP Server"]
    end

    XDRT --> AH
    THREAT --> AH
    DL --> AH
    AH --> HG
    AH --> SG
    AH --> NB
```

```mermaid
sequenceDiagram
    participant Hunter as Threat Hunter
    participant KQL as Advanced Hunting / Data Lake
    participant Graph as Hunting Graph / Sentinel Graph
    participant NB as Notebook (Sentinel MCP Server)

    Hunter->>KQL: Run 14-day rare parent-child & network hunt
    KQL-->>Hunter: Return candidate processes, IPs & counts
    Hunter->>Graph: Map relationships & blast radius across entities
    Hunter->>NB: Query via Sentinel MCP Server & document hunt findings
```

---

## Screenshot Evidence Placeholders

* `[Screenshot 1 — Advanced Hunting & Bookmarks: Show a multi-table or mv-expand KQL query, results, and a saved hunting query or bookmark.]`
* `[Screenshot 2 — Threat Analytics: Show a Threat analytics report, exposure/mitigation section, and executed hunting query.]`
* `[Screenshot 3 — Hunting Graph & Sentinel Graph: Show a hunting graph (including blast radius) and entity relationship view in Sentinel Graph.]`
* `[Screenshot 4 — Data Lake KQL Job, Summary Rule Table & Notebook: Show a configured Data lake KQL job or summary table and a Notebook cell connected to the Sentinel MCP Server.]`

---

## Reference Resources

* [Proactive Threat Hunting with Advanced Hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-overview)
* [Threat Analytics in Microsoft Defender XDR](https://learn.microsoft.com/defender-xdr/threat-analytics)
* [Hunting Graphs and Blast Radius in Microsoft Defender XDR](https://learn.microsoft.com/defender-xdr/hunting-graphs)
* [Microsoft Sentinel Data Lake and Summary Rules](https://learn.microsoft.com/azure/sentinel/)
* [KQL `mv-expand` and `join` Operators](https://learn.microsoft.com/kusto/query/)
