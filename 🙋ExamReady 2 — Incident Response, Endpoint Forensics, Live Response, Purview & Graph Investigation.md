# Lab 2 — Incident Response, Endpoint Forensics, Live Response, Purview & Graph Investigation
`[SC-200 | Domain 2 | Incident Triage, Device Forensics, Live Response, M365 & Graph Telemetry]`

> A single-page GitHub lab guide covering **Respond to security incidents (35–40%)** for Exam SC-200: triaging and correlating multi-stage, multi-domain, and lateral movement incidents (including **Microsoft Security Copilot** / agentic AI workflows), investigating device timelines and running **Live Response** commands or investigation packages, reviewing **Automatic attack disruption**, investigating Microsoft 365 activity using **Microsoft Purview Audit** and **Content search in eDiscovery**, analyzing **Microsoft Graph activity logs**, KQL correlation drills, PowerShell automation snippets, cost-saving practices, Mermaid diagrams, and screenshot placeholders.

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

This lab covers **Respond to security incidents (35–40%)** for Exam SC-200 inside the **Microsoft Defender portal** (`security.microsoft.com`), **Microsoft Sentinel**, and **Microsoft Purview**. You will triage and correlate multi-stage, multi-domain, and lateral movement incidents (leveraging embedded **Microsoft Security Copilot** / agentic AI summaries and investigation steps where available), inspect endpoint device timelines and execute **Live Response** commands or investigation packages, check automatic attack disruption outcomes, search **Microsoft Purview Audit** and **Content search in eDiscovery**, query **Microsoft Graph activity logs**, and run cross-table KQL correlation drills across endpoints, identities, and email/M365 events.

---

## Prerequisites

* **Tenant & Licenses:** Microsoft Entra ID tenant with Microsoft Defender XDR / Microsoft Defender for Endpoint, Microsoft Sentinel enabled on a Log Analytics workspace, and Microsoft Purview / Microsoft 365 auditing enabled.
* **Privileges:** **Security Operator** or **Security Reader** / **Incident Commander** permissions in Defender XDR and **Microsoft Sentinel Responder** on the Sentinel workspace, plus **Audit Logs** / **eDiscovery Manager** permissions in Microsoft Purview.
* **Test Endpoints & Activity:** At least one onboarded endpoint generating process and network telemetry, plus sample Microsoft 365, Entra ID, and Graph API activity.
* **Local Tooling (for Automation & KQL):** PowerShell with `Az` and `Microsoft.Graph` modules installed, plus access to **Microsoft Sentinel > Logs** and **Microsoft Defender > Hunting > Advanced hunting**.

---

## Step-by-Step Lab Execution

1. **Triage and Correlate Multi-Stage, Multi-Domain, and Lateral Movement Incidents**
   - Open **Incidents & alerts** in the **Microsoft Defender portal** (and **Incidents** in **Microsoft Sentinel**).
   - Filter by severity, status, assignment, and alert source to identify multi-stage, multi-domain, or lateral movement activity.
   - Inspect related alerts, linked entities (users, devices, IP addresses, mailboxes, applications), and incident correlation context.
   - Use **Microsoft Security Copilot** / investigation summaries (where available) to accelerate triage, assign an incident owner, update status and classification, and record structured investigation notes.

2. **Investigate Device Timelines, Live Response, and Automatic Attack Disruption**
   - Open a target device from the incident or **Assets > Devices** and review the **Device timeline** to trace events chronologically.
   - Verify any **Automatic attack disruption** or **Automated investigation and response (AIR)** containment actions recorded for the device.
   - Start a **Live Response** session on a test device (or trigger a **Collect investigation package** action) and run read-only triage commands (such as listing active processes, network connections, scheduled tasks, or autoruns/services).
   - End the Live Response session cleanly once diagnostic output is captured.

3. **Investigate Microsoft 365 Activity via Microsoft Purview Audit and eDiscovery**
   - Open the **Microsoft Purview portal** and go to **Solutions > Audit** (or **Audit**).
   - Search audit records by user, date/time window, operation, or record type, and review or export matching entries.
   - Go to **Solutions > eDiscovery** (or **Content search** in eDiscovery), create a scoped search or case query across target mailboxes/sites with date or keyword filters, run the search, and inspect the results summary.

4. **Investigate Microsoft Graph Activity Logs**
   - Verify **Microsoft Graph activity logs** are flowing into your Sentinel Log Analytics workspace (`MicrosoftGraphActivityLogs`).
   - Query `MicrosoftGraphActivityLogs` to spot unusual API methods/URIs, response status codes, service principals, users, client IPs, or user agents.
   - Correlate suspicious Graph calls with sign-in logs or endpoint/M365 events within the same incident window.

5. **Run KQL Practice & Daily Drills**
   - Open **Advanced hunting** in Defender XDR and **Logs** in Microsoft Sentinel.
   - Practice correlating events across `DeviceProcessEvents`, `DeviceNetworkEvents`, `IdentityLogonEvents`, `EmailEvents`, and `EmailAttachmentInfo` using keys such as `DeviceId`, `AccountUpn`, or `NetworkMessageId`.
   - Execute the **Daily Drill** query below to trace a process chain from initial execution to outbound network connections within a 30-minute window.

---

## KQL Practice & Daily Drills

### Cross-Table Correlation Reference

* **Endpoint & Identity Keys:** Correlate `DeviceProcessEvents` and `DeviceNetworkEvents` on `DeviceId`, and `IdentityLogonEvents` on `AccountUpn` or `DeviceName`.
* **Email & Attachment Keys:** Correlate `EmailEvents` and `EmailAttachmentInfo` using `NetworkMessageId` alongside sender/recipient addresses or `SHA256`.
* **Time-Window Bounding:** Use `between (ProcTime .. (ProcTime + 30m))` and `datetime_diff("minute", NetTime, ProcTime)` to isolate causal activity around the suspect process launch.

### Daily Drill — Process Chain to Outbound Network Connection (`DeviceProcessEvents` & `DeviceNetworkEvents`)

```kusto
let WindowMinutes = 30;
let SuspectProcesses =
    DeviceProcessEvents
    | where Timestamp >= ago(7d)
    | where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe")
       or ProcessCommandLine has_any ("EncodedCommand", "FromBase64String", "Invoke-WebRequest", "downloadstring", "certutil")
    | project ProcTime = Timestamp, DeviceId, DeviceName, AccountName, AccountDomain,
              ParentProcess = InitiatingProcessFileName, ProcessName = FileName,
              ProcessCommandLine, ProcessId, InitiatingProcessId;
SuspectProcesses
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp >= ago(7d)
    | project NetTime = Timestamp, DeviceId, RemoteIP, RemotePort, RemoteUrl,
              InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
) on DeviceId
| where NetTime between (ProcTime .. (ProcTime + WindowMinutes * 1m))
| extend MinutesAfterProcess = datetime_diff("minute", NetTime, ProcTime)
| project ProcTime, NetTime, MinutesAfterProcess, DeviceName, AccountName,
          ParentProcess, ProcessName, ProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
| order by ProcTime desc
```

---

## PowerShell Automation Snippets

> **Note:** Live Response interactive sessions, Purview Content search execution, and Security Copilot summaries are primarily performed in their web portals; the PowerShell snippets below query Microsoft Graph activity logs in Sentinel, list Sentinel incidents, and query Microsoft Graph audit data.

```powershell
# 1. Connect to Azure and target Sentinel workspace
Connect-AzAccount
$SubscriptionId = "<your-subscription-id>"
$ResourceGroup  = "<your-rg-name>"
$WorkspaceName  = "<your-law-name>"
Set-AzContext -SubscriptionId $SubscriptionId

$Workspace = Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroup -Name $WorkspaceName

# 2. Query MicrosoftGraphActivityLogs in Microsoft Sentinel for unusual API calls
$GraphActivityQuery = @"
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(24h)
| summarize CallCount = count(), DistinctIPs = dcount(IPAddress) by RequestMethod, ApiVersion, ResponseStatusCode, UserId, AppId, IPAddress
| order by CallCount desc
"@

Invoke-AzOperationalInsightsQuery `
  -WorkspaceId $Workspace.CustomerId `
  -Query $GraphActivityQuery | Select-Object -ExpandProperty Results

# 3. Query Sentinel incidents via Azure REST API
$Token = (Get-AzAccessToken -ResourceUrl "[https://management.azure.com/](https://management.azure.com/)").Token
$Headers = @{ Authorization = "Bearer $Token" }
$IncidentUri = "[https://management.azure.com](https://management.azure.com)$($Workspace.ResourceId)/providers/Microsoft.SecurityInsights/incidents?api-version=2024-03-01"

$Incidents = Invoke-RestMethod -Method Get -Uri $IncidentUri -Headers $Headers
$Incidents.value | Select-Object @{N="IncidentNumber";E={$_.properties.incidentNumber}},
                              @{N="Title";E={$_.properties.title}},
                              @{N="Severity";E={$_.properties.severity}},
                              @{N="Status";E={$_.properties.status}}

# 4. Connect to Microsoft Graph and inspect recent directory audit logs
Connect-MgGraph -Scopes "AuditLog.Read.All", "SecurityIncident.Read.All"
Get-MgAuditLogDirectoryAudit -Top 10 | Select-Object ActivityDateTime, ActivityDisplayName, Category, Result
```

---

## Best Practices for Saving Lab Costs

* **Limit Verbose Table Retention:** Keep short retention windows on high-volume tables (`MicrosoftGraphActivityLogs`, `DeviceNetworkEvents`, `SecurityEvent`) in lab workspaces.
* **Scope Purview & eDiscovery Searches Tightly:** Narrow date ranges, users, and locations before running Audit or eDiscovery content searches to keep processing fast and minimal.
* **Deallocate Test VMs When Idle:** Stop/deallocate lab endpoints when you are not actively running Live Response, timeline forensics, or attack simulations.
* **Clean Up Temporary Artifacts:** End open Live Response sessions and remove temporary test incidents, comments, or sample searches after completing verification.

---

## Architecture & Workflow Diagrams

```mermaid
flowchart LR
    subgraph Sources["Telemetry & M365 Sources"]
        EP["Endpoint Timeline &\nLive Response"]
        PURV["Microsoft Purview\nAudit & eDiscovery"]
        GRAPH["Microsoft Graph\nActivity Logs"]
        MAIL["Email & Identity\nEvents"]
    end

    subgraph Triage["Incident Triage & Correlation"]
        XDR["Defender XDR Incidents\n& Attack Disruption"]
        SENT["Microsoft Sentinel\nIncidents & KQL"]
        COPILOT["Security Copilot /\nInvestigation Summary"]
    end

    EP --> XDR
    MAIL --> XDR
    XDR --> SENT
    PURV --> SENT
    GRAPH --> SENT
    SENT --> COPILOT
```

```mermaid
sequenceDiagram
    participant Analyst as SOC Analyst
    participant Inc as Defender XDR / Sentinel Incident
    participant Host as Target Endpoint (Live Response)
    participant Logs as Purview / Graph / Sentinel Logs

    Analyst->>Inc: Triage multi-stage / lateral movement alerts
    Analyst->>Logs: Pivot across Purview Audit, Graph logs & KQL timeline
    Analyst->>Host: Start Live Response & collect forensic evidence
    Host-->>Analyst: Return process, network & state output
    Analyst->>Inc: Update status, classification & response notes
```

---

## Screenshot Evidence Placeholders

* `[Screenshot 1 — Incident Triage & Correlation: Show a correlated incident with mapped entities, alerts, and triage notes/summary.]`
* `[Screenshot 2 — Device Timeline & Live Response: Show the endpoint timeline and an active/completed Live Response session or investigation package.]`
* `[Screenshot 3 — Microsoft Purview Audit & eDiscovery: Show Purview Audit search results and an eDiscovery content search query/results.]`
* `[Screenshot 4 — Microsoft Graph Activity Logs & KQL Drill: Show MicrosoftGraphActivityLogs query output and the process-to-network correlation query results.]`

---

## Reference Resources

* [Investigate Incidents in Microsoft Defender XDR](https://learn.microsoft.com/defender-xdr/investigate-incidents)
* [Live Response in Microsoft Defender for Endpoint](https://learn.microsoft.com/microsoft-365/security/defender-endpoint/live-response)
* [Microsoft Purview Audit Solutions Overview](https://learn.microsoft.com/purview/audit-solutions-overview)
* [Microsoft Graph Activity Logs in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/connect-microsoft-graph-activity-logs)
* [Advanced Hunting Schema Reference](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables)
