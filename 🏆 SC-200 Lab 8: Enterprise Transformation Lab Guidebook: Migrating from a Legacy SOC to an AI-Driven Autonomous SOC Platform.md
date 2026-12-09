# 🚀 Enterprise Transformation Lab Guidebook: Migrating from a Legacy SOC to an AI-Driven Autonomous SOC Platform

> **Architecture Track:** Enterprise SIEM/SOAR Modernization & Agentic SecOps Engineering
>
> **Core Platform Stack:** Microsoft Sentinel + Microsoft Defender XDR + Microsoft Security Copilot + Third-Party Ecosystem (ITSM, NGFW, Multi-Cloud, TI, ChatOps)
>
> **Target Audience:** Principal Security Architects, SOC Managers, Detection Engineers & Microsoft Security Consultants
>
> **Estimated Lab Duration:** 4–5 Hours *(Modular 5-Phase Implementation)*

---

## 1. Executive Summary

Traditional **Legacy Security Operations Centers (SOCs)**—built around on-premises or monolithic SIEMs, disconnected ticketing queues, brittle static SOAR scripts, and manual Tier-1 alert triage—are failing under modern cloud velocity and AI-accelerated cyberattacks. Analysts drown in thousands of un-correlated alerts, pay punitive ingestion fees for raw compliance logs, and spend hours pivoting manually across firewalls, Identity Providers (IdPs), Endpoint Detection & Response (EDR) consoles, and ITSM tools.

This **Transformation Lab Guidebook** provides a hands-on, end-to-end engineering blueprint for modernizing a Legacy SOC into an **AI-Driven Autonomous SOC Platform** centered on **Microsoft Sentinel** and the **Microsoft Defender Unified Security Operations Platform**. Across five progressive transformation labs, you will:

1. **Decommission Legacy SIEM Pipelines:** Migrate legacy Syslog/CEF collectors and overlapping SIEM rules to **Azure Monitor Agent (AMA)**, **Data Collection Rules (DCRs)**, and **Sentinel Data Lake** tiering.
2. **Integrate Third-Party Firewalls, Multi-Cloud & External EDR/IdP:** Ingest and normalize third-party telemetry (Palo Alto/Fortinet NGFW, AWS CloudTrail, Okta, CrowdStrike) using **ASIM (Advanced Security Information Model)** parsers and **Codeless Connector Framework (CCF)** pipelines.
3. **Build Bi-Directional Third-Party SOAR & ChatOps:** Orchestrate automated enrichment, firewall IP blocking, **ServiceNow / Jira** bi-directional incident syncing, and **Microsoft Teams / Slack** Adaptive Card approvals via **Azure Logic Apps** and **Managed Identities**.
4. **Operationalize AI-Driven Triage & Agentic SecOps:** Deploy **Embedded Microsoft Security Copilot**, **Agentic AI Triage Workflows** (Phishing & Alert Triage Agents), **Sentinel Graph** blast-radius modeling, and the **Microsoft Sentinel MCP (Model Context Protocol) Server**.
5. **Validate Transformation ROI & Cutover Governance:** Measure before-and-after **MTTT/MTTC** compression, ingestion cost savings, and execute a zero-downtime parallel-run cutover.

> 💡 **Architectural North Star:** In an AI-Driven SOC, **humans govern strategy, novel threat hunting, and high-impact approvals**, while **Data Lake tiering, ASIM normalization, Automatic Attack Disruption, Logic Apps SOAR, and Agentic AI** execute 80%+ of repetitive collection, enrichment, correlation, and containment autonomously.

---

## 2. Legacy SOC vs. AI-Driven SOC Target Architecture

The architectural diagram below contrasts the fragmented **Legacy SOC** model against the unified, AI-driven **Microsoft Sentinel + Defender XDR + Third-Party Ecosystem** platform you will construct in this guidebook.

```mermaid
flowchart TB
    subgraph Legacy["Legacy SOC (Before Transformation)"]
        L_SIEM["Monolithic Legacy SIEM<br/>(High License Cost, Rigid Schema)"]
        L_T1["Manual Tier-1 Triage<br/>(Copy-Paste Across 8 Consoles)"]
        L_TICK["Disconnected ITSM Queue<br/>(Manual Ticket Creation)"]
        L_SIEM --> L_T1 --> L_TICK
    end

    subgraph Sources["1. Unified Microsoft & Third-Party Telemetry"]
        MS_XDR["Microsoft Defender XDR<br/>(MDE, MDI, MDO, MDA, Entra ID)"]
        TP_FW["Third-Party NGFW & Network<br/>(Palo Alto, Fortinet, Cisco, Zscaler)"]
        TP_CLOUD["Multi-Cloud & Third-Party IdP/EDR<br/>(AWS CloudTrail, GCP, Okta, CrowdStrike)"]
        TP_TI["External Threat Intel Feeds<br/>(Recorded Future, MISP, TAXII)"]
    end

    subgraph Ingestion["2. Modern Ingestion, ASIM & Storage Tiering"]
        AMA_CCF["AMA + DCR XPath Filters &<br/>Codeless Connector Framework (CCF)"]
        ASIM["ASIM Normalization Layer<br/>(Unified Network, Auth, Process, DNS)"]
        ANA_STORE[("Sentinel Analytics Tier<br/>(Real-Time Detections & NRT)")]
        LAKE_STORE[("Sentinel Data Lake Tier<br/>(Long-Term Retention, KQL Jobs,<br/>Summary Rule Tables)")]
    end

    subgraph AI_SOAR["3. AI-Driven Correlation, Graph & Bi-Directional SOAR"]
        S_GRAPH["Sentinel Graph & Hunting Graphs<br/>(Cross-Domain Blast Radius)"]
        COPILOT["Embedded Security Copilot &<br/>Agentic AI Triage Workflows"]
        MCP["Sentinel MCP Server<br/>(AI Agent Schema & KQL Tools)"]
        SOAR_ENG["Sentinel Automation Rules +<br/>Azure Logic Apps (Managed Identity)"]
    end

    subgraph ThirdPartyActions["4. Integrated Enterprise Ecosystem"]
        ITSM["ServiceNow / Jira ITSM<br/>(Bi-Directional Incident Sync)"]
        CHAT["Microsoft Teams / Slack<br/>(Adaptive Card Analyst Approvals)"]
        FW_BLOCK["Third-Party Firewall / IdP API<br/>(Dynamic Blocklist & Session Revoke)"]
    end

    Legacy -. "Phased Parallel Cutover" .-> Ingestion

    MS_XDR --> ANA_STORE
    TP_FW & TP_CLOUD --> AMA_CCF --> ASIM
    ASIM --> ANA_STORE
    ASIM --> LAKE_STORE
    TP_TI --> ANA_STORE
    LAKE_STORE -- "Summary Rules" --> ANA_STORE

    ANA_STORE --> S_GRAPH
    ANA_STORE --> COPILOT
    S_GRAPH <--> MCP
    COPILOT <--> MCP
    COPILOT --> SOAR_ENG

    SOAR_ENG <--> ITSM
    SOAR_ENG <--> CHAT
    SOAR_ENG --> FW_BLOCK

    classDef legNode fill:#7F1D1D,stroke:#FCA5A5,stroke-width:2px,color:#FEF2F2;
    classDef srcNode fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef ingNode fill:#1E3A8A,stroke:#60A5FA,stroke-width:2px,color:#FFFFFF;
    classDef aiNode fill:#4C1D95,stroke:#C084FC,stroke-width:2px,color:#FAF5FF;
    classDef actNode fill:#065F46,stroke:#34D399,stroke-width:2px,color:#ECFDF5;

    class L_SIEM,L_T1,L_TICK legNode;
    class MS_XDR,TP_FW,TP_CLOUD,TP_TI srcNode;
    class AMA_CCF,ASIM,ANA_STORE,LAKE_STORE ingNode;
    class S_GRAPH,COPILOT,MCP,SOAR_ENG aiNode;
    class ITSM,CHAT,FW_BLOCK actNode;
```

---

## 3. Transformation Capability Matrix & Lab Prerequisites

### 3.1 Legacy vs. AI-Driven SOC Architectural Shifts

| Operational Dimension | Legacy SOC Reality | AI-Driven Sentinel + XDR Target State |
| :--- | :--- | :--- |
| **Telemetry Collection** | Heavy legacy agents, unfiltered Syslog collectors, duplicate log copies across tools | **Azure Monitor Agent (AMA)** with **DCR XPath filtering** + **Codeless Connector Framework (CCF)** REST API ingestion |
| **Storage Economics** | One expensive flat ingestion tier for all logs; short 30–90 day retention | Dual-tier **Analytics** (hot alerts) + **Data Lake** (up to 12-year low-cost retention) bridged by **Summary Rules** |
| **Vendor Lock-In & Schemas** | Rewriting detection rules every time a firewall or cloud vendor changes | **ASIM (Advanced Security Information Model)** vendor-agnostic normalized parsers (`_Im_NetworkSession`, `_Im_Authentication`) |
| **Tier-1 Triage & Investigation** | Manual enrichment across VirusTotal, Whois, AD, and firewall consoles (45+ mins/alert) | **Embedded Security Copilot**, **Agentic AI Triage Agents**, and **Sentinel Graph** instant blast-radius synthesis (`< 5 mins`) |
| **Response & Containment** | Emailing firewall/IT teams and waiting hours for ticket queues | **Automatic Attack Disruption** + **Logic Apps SOAR** bi-directional **ServiceNow/Jira**, **Teams ChatOps**, and **Firewall API** containment |

### 3.2 Lab Environment & Integration Prerequisites

| Requirement | Specification / Minimum Access | Purpose |
| :--- | :--- | :--- |
| **Azure & Sentinel Workspace** | `law-sc200-sentinel-prod` onboarded to `https://security.microsoft.com` | Core SIEM, Data Lake, ASIM, and Automation engine |
| **Resource Groups** | `rg-sc200-secops-lab` (Sentinel) & `rg-sc200-soar-playbooks` (Logic Apps) | Enforcing least-privilege RBAC isolation between SIEM and SOAR |
| **Third-Party Sandbox Endpoints** | Developer/Sandbox instances (or Webhook/Mock API endpoints) for **ServiceNow / Jira**, **Microsoft Teams**, and **VirusTotal / AbuseIPDB** | Testing real-world bi-directional ITSM, ChatOps, and Threat Intel enrichment |
| **Multi-Cloud / Third-Party Logs** | Sample **AWS CloudTrail**, **Okta**, or **Palo Alto CEF** logs (live or simulated via AMA/DCE) | Testing ASIM vendor-agnostic normalization and cross-platform detections |
| **AI & MCP Capabilities** | **Microsoft Security Copilot** (SCUs provisioned) and/or **VS Code + Sentinel MCP Server** | Executing AI incident summarization, Agentic triage, and MCP natural-language hunts |

---

## 4. Step-by-Step Transformation Labs

### Phase 1 Lab: Legacy SIEM Pipeline Migration, DCR Filtering & Data Lake Tiering

Legacy SIEMs routinely ingest raw, un-parsed logs that inflate licensing costs by 40–60%. In Phase 1, you will build a cost-optimized ingestion pipeline combining **DCR edge filtering**, **Data Lake storage**, and **Summary Rules**.

#### Step 1.1: Create a High-Efficiency DCR with XPath Noise Filtering

1. In the **Azure Portal** (`https://portal.azure.com`), navigate to **Monitor > Data Collection Rules** and click **+ Create**.
2. Name the rule `dcr-modern-soc-win-filtered` inside `rg-sc200-secops-lab`.
3. On the **Collect and deliver** tab, select **Windows Event Logs** > **Custom** and paste a targeted XPath filter that captures high-value security events while dropping noisy Filtering Platform (`5156`) and redundant logoff (`4634`) noise at the agent edge:
   ```xml
   Security!*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672 or EventID=4688 or EventID=4697 or EventID=4698 or EventID=4720 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=1102)]]
   ```
4. Set the destination to `law-sc200-sentinel-prod` (`Microsoft-SecurityEvent`) and deploy.

#### Step 1.2: Configure Data Lake Tiering & Summary Rule Aggregation

1. Open **Log Analytics workspaces > `law-sc200-sentinel-prod` > Settings > Tables**.
2. Locate your high-volume network/firewall table (`CommonSecurityLog` or `AzureDiagnostics`), click `...` > **Manage table**, and configure **30–90 days Interactive (Analytics)** retention with **365–2,555 days Total (Data Lake)** retention.
3. Navigate to **Microsoft Sentinel > Configuration > Summary rules** (`https://security.microsoft.com`) and create an hourly aggregation rule (`sum-modern-soc-firewall-rollup`) writing into `FirewallHourlyBaseline_CL` (Analytics tier) so long-term Data Lake traffic remains instantly queryable by scheduled detections and Security Copilot:
   ```kql
   CommonSecurityLog
   | summarize
       TotalSessions = count(),
       TotalBytesOut = sum(SentBytes),
       DistinctDestIPs = dcount(DestinationIP),
       BlockedCount = countif(DeviceAction =~ "block" or DeviceAction =~ "drop")
       by SourceIP, DeviceVendor, bin(TimeGenerated, 1h)
   ```

> 📸 **[SCREENSHOT PLACEHOLDER 1.1]**
> *Capture the **Custom XPath DCR** configuration and the **Summary Rules** blade showing `FirewallHourlyBaseline_CL` active.*

---

### Phase 2 Lab: Third-Party Ecosystem Integration & ASIM Normalization

Enterprise SOCs rarely run a single vendor across every layer. In Phase 2, you will integrate third-party **Firewall (Palo Alto/Fortinet)**, **Identity Provider (Okta)**, and **Multi-Cloud (AWS CloudTrail)** telemetry, then normalize them using **ASIM (Advanced Security Information Model)** so a single KQL detection works across *all* vendors simultaneously.

```mermaid
flowchart LR
    PA["Palo Alto / Fortinet NGFW<br/>(CommonSecurityLog)"] --> ASIM_NET["ASIM Network Parser<br/>_Im_NetworkSession"]
    AZ_FW["Azure Firewall / NSG<br/>(AZFWNetworkRule)"] --> ASIM_NET
    OKTA["Okta SSO Logs<br/>(Okta_CL)"] --> ASIM_AUTH["ASIM Authentication Parser<br/>_Im_Authentication"]
    ENTRA["Microsoft Entra ID<br/>(SigninLogs)"] --> ASIM_AUTH
    AWS["AWS CloudTrail<br/>(AWSCloudTrail)"] --> ASIM_AUDIT["ASIM Audit Event Parser<br/>_Im_AuditEvent"]

    ASIM_NET & ASIM_AUTH & ASIM_AUDIT --> UNIFIED_RULE["Vendor-Agnostic KQL Analytics &<br/>Security Copilot Hunting"]

    classDef vendor fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef asim fill:#1E3A8A,stroke:#60A5FA,stroke-width:2px,color:#FFFFFF;
    classDef detect fill:#065F46,stroke:#34D399,stroke-width:2px,color:#ECFDF5;

    class PA,AZ_FW,OKTA,ENTRA,AWS vendor;
    class ASIM_NET,ASIM_AUTH,ASIM_AUDIT asim;
    class UNIFIED_RULE detect;
```

#### Step 2.1: Deploy Third-Party Connectors via Content Hub & Codeless Connector Framework (CCF)

1. Open **Microsoft Defender Portal > Microsoft Sentinel > Content management > Content hub**.
2. Install the following multi-vendor solutions:
   * **Palo Alto Networks (Firewall)** or **Fortinet FortiGate** (ingests via AMA CEF into `CommonSecurityLog`).
   * **Amazon Web Services** (ingests CloudTrail, GuardDuty, and VPC Flow Logs via AWS S3/SQS connector into `AWSCloudTrail`).
   * **Okta Single Sign-On** (ingests via Codeless Connector Framework REST API polling into `Okta_CL`).
3. Verify the **ASIM Parsers** solution is deployed (built-in by default in modern Sentinel workspaces).

#### Step 2.2: Build a Vendor-Agnostic ASIM Detection Rule

1. Open **Sentinel > Analytics > + Create > Scheduled query rule** named `ModernSOC - Cross-Vendor Brute Force & Impossible Travel (ASIM)`.
2. Paste the following **ASIM-normalized KQL query**, which simultaneously evaluates **Entra ID**, **Okta**, **Windows Security Events**, and **Linux SSH** without writing vendor-specific table joins:
   ```kql
   _Im_Authentication(starttime=ago(1h), eventresult='Failure')
   | summarize
       FailedAttempts = count(),
       TargetApps = make_set(TargetAppName, 10),
       Vendors = make_set(EventVendor, 5),
       SourceIPs = make_set(SrcIpAddr, 10)
       by TargetUsername, bin(TimeGenerated, 15m)
   | where FailedAttempts >= 10
   | project TimeGenerated, TargetUsername, FailedAttempts, Vendors, TargetApps, SourceIPs
   ```
3. Map `Account` (`FullName` -> `TargetUsername`) and `IP` (`Address` -> `SourceIPs[0]`), and save the rule.

> 📸 **[SCREENSHOT PLACEHOLDER 2.1]**
> *Capture the **Content Hub** installed third-party solutions alongside the **ASIM `_Im_Authentication`** query returning normalized cross-vendor results.*

---

### Phase 3 Lab: Bi-Directional Third-Party SOAR, ITSM Sync & ChatOps Playbooks

Replacing manual ticket copy-pasting with **bi-directional SOAR** bridges the gap between the SOC, IT Operations (**ServiceNow / Jira**), Network Engineering (**Palo Alto/Fortinet Dynamic Address Groups**), and SOC Managers (**Microsoft Teams / Slack**).

#### Step 3.1: Architect the Multi-Tool SOAR Workflow in Azure Logic Apps

1. In `rg-sc200-soar-playbooks`, create a new Logic App named `pb-modern-soc-multitool-soar` with **System-Assigned Managed Identity** enabled (grant **Microsoft Sentinel Responder** on `rg-sc200-secops-lab`).
2. Open **Logic App Designer** and configure the **Microsoft Sentinel incident** trigger.
3. Add **Parallel Branches** after entity extraction (**Entities - Get IPs** and **Entities - Get Accounts**) to execute four integrated actions simultaneously:
   * **Branch A — Third-Party Threat Intel Enrichment (VirusTotal / AbuseIPDB HTTP Connector):**
     * Call the VirusTotal v3 API (`GET https://www.virustotal.com/api/v3/ip_addresses/@{items('For_each_IP')?['Address']}`) using an API key stored securely in **Azure Key Vault** (accessed via Managed Identity).
     * Parse the `malicious` engine count and reputation score.
   * **Branch B — Bi-Directional ITSM Incident Creation (ServiceNow / Jira Connector):**
     * Add the **ServiceNow - Create Record** (table: `incident`) or **Jira - Create Issue** action:
       * **Short Description:** `[Sentinel Incident #@{triggerBody()?['object']?['properties']?['incidentNumber']}] @{triggerBody()?['object']?['properties']?['title']}`
       * **Urgency / Severity:** Map dynamically from Sentinel incident severity (`High` -> `1 - High`).
       * **Correlation ID:** Store the `Incident ARM ID` so status updates in ServiceNow sync back to Sentinel via webhook.
   * **Branch C — ChatOps Human-in-the-Loop Approval (Microsoft Teams Adaptive Card):**
     * Add **Microsoft Teams - Post adaptive card and wait for a response** to your `#soc-tier2-escalations` channel.
     * Display the incident title, VirusTotal score, ServiceNow ticket number, and two interactive buttons: **`Approve Containment (Block IP & Disable User)`** vs. **`False Positive (Close Incident)`**.
   * **Branch D — Conditional Automated Containment (Third-Party Firewall & Entra ID):**
     * Add a **Condition** evaluating `SelectedAction == 'Approve Containment'` (or `VirusTotalMaliciousCount >= 5` for autonomous high-confidence blocking):
       * **If True:**
         1. Call your third-party firewall API (e.g., **Palo Alto PAN-OS XML/REST API** or **Azure Firewall IP Group update**) to push the malicious IP to `SOC-Dynamic-Blocklist`.
         2. Call **Microsoft Graph / Entra ID** (`Revoke user sign-in sessions`) if a compromised user entity is present.
         3. Update the Sentinel Incident with a formatted summary comment containing the ServiceNow ticket ID, VirusTotal verdict, and firewall block confirmation.

```mermaid
sequenceDiagram
    autonumber
    participant Sentinel as Microsoft Sentinel
    participant LogicApp as Azure Logic Apps (SOAR)
    participant VT as VirusTotal / Key Vault
    participant SNOW as ServiceNow / Jira ITSM
    participant Teams as Microsoft Teams ChatOps
    participant NGFW as Third-Party NGFW / Entra ID

    Sentinel->>LogicApp: Incident Created Trigger (Entities: IP, User)
    par Enrichment & Ticketing
        LogicApp->>VT: Query IP Reputation (Key Vault API Key)
        VT-->>LogicApp: Malicious Score = 14/90
    and
        LogicApp->>SNOW: Create Synchronized ITSM Ticket
        SNOW-->>LogicApp: Ticket INC0049182 Created
    end
    LogicApp->>Teams: Post Adaptive Card (Approve Containment?)
    Teams-->>LogicApp: Analyst Clicks "Approve Containment"
    LogicApp->>NGFW: Push IP to Dynamic Blocklist & Revoke User Tokens
    NGFW-->>LogicApp: Containment Confirmed (HTTP 200)
    LogicApp->>Sentinel: Post Audit Comment & Update Status to Active/Resolved
```

> 📸 **[SCREENSHOT PLACEHOLDER 3.1]**
> *Capture the **Logic App Designer** showing the parallel branches connecting **VirusTotal**, **ServiceNow**, **Microsoft Teams Adaptive Card**, and **Third-Party Firewall / Sentinel Update**.*

---

### Phase 4 Lab: Operationalizing Embedded Security Copilot, Agentic AI & Sentinel MCP Server

The defining leap from a *Modern SOAR SOC* to an **AI-Driven Autonomous SOC** is replacing static playbook rules with **reasoning AI agents** grounded in enterprise telemetry.

#### Step 4.1: Configure Embedded Security Copilot & Agentic AI Triage Workflows

1. Open the **Microsoft Defender Portal** (`https://security.microsoft.com`) and navigate to **System > Settings > Microsoft Security Copilot**.
2. Verify that **Microsoft Sentinel**, **Microsoft Defender XDR**, **Microsoft Entra**, **Microsoft Intune**, and **Third-Party Plugins** (such as **ServiceNow** and **VirusTotal** OpenAPI plugins) are enabled in the Security Copilot plugin manager.
3. Configure an **Agentic AI Triage Workflow** (such as the **Phishing Triage Agent** or **Alert Triage Agent** under **Security Copilot > Agents**):
   * Define the **Trigger Scope** (e.g., user-reported phishing submissions or `Medium`/`Low` informational alerts that traditionally overwhelm Tier-1 queues).
   * Configure **Guardrails & Human-in-the-Loop Escalation**: Allow the agent to autonomously inspect email headers, URL detonations, `SigninLogs`, and `DeviceProcessEvents`, close confirmed benign submissions with natural-language audit justifications, and escalate true positives with a pre-built **Guided Response** package.

#### Step 4.2: Execute Natural-Language Cross-Platform Hunts via Sentinel MCP Server

1. Connect your AI investigation client (e.g., VS Code Copilot / Enterprise AI Agent) to the **Microsoft Sentinel MCP Server** (`https://sentinel.microsoft.com/mcp`) using your Entra ID analyst identity.
2. Execute a multi-source natural-language hunting prompt spanning both Microsoft and third-party normalized tables:
   > *"Query Sentinel Graph and ASIM `_Im_NetworkSession` and `_Im_Authentication` tables over the past 24 hours. Identify any user who failed authentication on Okta or Entra ID more than 5 times, subsequently succeeded, and initiated outbound traffic through our Palo Alto firewall to an IP listed in `ThreatIntelligenceIndicator`. Summarize the blast radius and generate a containment checklist."*
3. Inspect how the MCP Server dynamically discovers the ASIM parser schemas, executes the KQL correlation under your RBAC permissions, traverses **Sentinel Graph** entity relationships, and outputs a structured executive briefing.

> 📸 **[SCREENSHOT PLACEHOLDER 4.1]**
> *Capture the **Security Copilot Plugin Manager** (showing Microsoft + ServiceNow/VirusTotal plugins enabled) and the **Agentic Triage / MCP Server** investigation output.*

---

### Phase 5 Lab: Parallel-Run Cutover Governance & Transformation ROI Validation

Never execute a "big-bang" rip-and-replace of a Legacy SIEM overnight. Follow a structured **3-Wave Parallel-Run Cutover** and validate measurable ROI.

#### Step 5.1: Execute the 3-Wave Legacy SIEM Decommissioning Plan

| Cutover Wave | Duration | Engineering Milestones | Exit Criteria Gate |
| :--- | :--- | :--- | :--- |
| **Wave 1: Dual-Ingestion & Shadow Mode** | Weeks 1–3 | Deploy AMA/DCRs and CCF connectors in parallel with Legacy SIEM; route verbose logs to **Sentinel Data Lake**; run Sentinel Analytics rules in shadow mode. | `100%` critical log sources verified in Sentinel; zero dropped heartbeat telemetry for 7 consecutive days. |
| **Wave 2: Primary Triage Cutover & SOAR Activation** | Weeks 4–6 | Switch SOC analysts to the **Microsoft Defender Unified Portal**; activate **Automatic Attack Disruption**, **Logic Apps ITSM/ChatOps**, and **Security Copilot**; freeze new rule creation on Legacy SIEM. | `>= 95%` alert parity validated; MTTT improved by `>= 50%`; ServiceNow bi-directional sync verified. |
| **Wave 3: Legacy SIEM Archive & Decommission** | Weeks 7–8 | Export historical Legacy SIEM compliance archives to immutable Azure Storage / Sentinel Data Lake; decommission Legacy SIEM collectors and licenses. | Legal/compliance sign-off on historical archive queryability; Legacy SIEM license renewal canceled. |

#### Step 5.2: Validate Transformation ROI with the Executive Before/After KQL Scorecard

1. Run the following query in **Sentinel > Logs** after 30 days of AI-Driven SOC operation to generate your **Transformation ROI Scorecard**:
   ```kql
   let TotalIncidents = toscalar(SecurityIncident | where TimeGenerated > ago(30d) | summarize dcount(IncidentNumber));
   let AutoClosedOrAI = toscalar(
       SecurityIncident
       | where TimeGenerated > ago(30d)
       | summarize arg_max(TimeGenerated, *) by IncidentNumber
       | where ModifiedBy has_any ("Automation", "Copilot", "Defender XDR", "Attack disruption")
       | count
   );
   SecurityIncident
   | where TimeGenerated > ago(30d)
   | summarize
       FirstSeen = min(CreatedTime),
       FirstTriage = minif(TimeGenerated, Status != "New"),
       ClosedTime = maxif(ClosedTime, Status == "Closed")
       by IncidentNumber
   | extend
       MTTT_Min = datetime_diff('minute', FirstTriage, FirstSeen),
       MTTC_Min = datetime_diff('minute', ClosedTime, FirstSeen)
   | summarize
       Total_30d_Incidents = TotalIncidents,
       Autonomous_AI_Handled_Pct = round((todouble(AutoClosedOrAI) / todouble(TotalIncidents)) * 100.0, 1),
       Median_MTTT_Minutes = percentile(MTTT_Min, 50),
       Median_MTTC_Minutes = percentile(MTTC_Min, 50)
   ```

> 📸 **[SCREENSHOT PLACEHOLDER 5.1]**
> *Capture the **Transformation ROI Scorecard** KQL output showing `Autonomous_AI_Handled_Pct`, `Median_MTTT_Minutes`, and `Median_MTTC_Minutes`.*

---

## 5. Enterprise AI-Driven SOC Best Practices

* **Normalize Early with ASIM Before Writing Custom Detections:** Whenever integrating third-party firewalls, proxies, DNS servers, or IdPs, map telemetry to **ASIM parsers** (`_Im_NetworkSession`, `_Im_Dns`, `_Im_Authentication`). This ensures your KQL rules, Sentinel Workbooks, and Security Copilot prompts remain completely resilient if the customer swaps Palo Alto for Fortinet or Okta for Entra ID.
* **Separate Autonomous Containment from Human-Approved Actions:** Allow **Automatic Attack Disruption** and high-confidence SOAR playbooks (e.g., blocking known C2 IPs on perimeter firewalls) to execute automatically (`0-touch`), while routing disruptive business actions (e.g., isolating a production ERP server or disabling a VIP executive account) through **Microsoft Teams Adaptive Cards** for 1-click analyst approval.
* **Store All Third-Party API Secrets in Azure Key Vault:** Never hardcode VirusTotal, ServiceNow, Okta, or Firewall API tokens inside Logic App parameters. Retrieve secrets dynamically at runtime using the Logic App's **System-Assigned Managed Identity** against **Azure Key Vault**.
* **Use Sentinel Data Lake + Summary Rules to Fund AI Investments:** Legacy SIEM migrations often stall on budget. By moving verbose firewall/VPC flow logs from the **Analytics** tier to the **Data Lake** tier and dropping noisy Windows Event IDs (`5156`) via **DCR XPath filters**, enterprises routinely save 30–50% on SIEM ingestion—reinvesting those savings directly into **Microsoft Security Copilot SCUs**.
* **Enforce Least-Privilege RBAC Across Human Analysts & AI Agents:** Both **Embedded Security Copilot** and the **Sentinel MCP Server** inherit the executing user's Entra ID and Sentinel RBAC permissions. Restrict write actions (`Update incident`, `Run playbook`) to **Microsoft Sentinel Responder** and enforce **Privileged Identity Management (PIM)** for **Microsoft Sentinel Contributor** changes.

---

## 6. Lab Cleanup & Decommissioning Checklist

1. Disable or delete test Logic Apps (`pb-modern-soc-multitool-soar`) in `rg-sc200-soar-playbooks` and revoke any sandbox API keys in **Azure Key Vault**.
2. Remove test ServiceNow/Jira webhook connections and delete test Adaptive Card posts in Microsoft Teams.
3. Delete or disable temporary scheduled rules (`ModernSOC - Cross-Vendor Brute Force...`) and summary rules (`sum-modern-soc-firewall-rollup`) if you are finished with your transformation lab.

---

## 7. Further Study & Official Reference Architectures

* **Microsoft Sentinel Migration & Modernization Guide:** [Migrate from a legacy SIEM to Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/migration-overview) & [Best practices for Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/best-practices)
* **Advanced Security Information Model (ASIM):** [ASIM overview and normalized schemas](https://learn.microsoft.com/en-us/azure/sentinel/normalization)
* **Codeless Connector Framework (CCF) & Custom Ingestion:** [Create a codeless connector for Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/create-codeless-connector)
* **Microsoft Security Copilot, Plugins & Agentic AI:** [Microsoft Security Copilot in Microsoft Defender](https://learn.microsoft.com/en-us/copilot/security/microsoft-security-copilot-in-defender) & [Manage plugins in Microsoft Security Copilot](https://learn.microsoft.com/en-us/copilot/security/manage-plugins)
* **Sentinel Data Lake, Graph & MCP Server:** [Microsoft Sentinel data lake overview](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-data-lake-overview), [Overview of Microsoft Sentinel Graph](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-graph-overview), & [Microsoft Sentinel MCP Server overview](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-mcp-overview)
* **Microsoft Cybersecurity Reference Architectures (MCRA):** [MCRA Security Operations & AI-Driven SOC Blueprints](https://learn.microsoft.com/en-us/security/cybersecurity-reference-architecture/mcra)
