<div style="background: linear-gradient(135deg, #0F172A 0%, #1E3A8A 60%, #0284C7 100%); color: #F8FAFC; padding: 32px 28px; border-radius: 12px; border-left: 8px solid #38BDF8; margin-bottom: 24px;">
  <div style="font-size: 12px; font-weight: 700; letter-spacing: 1.5px; text-transform: uppercase; color: #7DD3FC; margin-bottom: 8px;">
    MICROSOFT SC-200 CERTIFICATION LAB SERIES • DOMAIN 1 (40–45%)
  </div>
  <h1 style="color: #FFFFFF; margin: 0 0 10px 0; font-size: 28px; line-height: 1.2;">
    Lab 01: Architecting Microsoft Sentinel, Table Tiers & Multi-Source Telemetry Ingestion
  </h1>
  <p style="color: #E2E8F0; margin: 0 0 16px 0; font-size: 15px;">
    End-to-end deployment of Log Analytics, Microsoft Sentinel onboarding, RBAC governance, Data Collection Rules (AMA) for Windows & Syslog/CEF, Azure Policy Activity ingestion, custom log tables, and Threat Intelligence feeds.
  </p>
  <div style="display: flex; flex-wrap: wrap; gap: 10px; font-size: 12px;">
    <span style="background: rgba(15, 23, 42, 0.7); border: 1px solid #38BDF8; padding: 4px 10px; border-radius: 6px; color: #BAE6FD;">⏱️ Duration: 90–120 Mins</span>
    <span style="background: rgba(15, 23, 42, 0.7); border: 1px solid #38BDF8; padding: 4px 10px; border-radius: 6px; color: #BAE6FD;">🎯 Exam Domain: Manage a Security Operations Environment</span>
    <span style="background: rgba(15, 23, 42, 0.7); border: 1px solid #38BDF8; padding: 4px 10px; border-radius: 6px; color: #BAE6FD;">🛡️ Unified Defender Portal & Azure Portal</span>
  </div>
</div>

---

## 1. Executive Summary

Modern Security Operations Centers (SOCs) rely on **Microsoft Sentinel**—integrated directly into the **Microsoft Defender unified security operations platform**—to centralize telemetry, optimize storage economics, and detect threats at cloud scale. 

In this lab, you will act as a **Lead Security Operations Analyst** tasked with standing up a production-aligned Sentinel environment from scratch. You will provision a dedicated Log Analytics workspace, configure least-privilege **Role-Based Access Control (RBAC)**, evaluate **Commitment Tiers** and **Table Tiers** (`Analytics`, `Data lake`, and `XDR`), and build resilient ingestion pipelines using the **Azure Monitor Agent (AMA)** and **Data Collection Rules (DCRs)**. Finally, you will enforce tenant-wide **Azure Activity** logging via **Azure Policy**, configure a custom Data Collection Endpoint (DCE) table, and ingest **Threat Intelligence (TI)** indicators for real-time correlation.

> 💡 **SC-200 Exam Alignment Note:** Expect scenario-based questions testing your ability to distinguish between Sentinel RBAC roles (*Reader*, *Responder*, *Contributor*, *Logic App Operator*), select the right table tier for retention vs. real-time alerting, and migrate legacy MMA/OMS configurations to AMA with DCRs.

---

## 2. Target Lab Architecture

The diagram below illustrates the telemetry pipelines, storage tiers, and governance controls you will build across Tasks 1 through 6.

```mermaid
flowchart TB
    subgraph Sources["1. Telemetry & Threat Intel Sources"]
        WIN["Windows Server VM<br/>(Security Events)"]
        LNX["Linux Forwarder VM<br/>(Syslog & CEF)"]
        AZ["Azure Subscription<br/>(Azure Activity Logs)"]
        CUST["Custom JSON App Logs<br/>(REST API / DCE)"]
        TI["Threat Intel Feeds<br/>(STIX/TAXII & Manual IOCs)"]
    end

    subgraph Collection["2. Ingestion & Governance Layer"]
        AMA_W["Azure Monitor Agent (AMA)<br/>+ Windows DCR"]
        AMA_L["Azure Monitor Agent (AMA)<br/>+ Syslog/CEF DCR"]
        POL["Azure Policy<br/>(Diagnostic Settings)"]
        DCE["Data Collection Endpoint (DCE)<br/>+ Custom DCR"]
        TI_CONN["Threat Intelligence<br/>Data Connector"]
    end

    subgraph Sentinel["3. Log Analytics & Microsoft Sentinel"]
        direction TB
        ANA[("Analytics Tier<br/>(SecurityEvent, CommonSecurityLog,<br/>AzureActivity, ThreatIntelligenceIndicator)")]
        LAKE[("Data Lake Tier<br/>(Long-term Retention &<br/>KQL Jobs)")]
        XDR[("XDR Tier<br/>(Defender XDR Tables)")]
    end

    WIN --> AMA_W --> ANA
    LNX --> AMA_L --> ANA
    AZ --> POL --> ANA
    CUST --> DCE --> LAKE
    TI --> TI_CONN --> ANA
    ANA -. "Archive / Tiering" .-> LAKE
    XDR --- ANA

    classDef source fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef ingest fill:#1E3A8A,stroke:#60A5FA,stroke-width:2px,color:#FFFFFF;
    classDef store fill:#065F46,stroke:#34D399,stroke-width:2px,color:#ECFDF5;

    class WIN,LNX,AZ,CUST,TI source;
    class AMA_W,AMA_L,POL,DCE,TI_CONN ingest;
    class ANA,LAKE,XDR store;
```

---

## 3. Prerequisites & Lab Environment Checklist

Before starting the lab, verify you have the following resources ready in your Azure sandbox subscription:

| Requirement | Specification / Minimum Access | Purpose |
| :--- | :--- | :--- |
| **Azure Subscription** | Active subscription with **Owner** or **User Access Administrator + Contributor** | Deploying Resource Groups, Policies, Sentinel, and VMs |
| **Microsoft Defender Portal** | Access to `https://security.microsoft.com` with **Security Administrator** | Managing unified Sentinel & Defender XDR experience |
| **Windows Target VM** | Windows Server 2019/2022 VM (Azure VM or Azure Arc-enabled) | Testing Windows Security Events collection via AMA |
| **Linux Forwarder VM** | Ubuntu 22.04 LTS VM (Azure VM or Azure Arc-enabled) | Testing Syslog and Common Event Format (CEF) collection via AMA |
| **Resource Group** | `rg-sc200-secops-lab` (Create in `East US` or nearest supported region) | Isolating all lab artifacts for clean teardown |

---

## 4. Step-by-Step Lab Instructions

### Task 1: Deploy Log Analytics Workspace, Onboard Sentinel & Configure RBAC

#### Step 1.1: Create a Dedicated Log Analytics Workspace
1. Sign in to the **Azure Portal** (`https://portal.azure.com`).
2. Search for **Log Analytics workspaces** in the top search bar and click **+ Create**.
3. Configure the workspace parameters:
   * **Subscription:** Select your lab subscription.
   * **Resource group:** Select or create `rg-sc200-secops-lab`.
   * **Name:** `law-sc200-sentinel-prod` *(must be globally unique)*.
   * **Region:** Select your primary region (e.g., `East US`).
4. Click **Review + create**, then click **Create**.

#### Step 1.2: Onboard Microsoft Sentinel & Verify Unified Portal Onboarding
1. In the Azure Portal, search for **Microsoft Sentinel** and click **+ Create**.
2. Select `law-sc200-sentinel-prod` and click **Add**.
3. *(Recommended)* Connect your workspace to the **Microsoft Defender unified portal** (`https://security.microsoft.com`) by navigating to **Microsoft Sentinel > Configuration > Settings** or launching directly from the Defender portal under **System > Settings > Microsoft Sentinel**.

#### Step 1.3: Configure Microsoft Sentinel RBAC & Review Commitment Tiers
1. Navigate to your Resource Group `rg-sc200-secops-lab` > **Access control (IAM)** > **+ Add** > **Add role assignment**.
2. Review the built-in Sentinel roles (critical for SC-200) and assign a test analyst account:
   * **Microsoft Sentinel Reader:** View incidents, workbooks, and data; cannot dismiss alerts or edit rules.
   * **Microsoft Sentinel Responder:** View data, assign/dismiss/close incidents, and run playbooks manually.
   * **Microsoft Sentinel Contributor:** Create/edit analytics rules, workbooks, and data connectors.
   * **Microsoft Sentinel Automation Contributor:** Required on the resource group where **Azure Logic Apps** reside so Sentinel automation rules can trigger playbooks.
3. Navigate to **Log Analytics workspaces > `law-sc200-sentinel-prod` > Usage and estimated costs > Daily cap / Commitment Tiers**.
   * Verify you are on **Pay-As-You-Go** for lab cost control, while noting that **Commitment Tiers** start at **100 GB/day** for predictable volume discounts.

> 📸 **[SCREENSHOT PLACEHOLDER 1.1]**  
> *Capture the **Microsoft Sentinel Overview / Settings** blade showing `law-sc200-sentinel-prod` onboarded and the **Access control (IAM)** role assignments list.*

---

### Task 2: Configure Table Tiers (`Analytics`, `Data lake`, `XDR`) & Data Retention

Understanding how data flows across **Analytics**, **Data lake**, and **XDR** table tiers is essential for controlling SOC costs while preserving forensic searchability.

```mermaid
flowchart LR
    Ingest["Raw Telemetry<br/>Ingestion"] --> Decision{"Requires Real-Time<br/>NRT/Scheduled Alerts?"}
    Decision -- "Yes (Hot Tier)" --> Analytics["Analytics Tier<br/>• Full KQL & Alerts<br/>• 90 Days Free Retention<br/>• Up to 2 Yrs Interactive"]
    Decision -- "No (High-Volume Verbose)" --> DataLake["Data Lake Tier<br/>• Low-Cost Ingestion/Storage<br/>• KQL Jobs & Summary Rules<br/>• Up to 12 Yrs Total Retention"]
    Analytics -- "Auto-Transition after Interactive Period" --> DataLake

    classDef nodeBlue fill:#1E3A8A,stroke:#93C5FD,color:#FFFFFF;
    classDef nodeTeal fill:#0F766E,stroke:#5EEAD4,color:#FFFFFF;
    class Analytics nodeBlue;
    class DataLake nodeTeal;
```

#### Step 2.1: Inspect and Modify Table Tiers & Retention Policies
1. In the Azure Portal, open **Log Analytics workspaces > `law-sc200-sentinel-prod` > Settings > Tables**.
2. Locate the `SecurityEvent` table, click the ellipsis (`...`) on the right, and select **Manage table**.
3. Configure the following settings:
   * **Table plan:** Confirm it is set to **Analytics** (required for scheduled and NRT analytics rules).
   * **Interactive retention:** Set to **90 days** *(included at no additional retention cost when Microsoft Sentinel is enabled)*.
   * **Total retention period:** Set to **365 days** *(data beyond 90 days automatically transitions to low-cost long-term/Data lake retention)*.
4. Click **Save**.
5. Next, locate a high-volume diagnostic table (such as `ContainerLogV2` or `AppTraces`), open **Manage table**, and inspect the **Data lake / Auxiliary** plan options—ideal for verbose logs queried via **KQL jobs** or **Summary rules** without paying full Analytics ingestion rates.

> 📸 **[SCREENSHOT PLACEHOLDER 2.1]**  
> *Capture the **Manage table** panel for `SecurityEvent` displaying the **Analytics** table plan, **90 days** interactive retention, and **365 days** total retention.*

---

### Task 3: Configure AMA & Data Collection Rules (DCRs) for Windows Security Events

Legacy MMA/OMS agents are retired. All Windows telemetry collection must use the **Azure Monitor Agent (AMA)** paired with a **Data Collection Rule (DCR)**.

#### Step 3.1: Install the Windows Security Events via AMA Data Connector
1. Open **Microsoft Sentinel** (`law-sc200-sentinel-prod`) > **Content management > Content hub**.
2. Search for **Windows Security Events**, select the solution, and click **Install** (or **Manage** if already installed).
3. Navigate to **Configuration > Data connectors**, search for **Windows Security Events via AMA**, and click **Open connector page**.

#### Step 3.2: Create a Data Collection Rule (DCR)
1. On the connector page, click **+ Create data collection rule**.
2. **Basics tab:**
   * **Rule Name:** `dcr-sc200-win-security-events`
   * **Subscription / Resource Group:** Select your lab subscription and `rg-sc200-secops-lab`.
3. **Resources tab:**
   * Click **+ Add resources**, select your **Windows Server VM**, and click **Apply** *(this automatically deploys the `AzureMonitorWindowsAgent` VM extension)*.
4. **Collect tab:**
   * Select **Minimal** or **Common** (captures standard logon/logoff `4624`/`4625`, account management `4720`, and privilege use `4672` events while avoiding noisy Tier-0 filtering costs).
5. Click **Review + create** > **Create**.

#### Step 3.3: Validate Windows Event Ingestion via KQL
1. Wait 5–10 minutes for the AMA extension to provision and stream events.
2. Navigate to **Microsoft Sentinel > General > Logs** and execute:

```kusto
SecurityEvent
| where TimeGenerated > ago(30m)
| summarize EventCount = count() by Computer, EventID, Activity
| order by EventCount desc
```

> 📸 **[SCREENSHOT PLACEHOLDER 3.1]**  
> *Capture the **Logs** blade showing non-zero `EventCount` rows returned from `SecurityEvent` for your Windows VM.*

---

### Task 4: Configure AMA & DCRs for Linux Syslog and Common Event Format (CEF)

Network appliances, firewalls, and Linux servers forward security telemetry using **Syslog** (`Syslog` table) or **CEF** (`CommonSecurityLog` table) via an AMA-enabled Linux collector.

#### Step 4.1: Install Solutions & Prepare the Linux Forwarder
1. In **Microsoft Sentinel > Content hub**, ensure the **Syslog** and **Common Event Format** solutions are installed.
2. Connect via SSH to your Ubuntu Linux VM and run the Microsoft Sentinel AMA Syslog/CEF forwarder configuration script:

```bash
sudo wget -O Forwarder_AMA_installer.py https://raw.githubusercontent.com/Azure/Azure-Sentinel/master/DataConnectors/Syslog/Forwarder_AMA_installer.py
sudo python3 Forwarder_AMA_installer.py
```
*(This configures `rsyslog`/`syslog-ng` to listen on TCP/UDP port `514` and route CEF-formatted messages to the local AMA daemon socket on port `28330`.)*

#### Step 4.2: Create Syslog and CEF Data Collection Rules
1. In **Microsoft Sentinel > Data connectors**, open **Syslog via AMA** and click **+ Create data collection rule**:
   * **Rule Name:** `dcr-sc200-linux-syslog`
   * **Resources:** Select your **Linux Forwarder VM**.
   * **Collect:** Enable `LOG_AUTH`, `LOG_AUTHPRIV`, and `LOG_SYSLOG` at minimum log level `LOG_WARNING` or `LOG_INFO`.
   * Click **Review + create** > **Create**.
2. Open **Common Event Format (CEF) via AMA** and click **+ Create data collection rule**:
   * **Rule Name:** `dcr-sc200-cef-appliances`
   * **Resources:** Select the same **Linux Forwarder VM**.
   * **Collect:** Select `LOG_LOCAL4` (standard CEF facility) with minimum log level `LOG_INFO`.
   * Click **Review + create** > **Create**.

#### Step 4.3: Simulate a CEF Message & Verify Ingestion
1. On your Linux VM terminal, send a test CEF message using `logger`:

```bash
logger -p local4.info -t CEF "CEF:0|SC200Lab|VirtualFirewall|1.0|100|Outbound C2 Blocked|8|src=10.1.0.5 dst=198.51.100.42 spt=51422 dpt=443 act=blocked"
```

2. Run the following KQL query in **Sentinel > Logs** after 3–5 minutes:

```kusto
CommonSecurityLog
| where TimeGenerated > ago(15m)
| where DeviceVendor == "SC200Lab"
| project TimeGenerated, DeviceProduct, Activity, SourceIP, DestinationIP, DestinationPort, DeviceAction
```

> 📸 **[SCREENSHOT PLACEHOLDER 4.1]**  
> *Capture the `CommonSecurityLog` query output showing the simulated `Outbound C2 Blocked` CEF event from `10.1.0.5` to `198.51.100.42`.*

---

### Task 5: Enable Azure Activity Logs via Azure Policy & Configure Diagnostic Settings

#### Step 5.1: Enforce Subscription-Wide Azure Activity Ingestion via Azure Policy
1. In **Microsoft Sentinel > Data connectors**, search for **Azure Activity** (install from Content hub first if needed) and click **Open connector page**.
2. Scroll to **Configuration** and click **Launch Azure Policy Assignment Wizard**.
3. Configure the policy assignment:
   * **Basics tab:** Set **Scope** to your Azure Subscription (`rg-sc200-secops-lab` parent subscription).
   * **Parameters tab:** Set **Primary Log Analytics workspace** to `law-sc200-sentinel-prod`.
   * **Remediation tab:** Check **Create a remediation task** so existing subscriptions are configured immediately rather than waiting for future resource updates.
4. Click **Review + create** > **Create**.

#### Step 5.2: Configure Resource-Level Diagnostic Settings (Key Vault / Storage / NSG)
1. Navigate to an Azure resource in your lab (e.g., an **Azure Key Vault** or **Network Security Group**).
2. Under **Monitoring**, select **Diagnostic settings** > **+ Add diagnostic setting**.
3. Name it `diag-to-sentinel`, select **AuditEvent** (or `allLogs`), check **Send to Log Analytics workspace**, choose `law-sc200-sentinel-prod`, and click **Save**.
4. Verify `AzureActivity` ingestion in **Sentinel > Logs**:

```kusto
AzureActivity
| where TimeGenerated > ago(1h)
| summarize Operations = count() by Caller, OperationNameValue, ActivityStatusValue
| take 15
```

> 📸 **[SCREENSHOT PLACEHOLDER 5.1]**  
> *Capture the **Azure Policy Assignment** remediation status showing compliance and the `AzureActivity` KQL results.*

---

### Task 6: Create a Custom Log Table & Ingest Threat Intelligence Indicators

#### Step 6.1: Create a Custom Log Table (`_CL`) via DCR
Custom application or security logs ingested via the **Logs Ingestion API** require a **Data Collection Endpoint (DCE)** and a custom table ending in `_CL`.
1. Open **Log Analytics workspaces > `law-sc200-sentinel-prod` > Settings > Tables**.
2. Click **+ Create** > **New custom log (DCR-based)**.
3. Configure the custom table:
   * **Table name:** `AppSecurityAudit` *(Azure automatically appends `_CL` to form `AppSecurityAudit_CL`)*.
   * **Table plan:** Select **Analytics** (or **Data lake / Auxiliary** for low-cost high-volume custom telemetry).
   * **Data collection rule:** Click **Create a new data collection rule**, name it `dcr-sc200-custom-app`, and attach or create a **Data Collection Endpoint** (`dce-sc200-ingest`).
4. Upload a sample JSON file (`sample_app_log.json`) to define the schema:

```json
[
  {
    "TimeGenerated": "2026-12-09T09:30:00Z",
    "ApplicationName": "CustomerPortalAPI",
    "UserPrincipalName": "alex.morgan@contoso.com",
    "SourceIP": "203.0.113.88",
    "EventOutcome": "TokenReplayDetected",
    "RiskScore": 92
  }
]
```
5. Complete the wizard and verify `AppSecurityAudit_CL` appears in your workspace **Tables** list.

#### Step 6.2: Enable Threat Intelligence & Ingest Sample IOCs
1. In **Microsoft Sentinel > Content hub**, install the **Threat Intelligence** solution.
2. Open **Data connectors**, enable **Threat Intelligence Upload Indicators API (Preview)** or **Threat Intelligence - TAXII**, and click **Connect**.
3. Navigate to **Microsoft Sentinel > Threat management > Threat intelligence** and click **+ Add new**.
4. Create a malicious IP indicator for correlation testing:
   * **Indicator type:** `ipv4-addr`
   * **Value:** `198.51.100.42` *(matches the destination IP from your Task 4 CEF test!)*
   * **Threat types:** `malicious-activity`, `command-and-control`
   * **Confidence:** `95`
   * **Valid from / Valid until:** Current timestamp through +30 days.
   * Click **Apply**.
5. Correlate your live `CommonSecurityLog` firewall traffic against your `ThreatIntelligenceIndicator` table using KQL:

```kusto
ThreatIntelligenceIndicator
| where TimeGenerated > ago(1d) and Active == true
| extend IndicatorIP = NetworkIP
| join kind=inner (
    CommonSecurityLog
    | where TimeGenerated > ago(1h)
) on $left.IndicatorIP == $right.DestinationIP
| project TimeGenerated, IndicatorIP, ThreatType, ConfidenceScore, SourceIP, DeviceProduct, Activity
```

> 📸 **[SCREENSHOT PLACEHOLDER 6.1]**  
> *Capture the **Threat intelligence** blade displaying `198.51.100.42` and the KQL join query matching the live CEF event.*

---

## 5. SOC Architecture & SC-200 Best Practices

* **Single Workspace Design First:** Always consolidate Microsoft Sentinel into a **single Log Analytics workspace** whenever possible. Multi-workspace architectures complicate cross-workspace KQL joins, workbook queries, and RBAC management unless driven by strict data residency (GDPR/sovereignty) or tenant boundaries.
* **Apply Principle of Least Privilege via Resource Group Separation:** Place your **Azure Logic Apps** playbooks in a separate resource group from your Sentinel workspace so you can grant SOC analysts *Sentinel Responder* rights on the workspace without inadvertently giving them *Contributor* rights to modify Logic Apps.
* **Filter Noisy Events at the DCR Level:** Never ingest `All Events` for Windows Security logs in production. Use **Common** or **Custom XPath queries** inside your DCR to drop high-volume, low-value events (such as Windows Filtering Platform `5156` connection permits) before ingestion—saving up to 40–60% on ingestion costs.
* **Match Table Tiers to Investigation Latency:** Keep identity, endpoint, and firewall logs in the **Analytics** tier for real-time NRT/Scheduled detections, while routing verbose network flow logs, proxy debug logs, and raw compliance archives to the **Data lake** tier.
* **Never Use Legacy MMA/OMS Agents:** On SC-200 exam questions, any option recommending the Log Analytics Agent (MMA/OMS) or legacy CEF collector script without AMA/DCR is a distractor. Always select **Azure Monitor Agent (AMA)** with **Data Collection Rules (DCRs)**.

---

## 6. Lab Cleanup Checklist

To avoid ongoing Azure compute and ingestion charges after completing this lab:
1. Delete the test VMs (`Windows Server VM` and `Linux Forwarder VM`) or stop/deallocate them if reusing for Week 2.
2. Remove the subscription-level **Azure Policy** assignment (`Configure Azure Activity logs to stream to specified Log Analytics workspace`) if you do not want ongoing activity log ingestion.
3. Delete the resource group `rg-sc200-secops-lab` once you finish your Week 1–2 exercises.

---

## 7. Further Study & Official Documentation Resources

* **Microsoft Learn SC-200 Study Guide:** [Study guide for Exam SC-200: Microsoft Security Operations Analyst](https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-200)
* **Unified Defender & Sentinel Onboarding:** [Connect Microsoft Sentinel to Microsoft Defender XDR](https://learn.microsoft.com/en-us/azure/sentinel/connect-microsoft-365-defender)
* **Sentinel Roles & Permissions:** [Roles and permissions in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/roles)
* **Table Tiers & Data Lake Management:** [Manage data tiers and retention in a Log Analytics workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-cost-storage)
* **AMA & DCR Telemetry Collection:** [Collect Windows Security Events via AMA](https://learn.microsoft.com/en-us/azure/sentinel/connect-windows-security-events) & [Collect Syslog and CEF messages with AMA](https://learn.microsoft.com/en-us/azure/sentinel/connect-cef-ama)
* **Custom Logs & DCR Ingestion API:** [Logs ingestion API in Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview)
* **Threat Intelligence Integration:** [Work with threat indicators in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/understand-threat-intelligence)
