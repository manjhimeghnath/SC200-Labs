<div style="background: linear-gradient(135deg, #0F172A 0%, #1E1B4B 55%, #0D9488 100%); padding: 28px; border-radius: 12px; color: #FFFFFF; border-left: 6px solid #2DD4BF; margin-bottom: 24px;">
  <div style="font-size: 13px; text-transform: uppercase; letter-spacing: 1.5px; color: #5EEAD4; font-weight: 700;">Microsoft SC-200 Hands-On Lab Series • Domain 1 (Part 2)</div>
  <h1 style="margin: 8px 0 10px 0; font-size: 28px; color: #FFFFFF;">Lab 2: Detection Engineering, Defender XDR Policies & SOAR Automation</h1>
  <p style="margin: 0; font-size: 15px; color: #E2E8F0; line-height: 1.6;">
    <strong>Exam Weight Alignment:</strong> Manage a Security Operations Environment (40–45%) &nbsp;|&nbsp; <strong>Estimated Duration:</strong> 2.5 – 3.5 Hours &nbsp;|&nbsp; <strong>Difficulty:</strong> Intermediate–Advanced
  </p>
</div>

## 1. Executive Summary

Ingesting security logs is only valuable when paired with high-fidelity detections, proactive posture tuning, and automated response pipelines. In a unified **Microsoft Defender XDR** and **Microsoft Sentinel** environment, detection engineering spans both **SIEM-level rules** (Scheduled KQL, Near-Real-Time [NRT], Threat Intelligence, Machine Learning, and Anomalies) and **XDR-level protections** (Custom Detection Rules, Automated Investigation and Response [AIR], and Automatic Attack Disruption).

In this lab, you will act as a **Detection & Automation Engineer**. You will build a **Scheduled KQL Analytics Rule** and an **NRT Analytics Rule** in Sentinel, validate **MITRE ATT&CK** framework coverage, inspect **SOC Optimization** recommendations and **Workbooks**, configure **Microsoft Defender for Endpoint (MDE) Device Groups** with tiered remediation levels, verify **Automatic Attack Disruption**, and build an end-to-end **Sentinel Automation Rule + Azure Logic Apps Playbook** that enriches incidents and assigns an owner automatically.

> 💡 **SC-200 Exam Alignment Note:** Pay close attention to the functional differences between **Scheduled vs. NRT analytics rules** (such as NRT limitations on `join`/`union` and 1-minute execution cadence), **MDE Remediation Levels** (*Full* vs. *Semi* vs. *No automated response*), and **RBAC permissions** required for Logic Apps to update Sentinel incidents (*Microsoft Sentinel Responder* on the workspace + *Microsoft Sentinel Automation Contributor* on the playbook resource group).

## 2. Detection & SOAR Architecture Diagram

The diagram below illustrates how SIEM and XDR detections correlate alerts into unified incidents and trigger automated triage and enrichment workflows.

```mermaid
flowchart TB
    subgraph Telemetry["1. Ingested SIEM & XDR Telemetry"]
        SIEM_LOG["Sentinel Tables<br/>(SecurityEvent, CommonSecurityLog,<br/>ThreatIntelligenceIndicator)"]
        XDR_LOG["Defender XDR Tables<br/>(DeviceProcessEvents, IdentityLogonEvents,<br/>EmailEvents)"]
    end

    subgraph Detections["2. Detection & Analytics Engine"]
        SCHED["Scheduled KQL Rule<br/>(Brute Force -> Success)"]
        NRT["Near-Real-Time (NRT) Rule<br/>(1-Min Latency Critical Alert)"]
        TI_ML["TI Matching, ML &<br/>UEBA Anomaly Rules"]
        XDR_CD["Defender XDR<br/>Custom Detection Rule"]
    end

    subgraph Protection["3. Autonomous XDR Defense"]
        AIR["Automated Investigation &<br/>Response (AIR) via Device Groups"]
        DISRUPT["Automatic Attack Disruption<br/>(Isolate Host / Disable User)"]
    end

    subgraph SOAR["4. Sentinel SOAR Orchestration"]
        INC["Unified Security Incident<br/>(MITRE ATT&CK Mapped)"]
        AUTO["Sentinel Automation Rule<br/>(Triage, Tag, Assign Owner)"]
        LOGIC["Azure Logic Apps Playbook<br/>(Managed Identity + TI/Entra Enrichment)"]
    end

    SIEM_LOG --> SCHED & NRT & TI_ML
    XDR_LOG --> XDR_CD
    XDR_CD --> AIR & DISRUPT
    SCHED & NRT & TI_ML & XDR_CD --> INC
    INC --> AUTO
    AUTO -- "Triggers" --> LOGIC
    LOGIC -- "Posts Enrichment Comment &<br/>Updates Incident" --> INC

    classDef data fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef detect fill:#312E81,stroke:#818CF8,stroke-width:2px,color:#FFFFFF;
    classDef defend fill:#7F1D1D,stroke:#F87171,stroke-width:2px,color:#FEF2F2;
    classDef soar fill:#065F46,stroke:#34D399,stroke-width:2px,color:#ECFDF5;

    class SIEM_LOG,XDR_LOG data;
    class SCHED,NRT,TI_ML,XDR_CD detect;
    class AIR,DISRUPT defend;
    class INC,AUTO,LOGIC soar;
```

## 3. Prerequisites & Lab Environment Checklist

Ensure you have completed **Lab 1** (or have equivalent resources available) before beginning:

| Requirement | Specification / Minimum Access | Purpose |
| :--- | :--- | :--- |
| **Sentinel Workspace** | `law-sc200-sentinel-prod` onboarded to Microsoft Defender portal | Hosting analytics rules, workbooks, and automation rules |
| **Resource Groups** | `rg-sc200-secops-lab` (Sentinel) & `rg-sc200-soar-playbooks` (Logic Apps) | Enforcing least-privilege separation between SIEM and SOAR |
| **Defender XDR Role** | **Security Administrator** or **Security Operator** in `security.microsoft.com` | Configuring MDE device groups, custom detections, and attack disruption |
| **Azure RBAC Roles** | **Microsoft Sentinel Contributor** + **Logic App Contributor** | Building analytics rules, automation rules, and Logic Apps |
| **Test Analyst Account** | An Entra ID user account (e.g., `soc.tier1@<yourdomain>.onmicrosoft.com`) | Testing automated incident owner assignment |

## 4. Step-by-Step Lab Instructions

### Task 1: Build a Scheduled KQL Analytics Rule & an NRT Analytics Rule

Understanding when to deploy a **Scheduled** rule versus a **Near-Real-Time (NRT)** rule is a core SC-200 competency.

| Feature | Scheduled Analytics Rule | Near-Real-Time (NRT) Analytics Rule |
| :--- | :--- | :--- |
| **Execution Frequency** | Every 5 minutes up to 14 days | Fixed at **every 1 minute** (2-minute data delay buffer) |
| **KQL Operators Supported** | Full KQL (`join`, `union`, `materialize`, cross-workspace) | Single-table queries only (**no** `join`, `union`, or `arg_max`) |
| **Primary Use Case** | Multi-stage correlation, threshold aggregations, historical baselines | High-severity, single-event triggers (e.g., Domain Admin addition, ransomware canary) |

#### Step 1.1: Create a Scheduled KQL Analytics Rule (Brute Force Followed by Success)

1. Open the **Microsoft Defender portal** (`https://security.microsoft.com`) and navigate to **Microsoft Sentinel > Configuration > Analytics** (or in Azure Portal under **Sentinel > Analytics**).
2. Click **+ Create** > **Scheduled query rule**.
3. **General tab:**
   * **Name:** `SC200 - Multiple Failed Logons Followed by Successful Sign-In`
   * **Description:** `Detects potential credential stuffing or password spray where >= 5 failed logons precede a successful logon from the same IP within 15 minutes.`
   * **Severity:** `Medium`
   * **MITRE ATT&CK:** Select **Credential Access (`TA0006`)** > **Brute Force (`T1110`)**.
   * **Status:** `Enabled`
4. **Set rule logic tab:**
   * Paste the following KQL query:

```kusto
let FailureThreshold = 5;
let FailedLogons = SecurityEvent
| where TimeGenerated > ago(15m)
| where EventID == 4625
| summarize FailedCount = count(), FirstFailure = min(TimeGenerated), LastFailure = max(TimeGenerated)
    by TargetUserName, IpAddress, Computer
| where FailedCount >= FailureThreshold;
let SuccessLogons = SecurityEvent
| where TimeGenerated > ago(15m)
| where EventID == 4624
| project SuccessTime = TimeGenerated, TargetUserName, IpAddress, Computer, LogonType;
FailedLogons
| join kind=inner (SuccessLogons) on TargetUserName, IpAddress, Computer
| where SuccessTime > LastFailure
| project SuccessTime, TargetUserName, IpAddress, Computer, FailedCount, LogonType
```

   * **Entity mapping:** Map `Account` (`FullName` -> `TargetUserName`), `Host` (`HostName` -> `Computer`), and `IP` (`Address` -> `IpAddress`).
   * **Query scheduling:** Run query every `15` minutes, lookup data from last `15` minutes.
   * **Alert threshold:** Generate alert when number of query results is greater than `0`.
5. **Incident settings tab:** Ensure **Create incidents from alerts triggered by this analytics rule** is **Enabled**, and enable **Alert grouping** (group related alerts within `1` hour into a single incident).
6. **Review + create** > Click **Save**.

#### Step 1.2: Create an NRT Analytics Rule (Critical Privileged Group Addition)

1. On the **Analytics** blade, click **+ Create** > **NRT query rule**.
2. **General tab:**
   * **Name:** `SC200 - NRT Critical Privileged Group Modification`
   * **Severity:** `High`
   * **MITRE ATT&CK:** Select **Privilege Escalation (`TA0004`)** > **Account Manipulation (`T1098`)**.
3. **Set rule logic tab:**
   * Paste the following single-table NRT-compliant KQL query:

```kusto
SecurityEvent
| where EventID in (4728, 4732, 4756)
| where TargetUserName in~ ("Domain Admins", "Enterprise Admins", "Administrators")
| project TimeGenerated, Computer, SubjectUserName, TargetUserName, MemberName, EventID
```

   * **Entity mapping:** Map `Account` (`Name` -> `SubjectUserName`) and `Host` (`HostName` -> `Computer`).
4. **Incident settings tab:** Keep incident creation **Enabled**, click **Review + create**, and click **Save**.

#### Step 1.3: Enable Built-in Threat Intelligence, ML & Anomaly Rules

1. In **Analytics > Rule templates**, search for **`TI map IP entity to CommonSecurityLog`**, select it, and click **Create rule** using default settings (this operationalizes the Threat Intelligence indicator you ingested in Lab 1).
2. Switch to the **Anomalies** tab on the **Analytics** blade and inspect built-in UEBA/ML anomaly rules (such as `Anomalous Azure AD sign-in sessions` or `Attempted user account brute force per failure reason`). Notice that Anomaly rules run in **Flighting** or **Production** mode and emit low-fidelity signals to the `Anomalies` table rather than creating noisy standalone incidents.

> 📸 **[SCREENSHOT PLACEHOLDER 1.1]**
> *Capture the **Analytics** blade showing both the **Scheduled** rule (`SC200 - Multiple Failed Logons...`) and the **NRT** rule (`SC200 - NRT Critical Privileged Group Modification`) enabled with MITRE ATT&CK tactics mapped.*

### Task 2: Evaluate MITRE ATT&CK Coverage, Workbooks & SOC Optimization

#### Step 2.1: Inspect MITRE ATT&CK Coverage Matrix

1. Navigate to **Microsoft Sentinel > Threat management > MITRE ATT&CK**.
2. Review the coverage matrix across tactics (*Initial Access* through *Impact*):
   * **Active rules:** Tactics covered by your enabled Scheduled, NRT, and TI rules.
   * **Simulated coverage:** Toggle **Simulated** using available templates in Content Hub to identify blind spots (for example, *Defense Evasion* or *Exfiltration*) before deploying new connectors.

#### Step 2.2: Deploy and Customize a Sentinel Workbook

1. Navigate to **Microsoft Sentinel > Threat management > Workbooks**.
2. Search for **Security Operations Efficiency** (install from Content Hub if not yet installed), click **Save**, choose your workspace region, and click **View saved workbook**.
3. Review metrics such as **Mean Time to Triage (MTTT)**, **Mean Time to Closure (MTTC)**, and **Incidents created by severity**.

#### Step 2.3: Review SOC Optimization Recommendations

1. Navigate to **Microsoft Sentinel > Configuration > SOC optimization** (or **Threat management > SOC optimization**).
2. Inspect the actionable recommendations generated for your workspace—such as **Add high-value detections** for your active data connectors or **Optimize data ingestion** for unused tables—and note how each recommendation maps to MITRE ATT&CK coverage improvements.

> 📸 **[SCREENSHOT PLACEHOLDER 2.1]**
> *Capture the **MITRE ATT&CK** coverage blade highlighting your newly added `Brute Force (T1110)` and `Account Manipulation (T1098)` detections.*

### Task 3: Configure MDE Device Groups, Remediation Levels & Defender XDR Custom Detections

In **Microsoft Defender for Endpoint (MDE)**, **Device Groups** control both **RBAC visibility** (which analyst teams see which machines) and **Automated Investigation and Response (AIR) Remediation Levels**.

```mermaid
flowchart LR
    Alert["MDE / XDR Alert<br/>Triggered on Endpoint"] --> Group{"Evaluate Device Group<br/>Rank Order (1 = Highest)"}
    Group -- "Group 1: Tier-0 / Domain Controllers" --> Semi["Semi-Automated Remediation<br/>• Core folders auto-remediated<br/>• Non-core requires Analyst Approval"]
    Group -- "Group 2: Standard Workstations" --> Full["Full Remediation<br/>• Quarantine files, kill processes,<br/>  delete registry keys automatically"]
    Group -- "Unassigned Devices (Default)" --> Default["Default Device Group<br/>(Lowest Priority Fallback)"]

    classDef alert fill:#7F1D1D,stroke:#FCA5A5,color:#FFFFFF;
    classDef semi fill:#92400E,stroke:#FCD34D,color:#FFFBEB;
    classDef full fill:#065F46,stroke:#6EE7B7,color:#ECFDF5;
    class Alert alert;
    class Semi semi;
    class Full full;
```

#### Step 3.1: Create Tiered MDE Device Groups with Distinct Remediation Levels

1. Open the **Microsoft Defender portal** (`https://security.microsoft.com`) and go to **System > Settings > Endpoints > Permissions > Device groups**.
2. Click **+ Add device group** to create a high-security server group:
   * **Name:** `DG-SC200-Critical-Servers`
   * **Automation level:** Select **Semi - require approval for non-temp folders remediation** *(protects production servers from aggressive automated file quarantine while still investigating automatically)*.
   * **Rank:** `1` *(highest priority)*.
   * **Devices tab:** Match by **Name** `starts with` `srv-` or **Tag** `equals` `Tier0-Server`.
   * **User access tab:** Select your Entra ID SOC security group.
   * Click **Done** / **Save**.
3. Click **+ Add device group** again to create a standard workstation group:
   * **Name:** `DG-SC200-Standard-Workstations`
   * **Automation level:** Select **Full - remediate threats automatically**.
   * **Rank:** `2`.
   * **Devices tab:** Match by **OS** `Windows 10` / `Windows 11`.
   * Click **Save** and **Apply changes**.

#### Step 3.2: Verify Automatic Attack Disruption Settings

1. In the Microsoft Defender portal, navigate to **System > Settings > Microsoft Defender XDR > Automatic attack disruption**.
2. Verify that **Automatic attack disruption** is **Turned on** (enabled by default in Defender XDR).
3. Review how Defender XDR correlates cross-domain signals (Endpoint + Identity + Cloud Apps) to automatically contain human-operated ransomware or AiTM attacks—such as **containing a compromised device** or **disabling a compromised Entra ID user** in real time before lateral movement completes.

#### Step 3.3: Create a Defender XDR Custom Detection Rule

1. Navigate to **Hunting > Advanced hunting** in the Defender portal.
2. Enter the following KQL query to detect encoded PowerShell execution across onboarded endpoints:

```kusto
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "FromBase64String")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, ReportId
```

3. Click **Create detection rule** at the top of the query editor:
   * **Detection name:** `SC200 - Suspicious Encoded PowerShell Execution`
   * **Frequency:** `Every 1 hour`
   * **Alert title / Severity:** `Encoded PowerShell Execution Detected` | `Medium` | Category: `Execution`
   * **Impacted entities:** Map `Device` -> `DeviceId` and `User` -> `AccountName`.
   * **Actions tab:** Note that you can automatically trigger **Isolate device**, **Collect investigation package**, or **Run antivirus scan** directly from a Custom Detection rule.
4. Click **Create**.

> 📸 **[SCREENSHOT PLACEHOLDER 3.1]**
> *Capture the **MDE Device groups** list showing `DG-SC200-Critical-Servers` (Rank 1, Semi remediation) and `DG-SC200-Standard-Workstations` (Rank 2, Full remediation).*

### Task 4: Build an Azure Logic Apps Playbook for Incident Enrichment & Ownership

#### Step 4.1: Create a Separate Resource Group for SOAR Playbooks

1. In the **Azure Portal** (`https://portal.azure.com`), create a new Resource Group named `rg-sc200-soar-playbooks` in the same region as your Sentinel workspace.

#### Step 4.2: Create the Logic App Playbook with System-Assigned Managed Identity

1. Navigate to **Microsoft Sentinel > Configuration > Automation** > **Create** > **Playbook with incident trigger**.
2. **Basics tab:**
   * **Subscription:** Your lab subscription.
   * **Resource group:** `rg-sc200-soar-playbooks`
   * **Playbook name:** `pb-sc200-enrich-and-assign`
   * **Enable diagnostics logs in Log Analytics:** Checked (`law-sc200-sentinel-prod`).
3. **Connections tab:** Leave default (we will switch to Managed Identity inside the designer for production-grade authentication).
4. Click **Review + create** > **Create**.

#### Step 4.3: Grant Sentinel RBAC Permissions to the Playbook's Managed Identity

1. Once deployed, open the Logic App `pb-sc200-enrich-and-assign` > **Settings > Identity**.
2. Under **System assigned**, confirm **Status** is **On** and copy the **Object (principal) ID**.
3. Click **Azure role assignments** > **+ Add role assignment**:
   * **Scope:** `Resource group` -> `rg-sc200-secops-lab` (where Sentinel resides).
   * **Role:** **Microsoft Sentinel Responder** *(grants permission to update incident comments, severity, tags, and owner)*.
   * Click **Save**.

#### Step 4.4: Design the Enrichment & Owner Assignment Workflow

1. Open `pb-sc200-enrich-and-assign` > **Development Tools > Logic app designer**.
2. Verify the trigger is **Microsoft Sentinel incident** (`When a response to an Azure Sentinel alert/incident is triggered`).
3. Click **+ (Add an action)** below the trigger:
   * Search for **Microsoft Sentinel** and select **Entities - Get IPs** (pass `Entities` from the dynamic content of the incident trigger).
4. Click **+ (Add an action)** to enrich the incident with Geo/Reputation context (or a formatted triage summary):
   * Search for **Microsoft Sentinel** and select **Add comment to incident (V3)**:
     * **Incident ARM ID:** Select `Incident ARM ID` from the trigger dynamic content.
     * **Message:**
       ```html
       <b>[SC-200 Automated SOAR Triage]</b><br/>
       • <b>Incident Severity:</b> @{triggerBody()?['object']?['properties']?['severity']}<br/>
       • <b>Extracted IP Entities:</b> @{body('Entities_-_Get_IPs')?['IPs']}<br/>
       • <b>Action Taken:</b> Automatically routed and assigned to Tier-1 SOC Analyst for immediate investigation.
       ```
5. Click **+ (Add an action)** to assign the incident owner and add a triage tag:
   * Search for **Microsoft Sentinel** and select **Update incident (V3)**:
     * **Incident ARM ID:** Select `Incident ARM ID` from the trigger dynamic content.
     * **Owner object ID:** Enter the Entra ID Object ID (or User Principal Name via **Office 365 Users - Get user profile (V2)**) of your test Tier-1 analyst (`soc.tier1@...`).
     * **Tags:** Add `SOAR-Enriched` and `Tier1-Assigned`.
     * **Status:** `Active`
6. Click **Save** in the Logic App Designer toolbar.

> 📸 **[SCREENSHOT PLACEHOLDER 4.1]**
> *Capture the **Logic App Designer** canvas showing the **Microsoft Sentinel incident** trigger connected to **Entities - Get IPs**, **Add comment to incident (V3)**, and **Update incident (V3)**.*

### Task 5: Connect the Playbook via a Sentinel Automation Rule & Test End-to-End

#### Step 5.1: Grant Sentinel Permission to Trigger the Playbook

1. Navigate to **Microsoft Sentinel > Configuration > Settings > Settings > Playbook permissions** > **Configure permissions**.
2. Check `rg-sc200-soar-playbooks` and click **Apply** *(this automatically assigns the **Microsoft Sentinel Automation Contributor** role to the Sentinel service principal on your playbook resource group)*.

#### Step 5.2: Create the Sentinel Automation Rule

1. Navigate to **Microsoft Sentinel > Configuration > Automation** > **+ Create** > **Automation rule**.
2. Configure the rule:
   * **Automation rule name:** `AR-SC200-Auto-Enrich-High-Medium`
   * **Trigger:** `When incident is created`
   * **Conditions:**
     * `Severity` `Equals` `High`, `Medium`
   * **Actions:**
     1. **Add tags:** `Auto-Triaged`
     2. **Run playbook:** Select `pb-sc200-enrich-and-assign`
   * **Rule expiration:** Leave blank (never expires).
   * **Order:** `1`
3. Click **Apply**.

#### Step 5.3: Trigger a Test Incident & Validate SOAR Execution

1. Trigger your Task 1 **NRT rule** (for example, temporarily add a test user to the local `Administrators` group on your lab Windows VM and immediately remove them, or run an authorized test simulation).
2. Within 1–2 minutes, open **Microsoft Defender portal > Investigation & response > Incidents & alerts > Incidents**.
3. Open the newly generated incident **`SC200 - NRT Critical Privileged Group Modification`** and verify:
   * The **Owner** field is automatically populated with your Tier-1 SOC analyst.
   * The tags `Auto-Triaged`, `SOAR-Enriched`, and `Tier1-Assigned` are applied.
   * Under **Comments / Activity log**, your formatted **[SC-200 Automated SOAR Triage]** enrichment comment appears.

> 📸 **[SCREENSHOT PLACEHOLDER 5.1]**
> *Capture the **Incident Details** pane showing the assigned **Owner**, applied **Tags**, and the automated **SOAR Triage Comment** posted by the Logic App.*

## 5. Detection Engineering & SOAR Best Practices

* **Order Automation Rules Deliberately:** Sentinel executes automation rules sequentially by **Order** (`1, 2, 3...`). Always place **suppression/false-positive closure rules** at `Order 1–10` before **enrichment and notification playbooks** at `Order 11+` so you do not waste Logic App runs or page on-call analysts for known benign activity.
* **Choose NRT Rules Selectively:** Each Sentinel workspace has a quota on NRT rules (up to 50 per workspace), and NRT queries cannot use `join` or `union`. Reserve NRT rules for high-confidence, single-table detections (e.g., privileged group additions, audit log clearing `EventID 1102`) and use Scheduled rules for multi-table correlation.
* **Use Managed Identities Over User Connections in Logic Apps:** Never bind production playbooks to an individual engineer's user credentials—when that engineer changes passwords or leaves the organization, SOAR automation breaks. Always authenticate Sentinel actions using a **System-Assigned or User-Assigned Managed Identity**.
* **Leverage MDE Device Group Ranking Carefully:** MDE evaluates device group membership top-down by **Rank** and assigns a device to the **first matching group only**. Place specific high-sensitivity groups (such as Domain Controllers with *Semi* remediation) at Rank 1–5, and broad catch-all workstation groups (with *Full* remediation) at lower ranks.
* **Keep Automatic Attack Disruption Enabled:** On SC-200 scenario questions involving fast-moving human-operated ransomware or token theft across M365 and endpoints, **Automatic Attack Disruption** is Microsoft's recommended autonomous containment mechanism prior to manual analyst remediation.

## 6. Lab Cleanup Checklist

1. Disable or delete the test analytics rules (`SC200 - Multiple Failed Logons...` and `SC200 - NRT Critical Privileged Group Modification`) if you do not want test alerts generated during Week 3 labs.
2. Disable the Logic App `pb-sc200-enrich-and-assign` (or delete `rg-sc200-soar-playbooks` upon completing your study plan) to ensure zero Consumption-plan execution charges.
3. Revert any temporary local group membership changes on your test Windows VM.

## 7. Further Study & Official Documentation Resources

* **Microsoft Sentinel Analytics Rules (Scheduled, NRT, TI, ML):** [Detect threats out-of-the-box with Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) & [Create near-real-time (NRT) analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/near-real-time-rules)
* **MITRE ATT&CK & SOC Optimization:** [Understand security coverage by the MITRE ATT&CK framework](https://learn.microsoft.com/en-us/azure/sentinel/mitre-coverage) & [Optimize your security operations with SOC optimization](https://learn.microsoft.com/en-us/azure/sentinel/soc-optimization)
* **Defender XDR Custom Detections & Automatic Attack Disruption:** [Create and manage custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) & [Automatic attack disruption in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)
* **MDE Device Groups & Automated Investigation (AIR):** [Create and manage device groups in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups) & [Configure automated investigation and remediation capabilities](https://learn.microsoft.com/en-us/defender-endpoint/configure-automated-investigations)
* **Sentinel Automation Rules & Logic Apps Playbooks:** [Automate threat response in Microsoft Sentinel with automation rules](https://learn.microsoft.com/en-us/azure/sentinel/automate-incident-handling-with-automation-rules) & [Authenticate playbooks to Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/authenticate-playbooks)
