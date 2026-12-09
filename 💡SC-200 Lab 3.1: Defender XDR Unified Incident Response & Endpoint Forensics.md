# 🛡️ SC-200 Lab 3: Defender XDR Unified Incident Response & Endpoint Forensics

> **Domain Alignment:** Domain 2 — Respond to Security Incidents *(35–40% Exam Weight)*  
> **Target Portal:** Microsoft Defender Unified Security Operations Portal (`https://security.microsoft.com`)  
> **Estimated Duration:** 90–120 Minutes  

---

## 1. Executive Summary

When a multi-stage intrusion spans phishing emails, compromised Entra ID identities, and lateral movement across endpoints, Security Operations Center (SOC) analysts cannot afford to pivot across fragmented consoles. The **Microsoft Defender Unified Security Operations Portal** consolidates **Microsoft Defender XDR** and **Microsoft Sentinel** into a single incident queue, attack story graph, and case management workspace.

In this lab, you will act as a **Tier-2/Tier-3 Incident Responder**. You will trigger a realistic multi-stage attack simulation using **Microsoft Defender for Endpoint (MDE) Evaluation Lab / Attack Simulator**, triage the correlated multi-domain incident in the unified portal, inspect the **Attack Story** and **Evidence & Response** entities, analyze granular process/network telemetry on the **MDE Device Timeline**, **isolate** the compromised endpoint, establish a remote **Live Response** forensic shell, collect an encrypted **Investigation Package**, and execute post-containment remediation for an **Automatic Attack Disruption** incident.

> 💡 **SC-200 Exam Alignment Note:** Expect scenario questions testing the exact sequence of endpoint containment and forensic preservation—specifically: **isolate the device first** (which preserves connectivity to the MDE cloud service while blocking external/lateral traffic), **collect an investigation package / run Live Response** before rebooting or wiping volatile memory, and understand how **Selective Isolation** differs from **Full Isolation**.

---

## 2. Incident Response & Containment Workflow Diagram

The diagram below maps the end-to-end investigation, containment, forensic acquisition, and recovery lifecycle you will perform in this lab.

```mermaid
flowchart TB
    subgraph Simulation["1. Multi-Stage Attack Simulation"]
        SIM["MDE Evaluation Lab /<br/>DIY Attack Simulation<br/>(Initial Access -> Credential Dump -> C2)"]
    end

    subgraph Triage["2. Unified Portal Triage & Case Management"]
        INC["Correlated Multi-Domain Incident<br/>(Alerts + Attack Story Graph)"]
        CASE["Case Management<br/>(Assign Owner, Classification,<br/>Severity, Linked Tasks)"]
        EVID["Evidence & Entities Review<br/>(Devices, Users, Processes, Files, IPs)"]
    end

    subgraph Forensics["3. Endpoint Containment & Forensics (MDE)"]
        ISO["Contain Endpoint:<br/>Isolate Device (Full / Selective)<br/>& Restrict App Execution"]
        TIME["Inspect Device Timeline<br/>(Process Tree, Registry, Network)"]
        LIVE["Initiate Live Response Session<br/>(processes, connections, getfile)"]
        PKG["Collect Investigation Package<br/>(Forensic ZIP Bundle)"]
    end

    subgraph Recovery["4. Remediation & Disruption Recovery"]
        DISRUPT["Automatic Attack Disruption Review<br/>(Re-enable Contained User /<br/>Release Isolated Device)"]
        CLOSE["Resolve Incident<br/>(True Positive / Security Testing)"]
    end

    SIM --> INC
    INC --> CASE --> EVID
    EVID --> ISO
    ISO --> TIME --> LIVE --> PKG
    PKG --> DISRUPT --> CLOSE

    classDef sim fill:#312E81,stroke:#818CF8,stroke-width:2px,color:#FFFFFF;
    classDef triage fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef forensic fill:#7F1D1D,stroke:#F87171,stroke-width:2px,color:#FEF2F2;
    classDef recover fill:#065F46,stroke:#34D399,stroke-width:2px,color:#ECFDF5;

    class SIM sim;
    class INC,CASE,EVID triage;
    class ISO,TIME,LIVE,PKG forensic;
    class DISRUPT,CLOSE recover;
```

---

## 3. Prerequisites & Lab Environment Checklist

Verify the following prerequisites before starting the simulation and response workflow:

| Requirement | Specification / Minimum Access | Purpose |
| :--- | :--- | :--- |
| **Unified Portal Access** | `https://security.microsoft.com` with **Security Administrator** or **Security Operator** | Managing unified incidents, cases, and MDE response actions |
| **Live Response Permissions** | **Manage live response** & **Run live response (basic/advanced)** enabled in MDE RBAC | Opening a remote forensic shell on Windows/Linux endpoints |
| **Live Response Tenant Setting** | **System > Settings > Endpoints > General > Advanced features > Live Response** = **On** | Enabling Live Response capability across onboarded devices |
| **Onboarded Endpoint** | At least one Windows 10/11 or Windows Server 2019/2022 VM onboarded to MDE (or an MDE Evaluation Lab VM) | Executing safe simulation scripts, isolation, timeline analysis, and Live Response |
| **Action Center Access** | Permission to approve/review **Action center** tasks | Reviewing automated remediation and investigation package downloads |

---

## 4. Step-by-Step Lab Instructions

### Task 1: Generate a Multi-Stage Incident via Simulation

To investigate a realistic multi-stage incident safely without deploying live malware, use either the built-in **MDE Evaluation Lab** or Microsoft's official **Do-It-Yourself (DIY) Attack Simulation** scripts on your onboarded test VM.

#### Step 1.1: Launch a Multi-Stage Simulation
* **Option A (Recommended — Built-in MDE Evaluation Lab):**
  1. In the **Microsoft Defender portal** (`https://security.microsoft.com`), navigate to **Endpoints > Evaluation & tutorials > Evaluation lab**.
  2. Spin up a pre-configured **Windows 11 / Windows Server** lab machine (if not already active) and click **Run simulation**.
  3. Select a multi-stage scenario such as **APT29 (Cozy Bear)** or **Hands-on-keyboard attack (Credential Theft & Lateral Movement)** and click **Run**.

* **Option B (Onboarded Azure Windows VM — Safe DIY PowerShell Simulation):**
  1. RDP into your onboarded Windows lab VM (`win-sc200-target`).
  2. Open an elevated **Command Prompt / PowerShell** and execute Microsoft's safe detection test commands (simulating discovery, persistence, and suspicious PowerShell):
     ```powershell
     # 1. Simulates Discovery & Reconnaissance
     cmd.exe /c "whoami /all && net localgroup administrators && nltest /domain_trusts"

     # 2. Simulates Suspicious Encoded PowerShell Execution
     powershell.exe -NoProfile -EncodedCommand dwByAGkAdABlAC0AaABvAHMAdAAgACIAUwBDADIAMAAwACAAUwBpAG0AdQBsAGEAdABpAG8AbgAgAFQAZQBzAHQAIgA=

     # 3. Simulates C2 EICAR / SmartScreen Network Test
     Invoke-WebRequest -Uri "http://amtso.eicar.org/eicar.com" -OutFile "$env:TEMP\sc200_test_payload.exe"
     ```
  3. Wait **5–10 minutes** for MDE and Defender XDR to correlate the individual alerts into a single multi-stage incident.

> 📸 **[SCREENSHOT PLACEHOLDER 1.1]**  
> *Capture the **Evaluation lab** simulation trigger screen or the test VM terminal executing the multi-stage discovery and encoded PowerShell commands.*

---

### Task 2: Unified Portal Triage, Case Management & Entity Investigation

#### Step 2.1: Triage the Multi-Domain Incident & Manage the Case
1. In the **Microsoft Defender portal**, navigate to **Investigation & response > Incidents & alerts > Incidents**.
2. Locate the newly correlated multi-stage incident (e.g., *Multi-stage incident involving Initial access & Discovery on `win-sc200-target`*) and click to open it.
3. Click **Manage incident** (or the **Case details** pane on the right) to configure unified **Case Management**:
   * **Assign to:** Click **Assign to me**.
   * **Status:** Change from `New` to `In progress`.
   * **Tags:** Add `SC200-IR-Lab` and `Containment-Required`.
   * **Incident comments / Investigation notes:** Record an initial triage note documenting the start timestamp and scope of impacted assets.
   * Click **Save**.

#### Step 2.2: Analyze the Attack Story & Evidence/Entities
1. Inspect the **Attack story** interactive graph on the incident summary tab:
   * Trace the chronological kill chain from the **Initial Entry Alert** (`left`) to downstream **Process**, **File**, **User Account**, and **IP Address** nodes (`right`).
   * Click the **Play** button on the Attack Story timeline bar to replay how the attack unfolded step by step.
2. Switch to the **Alerts** tab to examine how multiple low/medium alerts were automatically merged into one unified incident by Defender XDR's correlation engine.
3. Switch to the **Evidence and response** tab and inspect every entity category:
   * **Devices:** Note the risk level (`High`), exposure level, and MDE sensor health state.
   * **Users:** Check whether the compromised user account has privileged Entra ID roles or risky sign-ins.
   * **Processes & Files:** Click on the suspicious `powershell.exe` or `sc200_test_payload.exe` evidence item to inspect its **SHA-256 hash**, **prevalence across the organization**, and **VirusTotal / Microsoft Threat Intelligence** reputation.
   * **IP Addresses:** Inspect the destination IP (`amtso.eicar.org`) and verify whether any other internal hosts communicated with it.

> 📸 **[SCREENSHOT PLACEHOLDER 2.1]**  
> *Capture the **Incident Attack Story** graph alongside the **Manage incident** case details pane showing status `In progress` and assigned analyst.*

---

### Task 3: Isolate the Endpoint & Inspect the MDE Device Timeline

Before running deep forensic tools or remediating files, contain the endpoint so the attacker cannot exfiltrate data or move laterally—while keeping the MDE management channel alive.

```mermaid
flowchart LR
    Compromised["Compromised Endpoint<br/>(Active C2 / Lateral Movement)"] --> Choice{"Select Isolation Mode"}
    Choice -- "Standard / Full Isolation" --> Full["Blocks ALL Network Traffic<br/>• Only MDE Cloud Service allowed<br/>• Live Response still works!"]
    Choice -- "Selective Isolation" --> Selective["Blocks External/Lateral Traffic<br/>• Allows Outlook, Teams & Skype<br/>  for Business communication"]
    Full & Selective --> Forensics["Proceed to Device Timeline,<br/>Live Response & Investigation Package"]

    classDef warn fill:#7F1D1D,stroke:#FCA5A5,color:#FFFFFF;
    classDef mode fill:#1E3A8A,stroke:#93C5FD,color:#FFFFFF;
    classDef next fill:#065F46,stroke:#6EE7B7,color:#ECFDF5;
    class Compromised warn;
    class Full,Selective mode;
    class Forensics next;
```

#### Step 3.1: Isolate the Compromised Device
1. From the incident's **Devices** tab (or **Assets > Devices**), click on your target device (`win-sc200-target`) to open the **Device page**.
2. In the top-right action bar (or the `...` ellipsis menu), click **Isolate device**.
3. Configure the isolation options:
   * **Isolation type:** Select **Full isolation** *(note that **Selective isolation** allows Outlook/Teams traffic to continue if a VIP user must remain reachable during investigation)*.
   * **Comment:** `Isolating host per SC-200 IR playbook for forensic acquisition prior to remediation.`
4. Click **Confirm**.
5. Verify that the device status badge updates to **Isolated** within 1–2 minutes (you will also lose direct RDP access to the VM, proving network containment works while Defender XDR retains full control).

#### Step 3.2: Investigate Granular Telemetry on the Device Timeline
1. On the **Device page**, select the **Timeline** tab.
2. Locate the highlighted alert event in the timeline and click the **Flag / Filter around event** icon (or set a custom time window of ±15 minutes around the alert).
3. Expand the parent-child process tree:
   * Trace the execution chain: `explorer.exe` -> `cmd.exe` -> `powershell.exe` -> `Invoke-WebRequest`.
   * Click on the `powershell.exe` event to open the **Event details** flyout pane and inspect the full **Command line**, **Parent process ID (PID)**, **Account SID**, and **Network connection** events.
4. Use the **Filters** dropdown on the Timeline to filter specifically by **File events** and **Network events** to confirm whether any persistence artifacts (Registry Run keys or Scheduled Tasks) were created.

> 📸 **[SCREENSHOT PLACEHOLDER 3.1]**  
> *Capture the **Device page** showing the **Isolated** status badge and the **Timeline** tab expanded to reveal the `cmd.exe` -> `powershell.exe` process tree.*

---

### Task 4: Conduct Live Response Forensics & Collect an Investigation Package

#### Step 4.1: Initiate a Live Response Session
1. On the **Device page** (`win-sc200-target`), click **Initiate Live Response Session** in the top action bar.
2. Wait for the browser-based **Live Response console** to connect to the isolated endpoint.
3. Run the following built-in forensic commands inside the Live Response shell to inspect volatile state without altering disk evidence:
   ```text
   # 1. List all active running processes and their parent PIDs
   processes

   # 2. Inspect active TCP/UDP network connections and listening ports
   connections

   # 3. Check persistence mechanisms (Scheduled Tasks & Registry Run keys)
   scheduledtasks
   registry HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run

   # 4. Acquire a suspicious file directly into the forensic vault before remediation
   fileinfo C:\Users\<YourLabUser>\AppData\Local\Temp\sc200_test_payload.exe
   getfile C:\Users\<YourLabUser>\AppData\Local\Temp\sc200_test_payload.exe
   ```
4. Type `exit` (or close the Live Response console) once you have verified the running processes and downloaded the sample artifact.

#### Step 4.2: Collect a Full Investigation Package
1. Back on the **Device page**, click **Collect investigation package** in the top action bar.
2. Enter a justification comment: `Collecting forensic triage bundle for SC-200 incident case documentation.` and click **Confirm**.
3. Navigate to **Investigation & response > Actions & submissions > Action center** (or the **Action center** tab on the Device page).
4. Once the **Collect investigation package** action status changes to **Completed**, click it and select **Download package** (downloads a password-protected `.zip` containing `Autoruns`, `InstalledPrograms`, `NetworkConnections`, `Processes`, `ScheduledTasks`, `Services`, and `SystemInfo`).

> 📸 **[SCREENSHOT PLACEHOLDER 4.1]**  
> *Capture the **Live Response** terminal output showing `processes` / `connections` results and the **Action center** showing the completed **Collect investigation package** download.*

---

### Task 5: Remediate Automatic Attack Disruption Incidents & Close the Case

When **Automatic Attack Disruption** triggers during a high-confidence attack (such as Adversary-in-the-Middle [AiTM] token theft or human-operated ransomware), Defender XDR automatically **contains devices** or **disables compromised Entra ID accounts** to halt lateral movement in real time.

#### Step 5.1: Review Disruption Actions & Perform Post-Remediation Recovery
1. Open your incident in **Incidents & alerts > Incidents** and review the **Action center** or **Attack story** indicators marked with the **Attack disruption** shield icon.
2. Follow the mandatory SC-200 remediation sequence before lifting containment:
   * **Step A (Identity Recovery — if a user was disabled by Attack Disruption):**
     1. Reset the compromised user's password in **Microsoft Entra ID** and require **MFA re-registration**.
     2. Revoke all active refresh tokens (`Revoke sessions` on the Entra ID user blade).
     3. Re-enable the user account in Entra ID (or via the Defender XDR user action menu).
   * **Step B (Endpoint Recovery — releasing device isolation):**
     1. Confirm that **Automated Investigation and Response (AIR)** or manual remediation has quarantined/removed the malicious files and persistence keys.
     2. Navigate to the **Device page** (`win-sc200-target`), click **Release from isolation**, enter the comment `Malicious artifacts remediated and credentials rotated; safe to restore network connectivity.`, and click **Confirm**.

#### Step 5.2: Classify and Resolve the Unified Incident
1. Return to the incident page and click **Manage incident**.
2. Update the final closure fields:
   * **Status:** `Resolved`
   * **Classification:** Select `True positive` (or `Informational, expected activity` -> `Security testing` for lab simulations).
   * **Determination:** Select `Multi-stage attack` (or `Security testing`).
   * **Comment:** Document root cause, forensic artifacts collected, and containment actions verified.
3. Click **Save**.

> 📸 **[SCREENSHOT PLACEHOLDER 5.1]**  
> *Capture the **Manage incident** pane set to **Resolved** with **Classification** and **Determination** populated, and the device restored from isolation.*

---

## 5. Incident Response & SC-200 Best Practices

* **Follow the Golden Order of Volatility & Containment:** On SC-200 exam questions, always **Isolate the device first** to cut off attacker command-and-control (C2), then **Collect an investigation package / run Live Response** to capture volatile memory and network state, and **only then** wipe/reimage or reboot the machine. Rebooting first destroys volatile process and network evidence.
* **Know What Device Isolation Does—and Does Not—Block:** **Full isolation** blocks all inbound and outbound network traffic *except* communication with the **Microsoft Defender for Endpoint cloud service**. Therefore, **Live Response**, **Collect investigation package**, and **Run antivirus scan** continue to function normally while a device is isolated.
* **Choose Selective Isolation for Executive/Critical Continuity:** When an exam scenario states that an executive's laptop is compromised during an urgent business presentation and must retain email/chat access while blocking lateral movement, choose **Selective isolation** (which permits Outlook, Teams, and Skype for Business).
* **Use Live Response Library Scripts Safely:** In production environments, upload signed PowerShell triage scripts to the **Live Response Library** (`library` / `putfile` / `run`) rather than running ad-hoc interactive commands, and restrict **Advanced Live Response** permissions strictly to Tier-3 responders.
* **Never Lift Attack Disruption Containment Before Credential Reset:** If Automatic Attack Disruption disabled an Entra ID user or contained a host, re-enabling the account or releasing isolation *before* resetting passwords and revoking session tokens allows the adversary to immediately re-enter the environment.

---

## 6. Lab Cleanup Checklist

1. Verify that your test VM (`win-sc200-target`) has been **Released from isolation** so you can connect to it in Week 4 and Week 5 labs.
2. Delete the temporary EICAR test file (`$env:TEMP\sc200_test_payload.exe`) and extracted investigation package `.zip` from your local workstation.
3. If you spun up an **MDE Evaluation Lab** machine, confirm its expiration timer or shut it down when finished.

---

## 7. Further Study & Official Documentation Resources

* **Unified Security Operations & Incident Investigation:** [Investigate incidents in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/investigate-incidents)
* **MDE Device Isolation & Containment Actions:** [Take response actions on a device in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts)
* **MDE Device Timeline Analysis:** [Investigate entities on devices using the device timeline](https://learn.microsoft.com/en-us/defender-endpoint/investigate-device-timeline)
* **Live Response Forensic Commands & Permissions:** [Investigate entities on devices using live response](https://learn.microsoft.com/en-us/defender-endpoint/live-response) & [Live response command examples](https://learn.microsoft.com/en-us/defender-endpoint/live-response-command-examples)
* **Investigation Package Collection:** [Collect investigation package from devices](https://learn.microsoft.com/en-us/defender-endpoint/collect-investigation-package)
* **Remediating Automatic Attack Disruption:** [Configure and remediate automatic attack disruption in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)
