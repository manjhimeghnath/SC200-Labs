<div style="background: linear-gradient(135deg, #0F172A 0%, #312E81 55%, #0D9488 100%); color: #F8FAFC; padding: 28px 32px; border-radius: 12px; border-left: 6px solid #2DD4BF; margin-bottom: 24px; box-shadow: 0 4px 14px rgba(15, 23, 42, 0.25);">
  <div style="font-size: 0.85rem; text-transform: uppercase; letter-spacing: 1.5px; color: #5EEAD4; font-weight: 700; margin-bottom: 6px;">Microsoft SC-200 Hands-On Lab Series • Week 4</div>
  <h1 style="margin: 0 0 10px 0; font-size: 1.9rem; color: #FFFFFF; border: none;">M365 Threat Investigation, Purview Forensics & Embedded Security Copilot</h1>
  <p style="margin: 0; font-size: 1rem; color: #E2E8F0; line-height: 1.5;">
    <strong>Domain Focus:</strong> Respond to Security Incidents — Cloud Apps, Identity & AI Triage (35–40% Exam Weight) &nbsp;|&nbsp;
    <strong>Portals:</strong> Microsoft Purview, Defender XDR & Sentinel &nbsp;|&nbsp;
    <strong>Est. Time:</strong> 90–120 Mins
  </p>
</div>

---

## 1. Executive Summary

Modern Business Email Compromise (BEC) and OAuth consent phishing attacks rarely leave traditional malware on an endpoint. Instead, adversaries abuse legitimate cloud control planes—creating stealthy Exchange inbox forwarding rules, granting malicious OAuth permissions via **Microsoft Graph**, and exfiltrating sensitive SharePoint/Exchange data.

In this lab, you will act as a **Cloud & M365 Incident Responder**. You will investigate an identity and collaboration compromise across **Microsoft Purview Audit** (searching for malicious inbox rules and OAuth app consent), execute a **Purview eDiscovery Content Search** to scope phishing lures across mailboxes and Teams, ingest and query **Microsoft Graph Activity Logs** (`MicrosoftGraphActivityLogs`) in Microsoft Sentinel to trace API abuse, execute end-to-end **Sentinel Incident Remediation**, and accelerate triage using **Embedded Microsoft Security Copilot** and **Agentic AI** investigation workflows.

> 💡 **SC-200 Exam Alignment Note:** Know exactly which tool solves each M365 investigative requirement: use **Purview Audit** to inspect *user and admin control-plane actions* (e.g., `New-InboxRule`, `Add app role assignment grant to user`, `MailItemsAccessed`), use **Purview eDiscovery Content Search** to inspect or purge *actual message/document contents* across Exchange/SharePoint/OneDrive/Teams, and use **Microsoft Graph Activity Logs** to trace *every HTTP/REST API request* made by compromised tokens or service principals.

---

## 2. M365 Investigation & Agentic AI Architecture Diagram

The diagram below illustrates how Purview telemetry, Graph API logs, Sentinel remediation, and embedded Security Copilot converge during a cloud incident investigation.

```mermaid
flowchart TB
    subgraph M365["1. Microsoft 365 & Entra ID Attack Surface"]
        EXO["Exchange Online<br/>(Suspicious Inbox Rules & Phishing)"]
        ENTRA["Entra ID & OAuth Apps<br/>(Illicit Consent Grants)"]
        GRAPH["Microsoft Graph API<br/>(Automated Mail/File Enumeration)"]
    end

    subgraph Investigation["2. Purview & Log Analytics Forensics"]
        AUDIT["Microsoft Purview Audit<br/>(Standard & Premium Audit Logs)"]
        EDISC["Purview eDiscovery<br/>(Content Search & KQL Keyword Scoping)"]
        GRAPH_LOG[("Sentinel Table:<br/>MicrosoftGraphActivityLogs")]
    end

    subgraph AI_Triage["3. Embedded Security Copilot & Agentic AI"]
        COPILOT["Embedded Security Copilot<br/>(Incident Summary, Script Analysis,<br/>Guided Response)"]
        AGENT["Agentic AI Triage Workflows<br/>(Autonomous Phishing / Alert Triage)"]
    end

    subgraph Remediation["4. Sentinel & XDR Incident Remediation"]
        REM["Containment & Eradication<br/>(Revoke OAuth Consent, Delete Inbox Rule,<br/>Purge Phish, Close Sentinel Incident)"]
    end

    EXO --> AUDIT & EDISC
    ENTRA --> AUDIT
    GRAPH --> GRAPH_LOG
    AUDIT & EDISC & GRAPH_LOG --> COPILOT
    COPILOT <--> AGENT
    COPILOT & AGENT --> REM

    classDef m365 fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef invest fill:#1E3A8A,stroke:#60A5FA,stroke-width:2px,color:#FFFFFF;
    classDef ai fill:#4C1D95,stroke:#C084FC,stroke-width:2px,color:#FAF5FF;
    classDef rem fill:#065F46,stroke:#34D399,stroke-width:2px,color:#ECFDF5;

    class EXO,ENTRA,GRAPH m365;
    class AUDIT,EDISC,GRAPH_LOG invest;
    class COPILOT,AGENT ai;
    class REM rem;
```

---

## 3. Prerequisites & Lab Environment Checklist

Verify the following permissions and configurations before beginning the lab:

| Requirement | Specification / Minimum Access | Purpose |
| :--- | :--- | :--- |
| **Microsoft Purview Portal** | `https://purview.microsoft.com` with **Audit Reader** + **eDiscovery Manager** | Running Audit log queries and eDiscovery Content searches |
| **Entra ID Diagnostic Settings** | **Security Administrator** or **Global Administrator** | Enabling `MicrosoftGraphActivityLogs` streaming to Sentinel |
| **Sentinel & Defender XDR** | `law-sc200-sentinel-prod` connected to `https://security.microsoft.com` | Querying Graph logs, remediating incidents, and running Copilot |
| **Security Copilot (Optional/Trial)** | **Security Compute Units (SCUs)** provisioned + **Copilot User** role | Executing embedded Security Copilot prompts and agentic workflows *(alternative offline prompt exercises included if SCUs are unprovisioned)* |
| **Test User & Mailbox** | At least 1 licensed M365 test user (e.g., `alex.morgan@<yourdomain>.onmicrosoft.com`) | Generating benign inbox rule and OAuth consent audit events |

---

## 4. Step-by-Step Lab Instructions

### Task 1: Run Microsoft Purview Audit Searches for Mailbox Rules & OAuth Consent

#### Step 1.1: Generate Benign Test Telemetry (Inbox Rule & App Consent)

1. Sign in to **Outlook on the web** (`https://outlook.office.com`) as your test user (`alex.morgan@...`).
2. Go to **Settings (gear icon) > Mail > Rules > + Add new rule**:
   * **Name:** `SC200-Test-Archive-Invoices`
   * **Condition:** `Subject includes` -> `Urgent Wire`
   * **Action:** `Mark as read` and `Move to` -> `Archive` *(adversaries routinely create rules that hide incoming security alerts or forward emails externally)*.
   * Click **Save**.
3. *(Optional)* Sign into an approved test enterprise app or inspect existing Enterprise Applications in **Microsoft Entra ID** to ensure recent OAuth consent telemetry exists.

#### Step 1.2: Search Purview Audit Logs for Suspicious Mailbox Rules

1. Open the **Microsoft Purview portal** (`https://purview.microsoft.com`) and navigate to **Solutions > Audit** (ensure **Start recording user and admin activity** is enabled if running in a brand-new tenant).
2. Configure the **Audit Search** parameters:
   * **Date and time range:** Last `24 hours`.
   * **Activities - friendly names:** Search and select:
     * `New-InboxRule`
     * `Set-InboxRule`
     * `UpdateInboxRules`
     * `Enable-InboxRule`
   * **Users:** Leave blank (to hunt tenant-wide) or filter to `alex.morgan@...`.
3. Click **Search** and wait for the job status to display **Completed**.
4. Click into the returned **`New-InboxRule`** audit record and inspect the JSON `AuditData` payload:
   * Examine `Parameters` (`Name`, `SubjectContainsWords`, `MoveToFolder`, `ForwardTo`, `RedirectTo`) and `ClientIP` / `UserAgent` to verify whether the rule was created from an unfamiliar IP address.

#### Step 1.3: Search Purview Audit Logs for Illicit OAuth App Consent

1. Start a new search in **Purview > Audit**:
   * **Date and time range:** Last `7 days`.
   * **Activities - friendly names:** Search and select:
     * `Consent to application`
     * `Add app role assignment grant to user`
     * `Add OAuth2PermissionGrant`
     * `Add delegated permission grant`
2. Click **Search**, open a returned record, and inspect the `Target` application name, `ModifiedProperties` (such as `ConsentContext.IsAdminConsent` and granted `Scope` permissions like `Mail.Read` or `Files.Read.All`).

> 📸 **[SCREENSHOT PLACEHOLDER 1.1]**
> *Capture the **Microsoft Purview Audit** search results showing the `New-InboxRule` event expanded with `ClientIP` and rule parameters visible.*

---

### Task 2: Execute a Purview eDiscovery Content Search for Phishing Lures

While **Purview Audit** tracks *who did what*, **Purview eDiscovery Content Search** searches inside actual Exchange mailboxes, SharePoint sites, OneDrive accounts, and Teams chats to identify every user who received a phishing lure.

```mermaid
flowchart LR
    Phish["Suspected Phishing Campaign<br/>(Known Subject / Sender / URL)"] --> Scope["eDiscovery Content Search<br/>(All Exchange Mailboxes)"]
    Scope --> Query["Keyword Query Language (KeyQL)<br/>subject:'Urgent Wire' AND received>=2026-12-01"]
    Query --> Review["Preview & Export Results<br/>(Identify Impacted Recipients)"]
    Review --> Purge["Remediation Action<br/>(Hard-Delete Phish via Compliance<br/>SearchAction / Defender XDR)"]

    classDef p1 fill:#7F1D1D,stroke:#FCA5A5,color:#FFFFFF;
    classDef p2 fill:#1E3A8A,stroke:#93C5FD,color:#FFFFFF;
    classDef p3 fill:#065F46,stroke:#6EE7B7,color:#ECFDF5;
    class Phish p1;
    class Scope,Query,Review p2;
    class Purge p3;
```

#### Step 2.1: Create a Content Search for Phishing Lures

1. In the **Microsoft Purview portal** (`https://purview.microsoft.com`), navigate to **Solutions > eDiscovery > Content search** (or **eDiscovery > Cases** in the updated Purview experience).
2. Click **+ Create a search**:
   * **Name:** `SC200-Phishing-Lure-Scope-2026`
   * **Description:** `Scoping all Exchange mailboxes for suspected BEC phishing lure subject lines and malicious domains.`
3. **Locations tab:**
   * Toggle **Exchange mailboxes** to **On** (`All` mailboxes, or select specific target users in your lab).
   * Keep SharePoint sites and Exchange public folders **Off** to focus on email delivery.
4. **Define your search conditions tab:**
   * Switch to the **KeyQL (Keyword Query Language)** editor and enter:
     ```text
     (subject:"Urgent Wire" OR subject:"Invoice Past Due" OR "amtso.eicar.org") AND (received>=2026-12-01)
     ```
   * *(Note: Purview Content Search uses **KeyQL**—not Log Analytics KQL—for Boolean property searches across M365 items.)*
5. Click **Next** > **Submit** > **Done**.

#### Step 2.2: Inspect Search Statistics & Sample Items

1. Select `SC200-Phishing-Lure-Scope-2026` from the Content Search list and wait 2–5 minutes for the query to complete.
2. Open the flyout pane and review:
   * **Summary:** Total estimated items and size across mailboxes.
   * **Review sample:** Click **Review sample** to inspect the email headers, sender address, and body preview directly in Purview without alerting the end user.

> 📸 **[SCREENSHOT PLACEHOLDER 2.1]**
> *Capture the **Purview Content Search** flyout pane showing the KeyQL query, matched mailbox item count, and sample preview.*

---

### Task 3: Ingest & Query Microsoft Graph Activity Logs in Sentinel

Adversaries who steal session tokens or trick users into granting OAuth app consent use **Microsoft Graph API** calls (`https://graph.microsoft.com/v1.0/me/messages`, `/users`, `/drives`) to enumerate sensitive data stealthily. **Microsoft Graph Activity Logs** record every HTTP request processed by the Graph endpoint.

#### Step 3.1: Enable Microsoft Graph Activity Logs via Entra ID Diagnostic Settings

1. Open the **Microsoft Entra admin center** (`https://entra.microsoft.com`) or **Azure Portal > Microsoft Entra ID**.
2. Navigate to **Monitoring & health > Diagnostic settings** and click **+ Add diagnostic setting**.
3. Configure the diagnostic setting:
   * **Diagnostic setting name:** `diag-entra-graph-to-sentinel`
   * **Logs:** Check **`MicrosoftGraphActivityLogs`** *(optionally also check `AuditLogs` and `SignInLogs` if not already enabled)*.
   * **Destination details:** Check **Send to Log Analytics workspace** and select `law-sc200-sentinel-prod`.
4. Click **Save**.

#### Step 3.2: Generate Graph API Activity & Query `MicrosoftGraphActivityLogs`

1. Open **Microsoft Graph Explorer** (`https://developer.microsoft.com/en-us/graph/graph-explorer`), sign in with your lab tenant account, and run 3–4 sample `GET` queries (e.g., `GET https://graph.microsoft.com/v1.0/me`, `GET https://graph.microsoft.com/v1.0/me/messages`, `GET https://graph.microsoft.com/v1.0/users`).
2. Wait **5–10 minutes** for ingestion, then open **Microsoft Sentinel > Logs** (`https://security.microsoft.com`) and execute:

```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| where RequestUri has_any ("messages", "mailFolders", "users", "applications", "roleAssignments")
| project TimeGenerated, UserId, AppId, IPAddress, RequestMethod, ResponseStatusCode, RequestUri, UserAgent
| order by TimeGenerated desc
```

3. Next, write a hunting query to detect **high-volume Graph API mail enumeration** (indicative of a rogue OAuth app scraping mailboxes):

```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(24h)
| where RequestMethod == "GET" and RequestUri has "/messages"
| summarize MailApiCalls = count(), DistinctIPs = dcount(IPAddress), SampleURIs = make_set(RequestUri, 3)
    by AppId, UserId, bin(TimeGenerated, 15m)
| where MailApiCalls > 10
```

> 📸 **[SCREENSHOT PLACEHOLDER 3.1]**
> *Capture the **Entra ID Diagnostic settings** showing `MicrosoftGraphActivityLogs` enabled and the Sentinel **Logs** output displaying `RequestMethod`, `ResponseStatusCode`, and `RequestUri`.*

---

### Task 4: Investigate & Remediate Incidents with Embedded Security Copilot & Agentic AI

#### Step 4.1: Summarize an Incident Using Embedded Microsoft Security Copilot

1. In the **Microsoft Defender portal** (`https://security.microsoft.com`), navigate to **Investigation & response > Incidents & alerts > Incidents** and open an active incident (such as your multi-stage incident from Lab 3 or a Sentinel alert).
2. Click the **Copilot** icon in the top-right action bar (or locate the embedded **Incident summary** card on the right side of the incident pane).
3. Review the automatically generated **Incident Summary** (which synthesizes alert timelines, compromised entities, and MITRE ATT&CK techniques in plain language).
4. In the embedded **Security Copilot prompt bar**, execute the following structured investigation prompts sequentially:

   * **Prompt 1 (Root Cause & Blast Radius):**
     > `Summarize this incident for a Tier-2 SOC escalation, highlighting the initial access vector, all impacted user accounts and devices, and any suspicious IP addresses.`
   * **Prompt 2 (Command Line / Script Analysis):**
     > `Analyze the PowerShell or process command lines associated with this incident, decode any obfuscated strings, and explain the attacker's intent.`
   * **Prompt 3 (Guided Response & Remediation):**
     > `Provide step-by-step containment and eradication actions for this incident across Microsoft Entra ID, Exchange Online, and Microsoft Sentinel.`

#### Step 4.2: Explore Agentic AI Triage & Guided Response Workflows

1. In the incident's **Guided response** panel (or **Microsoft Security Copilot > Agents** if enabled in your tenant), inspect how **Agentic AI workflows** (such as the **Phishing Triage Agent** or **Alert Triage Agent**) autonomously correlate alert evidence, classify benign vs. true-positive submissions, and recommend next actions with human-in-the-loop approval.
2. *(If Security Compute Units are not provisioned in your sandbox)*: Practice constructing the equivalent **Promptbook** sequence in your lab notes—verifying how each prompt passes entity context (`DeviceId`, `UserPrincipalName`, `Sha256`) from Defender XDR into Sentinel KQL and Entra ID plugins.

#### Step 4.3: Execute End-to-End Sentinel & M365 Incident Remediation

Complete the full eradication checklist across M365 and Sentinel before closing the incident:

1. **Remove Malicious Inbox Rule:** In Outlook on the web (or via Exchange Online PowerShell `Remove-InboxRule`), delete the test rule `SC200-Test-Archive-Invoices`.
2. **Revoke Suspicious OAuth App Consent (if applicable):** In **Microsoft Entra ID > Enterprise applications**, select any unauthorized OAuth app > **Permissions** / **Properties** > **Delete** or revoke user consent grants.
3. **Revoke User Sessions:** On the compromised user's Entra ID profile, click **Revoke sessions** to invalidate active refresh tokens.
4. **Update & Close Sentinel Incident:**
   * Open the incident in **Microsoft Sentinel / Defender XDR**.
   * Add a closing comment documenting the Purview Audit findings, eDiscovery scope, Graph API log verification, and Security Copilot triage summary.
   * Set **Status** to `Resolved` and **Classification** to `True positive` (or `Security testing`).

> 📸 **[SCREENSHOT PLACEHOLDER 4.1]**
> *Capture the **Embedded Security Copilot** side panel displaying an AI-generated incident summary and guided remediation recommendations alongside the incident's **Guided response** checklist.*

---

## 5. M365 Investigation & SC-200 Best Practices

* **Know Purview Audit Retention Limits (Standard vs. Premium):** **Purview Audit (Standard)** retains audit records for **180 days** by default. **Purview Audit (Premium)** provides **1-year default retention** (configurable up to **10 years** via add-on policies) and unlocks critical forensic events such as **`MailItemsAccessed`** and **`SearchQueryInitiatedExchange`**—essential for proving whether an attacker actually read emails after compromising a mailbox.
* **Choose the Right M365 Investigation Tool on SC-200 Exam Questions:**
  * Need to know *if a user created an inbox forwarding rule or consented to an OAuth app*? -> **Microsoft Purview Audit**.
  * Need to *find and delete all copies of a phishing email across 5,000 mailboxes*? -> **Purview eDiscovery Content Search** (or Defender for Office 365 **Threat Explorer / Real-time detections**).
  * Need to *see which specific Graph API endpoints (`/me/messages`, `/users`) a compromised app token queried*? -> **`MicrosoftGraphActivityLogs`** in Log Analytics / Sentinel.
* **Manage `MicrosoftGraphActivityLogs` Volume Wisely:** Graph Activity Logs can generate high ingestion volume in large tenants. Keep `MicrosoftGraphActivityLogs` in the **Analytics** tier if running scheduled detections for anomalous `AppId` scraping, or route older historical logs to the **Data lake** tier after 30–90 days.
* **Validate Security Copilot Outputs with Underlying Telemetry:** Security Copilot accelerates triage, script de-obfuscation, and KQL generation, but SC-200 expects analysts to verify AI-generated summaries against primary evidence (**Device Timeline**, **Purview Audit**, and **KQL query results**) before taking destructive containment actions.

---

## 6. Lab Cleanup Checklist

1. Delete the test inbox rule (`SC200-Test-Archive-Invoices`) from your test mailbox in Outlook on the web.
2. Delete the test eDiscovery Content Search (`SC200-Phishing-Lure-Scope-2026`) in the Microsoft Purview portal.
3. *(Optional)* If you want to minimize Log Analytics ingestion costs after completing your study plan, remove `MicrosoftGraphActivityLogs` from the Entra ID diagnostic setting `diag-entra-graph-to-sentinel`.

---

## 7. Further Study & Official Documentation Resources

* **Microsoft Purview Audit (Standard & Premium):** [Learn about auditing solutions in Microsoft Purview](https://learn.microsoft.com/en-us/purview/audit-solutions-overview) & [Search the audit log](https://learn.microsoft.com/en-us/purview/audit-log-search)
* **Investigating Compromised Mailboxes & OAuth Apps:** [Respond to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account) & [Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants)
* **Purview eDiscovery Content Search & KeyQL:** [Get started with Content search](https://learn.microsoft.com/en-us/purview/ediscovery-content-search) & [Keyword queries and search conditions for eDiscovery](https://learn.microsoft.com/en-us/purview/ediscovery-keyword-queries-and-search-conditions)
* **Microsoft Graph Activity Logs in Sentinel:** [Microsoft Graph activity logs overview](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview) & [Detect compromised apps using Microsoft Graph activity logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-investigate-risky-applications)
* **Embedded Microsoft Security Copilot in Defender XDR:** [Microsoft Security Copilot in Microsoft Defender](https://learn.microsoft.com/en-us/copilot/security/microsoft-security-copilot-in-defender) & [Summarize incidents with Security Copilot](https://learn.microsoft.com/en-us/defender-xdr/security-copilot-incident-summary)
