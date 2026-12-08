# 🚀 Lab 16 – Microsoft Sentinel Threat Intelligence & Detection Engineering Advanced Scenarios
## 🧠 Building Intelligence-Led Detection Engineering for Advanced Threat Defense

> *"Threat Intelligence becomes truly valuable when it is transformed into high-fidelity detections that identify adversaries before they achieve their objectives."*

---

# 📋 Executive Summary

This lab focuses on advanced Threat Intelligence integration and Intelligence-Led Detection Engineering within Microsoft Sentinel.

You will learn how to operationalize intelligence feeds, build custom IOC correlation rules, investigate threat campaigns, perform threat actor attribution, enrich detections with contextual intelligence, and develop advanced analytics that convert intelligence into actionable threat detection capabilities.

### 🎯 Business Outcomes

✅ Intelligence-Led Detection

✅ Advanced Threat Attribution

✅ Improved Detection Fidelity

✅ Faster Threat Identification

✅ Enhanced Security Investigations

✅ Mature Threat Intelligence Operations

---

# 🎨 Microsoft Sentinel Intelligence-Led Detection Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Intelligence Purple | #5C2D91 | Threat Intelligence |
| 🟢 Attribution Green | #107C10 | Verified Intelligence |
| 🟠 Campaign Orange | #FFB900 | Threat Campaign Analysis |
| 🔴 Adversary Red | #D13438 | Active Threats |
| 🌊 Correlation Cyan | #06B6D4 | IOC Correlation |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Intelligence Workspace | #1E293B | Threat Intelligence Operations |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║       MICROSOFT SENTINEL INTELLIGENCE-LED DETECTION ENGINEERING  ║
║                                                                    ║
║     Collect → Correlate → Attribute → Detect → Respond           ║
║                                                                    ║
║       Transforming Intelligence Into Detection Capability         ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Intelligence-Led Detection Engineering

Traditional security detections rely on:

✅ Known Signatures

✅ Static Indicators

✅ Fixed Rules

Modern adversaries continuously evolve.

They change:

✅ Infrastructure

✅ Domains

✅ IP Addresses

✅ Malware Variants

✅ Delivery Mechanisms

To remain effective, organizations must continuously transform intelligence into detections.

Think of Intelligence-Led Detection Engineering as:

```text
Using Global Adversary Knowledge
To Build Local Security Defenses
```

---

# 🌍 Real World Business Scenario

A threat intelligence provider identifies:

```text
Known Ransomware Campaign

Malicious Infrastructure

Threat Actor Tools

Command & Control Servers

Compromised Domains
```

Security teams need to know:

✅ Has our organization communicated with these indicators?

✅ Are any users interacting with malicious infrastructure?

✅ Can future occurrences be detected automatically?

Microsoft Sentinel enables intelligence-driven detections to answer these questions.

---

# 🏗 Intelligence-Led Detection Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["🌍 Threat Intelligence"]

--> B["📥 IOC Repository"]

--> C["⚖ Correlation Engine"]

--> D["🧠 Detection Logic"]

--> E["🚨 Security Alert"]

--> F["📂 Incident"]

--> G["🛡 Response"]
```

---

# 📖 Understanding The Architecture

---

## 🌍 Threat Intelligence

Intelligence sources include:

✅ Microsoft Defender Threat Intelligence

✅ Commercial Threat Feeds

✅ MISP

✅ TAXII Sources

✅ Open Source Intelligence

Purpose:

Provide adversary knowledge.

---

## 📥 IOC Repository

Stores:

✅ IP Addresses

✅ Domains

✅ URLs

✅ File Hashes

✅ Email Indicators

Purpose:

Centralize threat indicators.

---

## ⚖ Correlation Engine

Compares:

```text
Security Telemetry

VS

Threat Intelligence
```

Purpose:

Identify matches and risk.

---

## 🧠 Detection Logic

Analytics rules process matches and generate detections.

Examples:

✅ IOC Match

✅ Threat Campaign Correlation

✅ Malicious IP Activity

✅ Threat Actor Indicators

Purpose:

Generate actionable findings.

---

## 🚨 Security Alert

Alerts identify:

✅ Threat Indicator Matches

✅ Campaign Activity

✅ Threat Infrastructure Exposure

Purpose:

Notify security teams.

---

## 📂 Security Incident

Multiple detections become incidents.

Benefits:

✅ Threat Context

✅ Investigation Efficiency

✅ Response Prioritization

Purpose:

Support security operations.

---

## 🛡 Response

Response activities may include:

✅ Isolation

✅ IOC Blocking

✅ User Containment

✅ Threat Hunting

✅ Playbook Execution

Purpose:

Reduce impact.

---

# 🎨 Threat Intelligence Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🌍 Intelligence Feed"]

--> B["📥 IOC Management"]

--> C["⚖ Correlation"]

--> D["🧠 Detection Engineering"]

--> E["🚨 Alert"]

--> F["📂 Incident"]

--> G["🛡 Response"]
```

---

# 🎯 Lab Name

Microsoft Sentinel Threat Intelligence & Detection Engineering Advanced Scenarios

---

# 🚀 Objective

This lab demonstrates advanced threat intelligence operationalization and detection engineering.

After completing this lab, you will be able to:

✅ Operationalize Threat Intelligence

✅ Build Custom Detection Logic

✅ Create IOC Correlation Rules

✅ Investigate Threat Campaigns

✅ Perform Threat Attribution

✅ Enrich Security Incidents

✅ Improve Detection Quality

✅ Develop Intelligence-Led Detections

---

# 💼 Business Requirement

Organizations require:

✅ Advanced Threat Visibility

✅ Threat Campaign Awareness

✅ Intelligence Correlation

✅ Faster Detection

✅ Better Attribution

✅ Reduced Threat Exposure

Advanced Threat Intelligence provides these capabilities.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 through Lab 15 Completed

---

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

✅ Threat Intelligence

✅ Watchlists

---

## Required Permissions

- Sentinel Contributor

- Security Administrator

- Threat Intelligence Analyst

---

# 🚀 Implementation Steps

---

# Step 1 – Open Threat Intelligence Workspace

Navigate:

```text
Microsoft Sentinel
↓
Threat Management
↓
Threat Intelligence
```

Expected Result:

Threat Intelligence Dashboard Opens.

---

# Step 2 – Review Existing Indicators

Review:

✅ IP Indicators

✅ Domains

✅ URLs

✅ File Hashes

✅ Confidence Scores

Expected Result:

Threat Intelligence Repository Available.

---

# Step 3 – Review Threat Sources

Analyze:

✅ Feed Source

✅ Reputation

✅ Confidence Level

✅ Threat Type

Expected Result:

Intelligence Quality Verified.

---

# Step 4 – Build IOC Correlation Rule

Configure:

```text
IP Correlation Detection
```

Expected Result:

Correlation Logic Created.

---

# Step 5 – Configure Entity Mapping

Map:

✅ User

✅ Device

✅ IP Address

✅ URL

Expected Result:

Enhanced Investigations.

---

# Step 6 – Configure Threat Intelligence Enrichment

Enable:

✅ Intelligence Enrichment

✅ Indicator Matching

✅ Campaign Data

Expected Result:

Additional Context Available.

---

# Step 7 – Configure Alert Details

Assign:

✅ Severity

✅ ATT&CK Tactics

✅ Threat Type

✅ Intelligence Context

Expected Result:

Alert Metadata Enhanced.

---

# Step 8 – Save Detection Rule

Click:

```text
Create Rule
```

Expected Result:

Detection Enabled.

---

# Step 9 – Generate Matching Activity

Trigger:

✅ IOC Match

✅ Threat Indicator Access

✅ Malicious Domain Resolution

Expected Result:

Detection Triggered.

---

# Step 10 – Investigate Result

Review:

✅ Threat Indicator

✅ Threat Actor

✅ Related Campaign

✅ Devices

✅ Users

Expected Result:

Incident Enriched.

---

# Step 11 – Perform Attribution Analysis

Review:

✅ Threat Family

✅ Infrastructure

✅ Campaign

✅ Intelligence Sources

Expected Result:

Threat Attribution Available.

---

# 🧪 Hands-On Exercise – Threat Campaign Detection

## Objective

Detect a simulated ransomware campaign using indicators and threat intelligence enrichment.

---

### Exercise Scenario

Indicators:

✅ Malicious IP

✅ Malicious Domain

✅ Associated Campaign

Tasks:

✅ Create IOC

✅ Enable Correlation Rule

✅ Generate Activity

✅ Review Alert

✅ Investigate Incident

✅ Perform Threat Attribution

Expected Result:

Threat Campaign Successfully Identified.

---

# 🎨 Threat Campaign Correlation Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🌍 Threat Intelligence"]

--> B["📥 IOC Indicators"]

--> C["⚖ Correlation"]

--> D["🧠 Campaign Attribution"]

--> E["🚨 Alert"]

--> F["📂 Incident"]

--> G["🛡 Remediation"]
```

---

# 🎨 Intelligence-Led Detection Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Intelligence-Led Detection Lifecycle

section Intelligence

Import Indicators : 5: Analyst

Validate Intelligence : 5: Analyst

section Detection

Correlate IOC : 5: Sentinel

Generate Alert : 5: Sentinel

section Investigation

Analyze Campaign : 5: Analyst

Perform Attribution : 5: Analyst

section Response

Contain Threat : 5: SOC

Update Detection : 5: Engineer
```

---

# ✅ Validation

---

## Validation 1

Threat Intelligence Available

Expected:

```text
PASS
```

---

## Validation 2

IOC Correlation Rule Created

Expected:

```text
PASS
```

---

## Validation 3

Threat Indicator Matched

Expected:

```text
PASS
```

---

## Validation 4

Incident Generated

Expected:

```text
PASS
```

---

## Validation 5

Threat Attribution Completed

Expected:

```text
PASS
```

---

# 📊 Useful Threat Intelligence Queries

## Active Indicators

```kql
ThreatIntelligenceIndicator
| where Active == true
```

---

## High Confidence Threats

```kql
ThreatIntelligenceIndicator
| where ConfidenceScore > 80
```

---

## Malicious Domains

```kql
ThreatIntelligenceIndicator
| where DomainName != ""
```

---

## Threat Intelligence Alerts

```kql
SecurityAlert
| where AlertName contains "Threat"
```

---

# 🛠 Troubleshooting

---

## Issue

No IOC Match Found

**Possible Cause**

No Matching Activity

**Resolution**

Generate Relevant Events

---

## Issue

Threat Intelligence Missing

**Possible Cause**

Feed Not Configured

**Resolution**

Review Intelligence Sources

---

## Issue

Attribution Not Available

**Possible Cause**

Insufficient Intelligence Context

**Resolution**

Review Indicator Metadata

---

## Issue

Detection Not Triggering

**Possible Cause**

Correlation Rule Disabled

**Resolution**

Enable Detection Logic

---

# 📸 Screenshots

```text
Lab16-01-ThreatIntelligenceWorkspace.png
Lab16-02-IocRepository.png
Lab16-03-CorrelationRule.png
Lab16-04-DetectionAlert.png
Lab16-05-IncidentInvestigation.png
Lab16-06-ThreatAttribution.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Threat Intelligence improves detection quality

✅ IOC correlation accelerates investigations

✅ Attribution adds valuable security context

✅ Intelligence-led detections reduce blind spots

✅ Campaign tracking improves security awareness

✅ Enriched incidents improve analyst effectiveness

✅ Detection engineering benefits from strong intelligence sources

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/threat-intelligence
- https://learn.microsoft.com/azure/sentinel/work-with-threat-indicators
- https://learn.microsoft.com/azure/sentinel/connect-threat-intelligence
- https://learn.microsoft.com/defender/threat-intelligence/
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Threat Intelligence Reviewed
- [ ] IOC Repository Validated
- [ ] Correlation Rule Created
- [ ] Detection Logic Tested
- [ ] Alert Generated
- [ ] Incident Investigated
- [ ] Attribution Analysis Completed
- [ ] Hands-On Exercise Completed
- [ ] Screenshots Captured
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 17 – Microsoft Sentinel SOC Operations Capstone & Purple Team Exercise

Topics:

✅ End-to-End Incident Lifecycle

✅ Detection Engineering Validation

✅ Threat Hunting Operations

✅ Threat Intelligence Utilization

✅ Attack Simulation

✅ Purple Team Exercise

✅ Automated Response Validation

✅ Security Operations Center Maturity Assessment
