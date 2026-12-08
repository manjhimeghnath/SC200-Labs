# 🚀 Lab 02 – Data Connectors & Log Collection
## 📡 Connecting Security Data Sources to Power Threat Detection

> *"Microsoft Sentinel is only as powerful as the data it receives. Data Connectors transform isolated security signals into actionable intelligence."*

---

# 📋 Executive Summary

This lab focuses on connecting Microsoft Sentinel to various security data sources and validating log ingestion.

You will configure Microsoft-native connectors, understand data collection architecture, validate telemetry ingestion, and prepare Sentinel for analytics, incident detection, threat hunting, and automation.

### 🎯 Business Outcomes

✅ Centralized Log Collection

✅ Unified Security Monitoring

✅ Enhanced Threat Visibility

✅ Improved Detection Coverage

✅ Security Telemetry Normalization

✅ Foundation for Analytics and Hunting

---

# 🎨 Microsoft Sentinel Data Collection Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Sentinel Purple | #5C2D91 | SIEM Platform |
| 🟢 Success Green | #107C10 | Successful Data Ingestion |
| 🟠 Data Collection Orange | #FFB900 | Telemetry Collection |
| 🔴 Alert Red | #D13438 | Threat Detection |
| 🌊 Analytics Cyan | #06B6D4 | Data Processing |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Workspace Panel | #1E293B | Investigation Workspace |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║                MICROSOFT SENTINEL DATA COLLECTION                ║
║                                                                    ║
║       Connect → Ingest → Normalize → Analyze → Detect             ║
║                                                                    ║
║          Creating Visibility Across The Enterprise                ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Microsoft Sentinel Data Collection

Threat Detection begins with Visibility.

Visibility begins with Data.

Every security event, authentication request, firewall action, malware alert, and cloud activity generates telemetry.

Without centralized collection:

❌ Threats remain hidden

❌ Investigations become difficult

❌ Correlation becomes impossible

❌ Alerts lose context

Microsoft Sentinel Data Connectors provide the mechanisms required to securely collect security telemetry from diverse sources and centralize operational visibility.

Think of Data Connectors as:

```text
The Digital Nervous System
Connecting Every Security Signal
To The SOC
```

---

# 🌍 Real World Business Scenario

A global organization uses:

- Microsoft Entra ID
- Microsoft Defender XDR
- Microsoft 365
- Azure Resources
- Firewalls
- VPN Gateways
- Cloud Applications

Each platform generates logs independently.

Challenges:

❌ No centralized visibility

❌ Slow investigations

❌ Multiple monitoring consoles

❌ Delayed detection

Microsoft Sentinel solves this by aggregating all relevant security telemetry into a unified platform.

---

# 🏗 Microsoft Sentinel Data Collection Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["🌍 Security Data Sources"]

--> B["📡 Data Connectors"]

--> C["📊 Log Analytics Workspace"]

--> D["🛡 Microsoft Sentinel"]

--> E["🚨 Analytics Rules"]

--> F["📂 Incidents"]

--> G["🔍 Threat Hunting"]
```

---

# 📖 Understanding The Architecture

---

## 🌍 Security Data Sources

These systems generate security events.

Examples:

✅ Microsoft Entra ID

✅ Microsoft Defender XDR

✅ Microsoft 365

✅ Azure Activity

✅ Endpoint Devices

✅ Firewalls

✅ Cloud Platforms

### Purpose

Generate security telemetry.

---

## 📡 Data Connectors

Data Connectors securely ingest telemetry into Sentinel.

Examples:

✅ Entra ID Connector

✅ Defender XDR Connector

✅ Azure Activity Connector

✅ Office 365 Connector

✅ CEF Connector

✅ Syslog Connector

### Why Important?

Without connectors:

```text
No Data
↓
No Visibility
↓
No Detection
```

---

## 📊 Log Analytics Workspace

The centralized repository for collected logs.

Functions:

✅ Store Security Events

✅ Enable KQL Queries

✅ Support Analytics

✅ Enable Threat Hunting

✅ Provide Investigation Data

---

## 🛡 Microsoft Sentinel

Uses ingested data to provide:

✅ Threat Detection

✅ Hunting

✅ Investigation

✅ Correlation

✅ Automation

---

## 🚨 Analytics Rules

Analytics Rules continuously evaluate telemetry.

Purpose:

Identify:

- Threats
- Anomalous Behavior
- Credential Abuse
- Attack Techniques

---

## 📂 Incidents

Correlated alerts become incidents.

Benefits:

✅ Better Visibility

✅ Contextual Analysis

✅ Faster Investigations

---

## 🔍 Threat Hunting

Analysts can proactively search collected logs.

Examples:

✅ Suspicious Logins

✅ Privilege Escalation

✅ Data Exfiltration

✅ Malicious Scripts

---

# 🎨 Data Collection Journey

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🌍 Security Sources"]

--> B["📡 Data Connectors"]

--> C["📥 Log Ingestion"]

--> D["📊 Workspace Storage"]

--> E["🛡 Sentinel Analytics"]

--> F["🚨 Detection"]

--> G["📂 Investigation"]
```

---

# 🎯 Lab Name

Data Connectors & Log Collection

---

# 🚀 Objective

This lab demonstrates how to connect Microsoft Sentinel to various Microsoft security platforms and validate successful log ingestion.

After completing this lab, you will be able to:

✅ Configure Data Connectors

✅ Connect Microsoft Entra ID

✅ Connect Azure Activity Logs

✅ Connect Microsoft Defender XDR

✅ Validate Data Ingestion

✅ Understand Log Flow Architecture

✅ Verify Connector Health

---

# 💼 Business Requirement

Organizations need:

✅ Comprehensive Visibility

✅ Threat Detection Data

✅ Compliance Logging

✅ User Activity Monitoring

✅ Endpoint Monitoring

✅ Cloud Resource Monitoring

Centralized logging is the prerequisite for all subsequent security operations.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Deployment

- Lab 01 Completed

## Identity Requirements

- Microsoft Entra ID Tenant

## Required Permissions

- Global Administrator
- Security Administrator
- Sentinel Contributor

---

# 🚀 Implementation Steps

---

# Step 1 – Open Microsoft Sentinel

Navigate:

```text
https://portal.azure.com
```

Open:

```text
Microsoft Sentinel
```

Select:

```text
Sentinel Workspace
```

Expected Result:

Sentinel Dashboard Opens.

---

# Step 2 – Open Data Connectors

Navigate:

```text
Microsoft Sentinel
↓
Content Management
↓
Data Connectors
```

Expected Result:

Connector Catalog Appears.

---

# Step 3 – Connect Microsoft Entra ID Logs

Search:

```text
Microsoft Entra ID
```

Open Connector.

Enable:

✅ Audit Logs

✅ Sign-In Logs

✅ Non-Interactive Sign-In Logs

✅ Service Principal Logs

Save Configuration.

Expected Result:

Connector Status = Connected

---

# Step 4 – Connect Azure Activity Logs

Search:

```text
Azure Activity
```

Open Connector.

Click:

```text
Open Connector Page
```

Launch:

```text
Azure Policy Assignment Wizard
```

Complete Deployment.

Expected Result:

Azure Activity Logs begin ingestion.

---

# Step 5 – Connect Microsoft Defender XDR

Search:

```text
Microsoft Defender XDR
```

Open Connector.

Enable:

✅ Incidents

✅ Alerts

✅ Security Signals

Save Configuration.

Expected Result:

Defender telemetry begins synchronization.

---

# Step 6 – Verify Connector Status

Navigate:

```text
Data Connectors
```

Review:

✅ Health Status

✅ Last Data Received

✅ Connection State

Expected Result:

All connectors show healthy status.

---

# Step 7 – Validate Log Collection

Open:

```text
Logs
```

Run:

```kql
SigninLogs
| take 10
```

Expected Result:

Entra Sign-In Events Displayed.

---

# Step 8 – Validate Azure Activity Logs

Run:

```kql
AzureActivity
| take 10
```

Expected Result:

Azure Administrative Events Displayed.

---

# Step 9 – Validate Security Alerts

Run:

```kql
SecurityAlert
| take 10
```

Expected Result:

Security Alerts Displayed.

---

# 🎨 Log Collection Flow

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["👤 User Activity"]

--> B["📡 Data Connector"]

--> C["📊 Log Analytics"]

--> D["🛡 Sentinel"]

--> E["🚨 Analytics"]

--> F["📂 Incident"]
```

---

# ✅ Validation

---

## Validation 1

Entra ID Connector Connected

Expected:

```text
PASS
```

---

## Validation 2

Azure Activity Connector Connected

Expected:

```text
PASS
```

---

## Validation 3

Defender Connector Connected

Expected:

```text
PASS
```

---

## Validation 4

Data Visible In Logs

Expected:

```text
PASS
```

---

## Validation 5

Connector Health Healthy

Expected:

```text
PASS
```

---

# 📊 Useful Validation Queries

## Entra Sign-In Logs

```kql
SigninLogs
| summarize Count=count()
```

---

## Azure Activity Logs

```kql
AzureActivity
| summarize Count=count()
```

---

## Security Alerts

```kql
SecurityAlert
| summarize Count=count()
```

---

## Available Tables

```kql
search *
| summarize count() by $table
```

---

# 🛠 Troubleshooting

---

## Issue

Connector Status Not Connected

**Possible Cause**

Insufficient Permissions

**Resolution**

Verify Global Administrator Rights

---

## Issue

No Data Appears

**Possible Cause**

Telemetry Not Yet Generated

**Resolution**

Generate Activity and Wait For Ingestion

---

## Issue

Missing Tables

**Possible Cause**

Connector Misconfiguration

**Resolution**

Review Connector Setup

---

## Issue

Defender Alerts Missing

**Possible Cause**

Defender XDR Not Connected

**Resolution**

Reconnect Defender Connector

---

# 📸 Screenshots

```text
Lab02-01-ConnectorCatalog.png
Lab02-02-EntraConnector.png
Lab02-03-AzureActivityConnector.png
Lab02-04-DefenderConnector.png
Lab02-05-ConnectorHealth.png
Lab02-06-ValidationQueries.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Data Collection is the foundation of Sentinel

✅ Connectors provide secure telemetry ingestion

✅ Entra ID delivers critical identity visibility

✅ Defender XDR enriches threat detection

✅ Log Analytics stores and indexes telemetry

✅ Data quality directly impacts detection quality

✅ Visibility drives investigation success

---

# 📚 Microsoft Learn References

Microsoft Sentinel relies on data connectors to ingest telemetry from Microsoft and third-party sources, enabling analytics, detection, and investigation workflows.

- https://learn.microsoft.com/azure/sentinel/data-connectors-reference
- https://learn.microsoft.com/azure/sentinel/connect-azure-activity
- https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory
- https://learn.microsoft.com/azure/sentinel/connect-microsoft-defender-xdr
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Entra ID Connector Connected
- [ ] Azure Activity Connector Connected
- [ ] Defender XDR Connected
- [ ] Data Ingestion Verified
- [ ] Validation Queries Executed
- [ ] Connector Health Verified
- [ ] Screenshots Captured
- [ ] Documentation Updated
- [ ] Lessons Learned Recorded

---

# 🚀 Next Lab

## Lab 03 – Analytics Rules & Threat Detection Engineering

Topics:

✅ Scheduled Analytics Rules

✅ Near Real-Time Rules

✅ Entity Mapping

✅ Alert Enrichment

✅ Incident Creation

✅ MITRE ATT&CK Mapping

✅ Custom Detections

✅ Detection Engineering
