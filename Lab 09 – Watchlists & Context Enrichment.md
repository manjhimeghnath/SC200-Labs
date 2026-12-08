# 🚀 Lab 09 – Watchlists & Context Enrichment
## 📋 Enhancing Security Investigations Through Contextual Intelligence

> *"Security alerts become significantly more valuable when enriched with business context, approved assets, VIP users, and organizational knowledge."*

---

# 📋 Executive Summary

This lab focuses on Microsoft Sentinel Watchlists and how they enhance threat detection, investigations, threat hunting, and incident response by providing contextual information.

You will learn how to create and manage Watchlists, enrich detections using organizational data, correlate business information with security events, and improve analyst efficiency through contextual intelligence.

### 🎯 Business Outcomes

✅ Enhanced Security Context

✅ Faster Investigations

✅ Reduced False Positives

✅ Improved Threat Hunting

✅ Better Detection Accuracy

✅ Increased SOC Efficiency

---

# 🎨 Microsoft Sentinel Watchlist Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Context Purple | #5C2D91 | Context Enrichment |
| 🟢 Trust Green | #107C10 | Verified Data |
| 🟠 Intelligence Orange | #FFB900 | Business Context |
| 🔴 Threat Red | #D13438 | Security Correlation |
| 🌊 Watchlist Cyan | #06B6D4 | Data Enrichment |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Watchlist Workspace | #1E293B | Investigation Enhancements |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║         MICROSOFT SENTINEL WATCHLISTS & ENRICHMENT              ║
║                                                                    ║
║      Store → Enrich → Correlate → Investigate → Respond          ║
║                                                                    ║
║         Adding Business Context To Security Operations           ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Watchlists

Security data alone often lacks context.

A security alert may identify:

✅ User Account

✅ IP Address

✅ Device Name

✅ Application

But it may not tell analysts:

✅ Is this a VIP User?

✅ Is this an Approved Application?

✅ Is this a Critical Asset?

✅ Is this a Known Threat Indicator?

Watchlists solve this challenge.

Think of Watchlists as:

```text
Business Intelligence
For Security Operations
```

---

# 🌍 Real World Business Scenario

A security alert indicates:

```text
User:
john.smith@contoso.com

Device:
LAPTOP-001
```

Without context:

```text
Unknown Risk Level
```

With Watchlists:

```text
CEO User
Tier-0 Device
Critical Asset
```

The incident priority changes immediately.

---

# 🏗 Watchlist Enrichment Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📋 Watchlists"]

--> B["🛡 Microsoft Sentinel"]

--> C["⚖ Correlation Engine"]

--> D["📥 Security Events"]

--> E["🧠 Context Enrichment"]

--> F["🚨 Alert"]

--> G["📂 Investigation"]
```

---

# 📖 Understanding The Architecture

---

## 📋 Watchlists

Watchlists are collections of structured data used to enrich investigations.

Examples:

✅ VIP Users

✅ Critical Assets

✅ Approved Applications

✅ Known Malicious Domains

✅ Authorized IP Addresses

Purpose:

Provide business context.

---

## 🛡 Microsoft Sentinel

Sentinel consumes watchlists and makes them available to:

✅ Analytics Rules

✅ Threat Hunting Queries

✅ Investigations

✅ Workbooks

Purpose:

Extend security visibility.

---

## ⚖ Correlation Engine

The correlation engine compares:

```text
Watchlist Data
VS
Operational Security Data
```

Purpose:

Identify relationships.

---

## 📥 Security Events

Events originate from:

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

✅ Network Security Devices

Purpose:

Provide operational telemetry.

---

## 🧠 Context Enrichment

Enrichment adds:

✅ Asset Criticality

✅ User Importance

✅ Risk Context

✅ Organizational Metadata

Purpose:

Improve decision making.

---

## 🚨 Security Alert

Watchlist-enriched alerts provide:

✅ Business Context

✅ Risk Prioritization

✅ Improved Investigations

Purpose:

Improve security operations.

---

## 📂 Investigation

Analysts can immediately understand:

✅ Business Impact

✅ Asset Criticality

✅ User Sensitivity

✅ Organizational Risk

Purpose:

Accelerate response.

---

# 🎨 Watchlist Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["📋 Create Watchlist"]

--> B["📥 Import Data"]

--> C["🛡 Sentinel Integration"]

--> D["⚖ Correlation"]

--> E["🧠 Enrichment"]

--> F["🚨 Detection"]

--> G["📂 Investigation"]
```

---

# 🎯 Lab Name

Watchlists & Context Enrichment

---

# 🚀 Objective

This lab demonstrates how to create and use Watchlists within Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Create Watchlists

✅ Import Context Data

✅ Build VIP User Lists

✅ Create Asset Inventories

✅ Enrich Security Events

✅ Enhance Investigations

✅ Improve Threat Hunting

✅ Correlate Business Data

---

# 💼 Business Requirement

Organizations require:

✅ Better Alert Context

✅ Asset Prioritization

✅ Executive User Visibility

✅ Threat Correlation

✅ Faster Investigations

✅ Reduced Noise

Watchlists provide these capabilities.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 Completed
- Lab 02 Completed
- Lab 03 Completed
- Lab 04 Completed
- Lab 05 Completed
- Lab 06 Completed
- Lab 07 Completed
- Lab 08 Completed

---

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

---

## Required Permissions

- Sentinel Contributor
- Security Administrator
- Security Reader

---

# 🚀 Implementation Steps

---

# Step 1 – Open Watchlists

Navigate:

```text
Microsoft Sentinel
↓
Configuration
↓
Watchlists
```

Expected Result:

Watchlist Workspace Opens.

---

# Step 2 – Create New Watchlist

Click:

```text
+ New
```

Configure:

```text
Name:
VIP-Users

Alias:
vipusers
```

Expected Result:

Watchlist Wizard Opens.

---

# Step 3 – Prepare Source Data

Create CSV:

```csv
UserPrincipalName,Role,Priority
ceo@contoso.com,CEO,Critical
ciso@contoso.com,CISO,High
```

Expected Result:

CSV Ready For Import.

---

# Step 4 – Upload Watchlist

Select:

```text
Upload CSV
```

Import:

```text
VIP-Users.csv
```

Expected Result:

Watchlist Created.

---

# Step 5 – Review Imported Data

Verify:

✅ Users

✅ Roles

✅ Asset Details

✅ Metadata

Expected Result:

Records Successfully Imported.

---

# Step 6 – Query Watchlist

Navigate:

```text
Logs
```

Execute:

```kql
_GetWatchlist('vipusers')
```

Expected Result:

Watchlist Data Returned.

---

# Step 7 – Join Watchlist With Sign-In Data

Execute:

```kql
SigninLogs
| join kind=inner (
_GetWatchlist('vipusers')
) on $left.UserPrincipalName == $right.UserPrincipalName
```

Expected Result:

VIP User Activity Displayed.

---

# Step 8 – Create Detection Logic

Use:

```text
VIP User Sign-In Monitoring
```

Expected Result:

Enhanced Detection Coverage.

---

# Step 9 – Investigate Results

Review:

✅ User

✅ Role

✅ Priority

✅ Activity

Expected Result:

Context-Enriched Security View.

---

# 🧪 Hands-On Exercise – VIP User Monitoring

## Objective

Create a VIP User Watchlist and correlate sign-in activity.

---

### Exercise Scenario

Monitor:

```text
CEO
CISO
Finance Director
```

Tasks:

✅ Create Watchlist

✅ Upload VIP Users

✅ Execute Correlation Query

✅ Review Results

✅ Investigate Activity

Expected Result:

VIP User Activity Successfully Enriched.

---

# 🎨 Watchlist Correlation Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["📋 VIP Watchlist"]

--> B["⚖ Correlation"]

--> C["👤 Sign-In Logs"]

--> D["🧠 Enriched Results"]

--> E["🚨 Investigation"]
```

---

# 🎨 Context Enrichment Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Watchlist Enrichment Lifecycle

section Preparation

Create Watchlist : 5: Analyst

Import CSV : 5: Analyst

section Correlation

Join Watchlist : 5: Sentinel

Enrich Events : 5: Sentinel

section Investigation

Review Results : 5: Analyst

Analyze Context : 5: Analyst

section Security

Prioritize Threats : 5: SOC

Respond Faster : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Watchlist Created

Expected:

```text
PASS
```

---

## Validation 2

CSV Imported

Expected:

```text
PASS
```

---

## Validation 3

Watchlist Query Works

Expected:

```text
PASS
```

---

## Validation 4

Correlation Successful

Expected:

```text
PASS
```

---

## Validation 5

Enrichment Visible

Expected:

```text
PASS
```

---

# 📊 Useful Watchlist Queries

## View Watchlist

```kql
_GetWatchlist('vipusers')
```

---

## Count Records

```kql
_GetWatchlist('vipusers')
| summarize count()
```

---

## Join With Sign-In Logs

```kql
SigninLogs
| join kind=inner (
_GetWatchlist('vipusers')
) on $left.UserPrincipalName == $right.UserPrincipalName
```

---

## View High Priority Users

```kql
_GetWatchlist('vipusers')
| where Priority == "Critical"
```

---

# 🛠 Troubleshooting

---

## Issue

Watchlist Not Visible

**Possible Cause**

Upload Failure

**Resolution**

Recreate Watchlist

---

## Issue

No Results Returned

**Possible Cause**

Incorrect Alias Name

**Resolution**

Verify Watchlist Alias

---

## Issue

Join Query Fails

**Possible Cause**

Column Names Do Not Match

**Resolution**

Review Schema Mapping

---

## Issue

CSV Upload Error

**Possible Cause**

Invalid Format

**Resolution**

Use Proper CSV Structure

---

# 📸 Screenshots

```text
Lab09-01-WatchlistWorkspace.png
Lab09-02-NewWatchlist.png
Lab09-03-CSVUpload.png
Lab09-04-WatchlistData.png
Lab09-05-KQLCorrelation.png
Lab09-06-EnrichedInvestigation.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Watchlists provide business context

✅ Watchlists improve investigations

✅ KQL can correlate watchlists with telemetry

✅ VIP users can be monitored effectively

✅ Asset inventories improve security visibility

✅ Context enrichment reduces false positives

✅ Better context improves SOC decision making

---

# 📚 Microsoft Learn References

Microsoft Sentinel Watchlists provide contextual enrichment for analytics, hunting, investigation, and reporting scenarios. Watchlists are commonly used for VIP users, assets, threat indicators, and business-specific intelligence.

- https://learn.microsoft.com/azure/sentinel/watchlists
- https://learn.microsoft.com/azure/sentinel/search-watchlists
- https://learn.microsoft.com/azure/sentinel/tutorial-use-watchlists
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Watchlist Workspace Opened
- [ ] Watchlist Created
- [ ] CSV Imported
- [ ] Data Verified
- [ ] Correlation Query Executed
- [ ] Hands-On Exercise Completed
- [ ] Validation Completed
- [ ] Screenshots Captured
- [ ] Lessons Learned Recorded
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 10 – Workbooks & Security Dashboards

Topics:

✅ Workbook Fundamentals

✅ Dashboard Creation

✅ Security Visualization

✅ KQL Visualizations

✅ Incident Reporting

✅ Executive Dashboards

✅ Analyst Dashboards

✅ Operational Metrics
