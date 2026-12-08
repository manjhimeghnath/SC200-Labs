# 🚀 Lab 10 – Workbooks & Security Dashboards
## 📊 Transforming Security Data Into Actionable Visual Intelligence

> *"Security data becomes truly valuable when it can be visualized, understood, and communicated effectively to analysts, managers, and executives."*

---

# 📋 Executive Summary

This lab focuses on Microsoft Sentinel Workbooks and Security Dashboards.

You will learn how to create interactive dashboards, visualize security telemetry, build executive reporting views, develop analyst workspaces, create visual security metrics, and transform complex datasets into meaningful operational intelligence.

### 🎯 Business Outcomes

✅ Enhanced Security Visibility

✅ Executive Security Reporting

✅ Analyst Productivity Improvement

✅ Real-Time Operational Monitoring

✅ Visual Threat Intelligence

✅ Data-Driven Security Decisions

---

# 🎨 Microsoft Sentinel Dashboard Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Dashboard Purple | #5C2D91 | Visualization & Reporting |
| 🟢 Insight Green | #107C10 | Positive Security Metrics |
| 🟠 Analytics Orange | #FFB900 | Operational Monitoring |
| 🔴 Alert Red | #D13438 | Security Threats |
| 🌊 Visualization Cyan | #06B6D4 | Data Analytics |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Dashboard Workspace | #1E293B | Visualization Platform |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║          MICROSOFT SENTINEL SECURITY DASHBOARDS                 ║
║                                                                    ║
║       Collect → Visualize → Analyze → Report → Improve           ║
║                                                                    ║
║       Turning Security Data Into Operational Intelligence        ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Security Visualization

Modern organizations generate massive volumes of security telemetry.

Examples:

✅ Authentication Events

✅ Security Incidents

✅ Endpoint Alerts

✅ Threat Intelligence Matches

✅ Network Events

✅ Cloud Security Logs

Reviewing raw log data is inefficient.

Security Dashboards provide:

✅ Visibility

✅ Insights

✅ Trending

✅ Reporting

✅ Operational Awareness

Think of Workbooks as:

```text
The Visual Command Center
Of The Security Operations Center
```

---

# 🌍 Real World Business Scenario

A Chief Information Security Officer (CISO) wants answers to questions such as:

✅ How many incidents occurred this month?

✅ What are the most common attack types?

✅ Which users generate the most security alerts?

✅ How many threats were resolved?

✅ What is our response efficiency trend?

Without dashboards:

```text
Hours Of Manual Data Collection
```

With Workbooks:

```text
Real-Time Security Visibility
```

---

# 🏗 Workbook & Dashboard Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📥 Security Data"]

--> B["🛡 Microsoft Sentinel"]

--> C["💻 KQL Queries"]

--> D["📊 Workbook"]

--> E["📈 Dashboards"]

--> F["👨‍💻 Analysts"]

--> G["📋 Executives"]
```

---

# 📖 Understanding The Architecture

---

## 📥 Security Data

The foundation of all reporting.

Sources include:

✅ Microsoft Entra ID

✅ Microsoft Defender

✅ Microsoft 365

✅ Azure Activity

✅ Network Security Logs

Purpose:

Provide visualization data.

---

## 🛡 Microsoft Sentinel

Acts as the central analytics platform.

Provides:

✅ Data Storage

✅ Query Engine

✅ Security Context

✅ Operational Insights

Purpose:

Power dashboard analytics.

---

## 💻 KQL Queries

KQL retrieves and processes data.

Examples:

✅ Incident Statistics

✅ Alert Counts

✅ User Activity

✅ Threat Trends

Purpose:

Generate dashboard data.

---

## 📊 Workbook

A Workbook is an interactive dashboard component.

Capabilities:

✅ Charts

✅ Tables

✅ Metrics

✅ Maps

✅ Filters

✅ Drill-Down Views

Purpose:

Visualize security operations.

---

## 📈 Dashboards

Dashboards combine multiple Workbook components.

Examples:

✅ SOC Dashboard

✅ Executive Dashboard

✅ Threat Intelligence Dashboard

✅ Identity Security Dashboard

Purpose:

Provide operational awareness.

---

## 👨‍💻 Security Analysts

Use dashboards for:

✅ Monitoring

✅ Investigating

✅ Trend Analysis

✅ Performance Tracking

Purpose:

Enhance operational effectiveness.

---

## 📋 Executives

Use dashboards for:

✅ Risk Reporting

✅ Security Posture Reviews

✅ Compliance Monitoring

✅ Strategic Decisions

Purpose:

Support leadership visibility.

---

# 🎨 Dashboard Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["📥 Security Data"]

--> B["💻 KQL Query"]

--> C["📊 Workbook"]

--> D["📈 Dashboard"]

--> E["📋 Reporting"]

--> F["🎯 Decision Making"]
```

---

# 🎯 Lab Name

Workbooks & Security Dashboards

---

# 🚀 Objective

This lab demonstrates how to create Microsoft Sentinel Workbooks and Security Dashboards.

After completing this lab, you will be able to:

✅ Create Workbooks

✅ Build Security Dashboards

✅ Design Visual Reports

✅ Implement KQL Visualizations

✅ Monitor Security Metrics

✅ Create Executive Reports

✅ Analyze Operational Trends

✅ Improve Security Visibility

---

# 💼 Business Requirement

Organizations require:

✅ Security Visibility

✅ Executive Reporting

✅ Real-Time Monitoring

✅ Operational Metrics

✅ Threat Trending

✅ Compliance Dashboards

Workbooks enable these capabilities.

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
- Lab 09 Completed

---

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

✅ Security Incidents

---

## Required Permissions

- Sentinel Contributor
- Security Reader
- Workbook Contributor

---

# 🚀 Implementation Steps

---

# Step 1 – Open Workbooks

Navigate:

```text
Microsoft Sentinel
↓
Threat Management
↓
Workbooks
```

Expected Result:

Workbook Gallery Opens.

---

# Step 2 – Review Built-In Templates

Review Templates:

✅ Security Operations Efficiency

✅ Threat Intelligence

✅ Microsoft Entra ID

✅ Microsoft Defender

✅ Investigation Insights

Expected Result:

Templates Available.

---

# Step 3 – Create New Workbook

Select:

```text
New Workbook
```

Expected Result:

Workbook Designer Opens.

---

# Step 4 – Add Title Section

Configure:

```text
SOC Operational Dashboard
```

Purpose:

Provide dashboard branding.

Expected Result:

Title Created.

---

# Step 5 – Create Incident Metrics Visualization

KQL Query:

```kql
SecurityIncident
| summarize Count=count() by Severity
```

Visualization:

```text
Pie Chart
```

Expected Result:

Incident Distribution Displayed.

---

# Step 6 – Create Incident Trend Dashboard

KQL Query:

```kql
SecurityIncident
| summarize Count=count() by bin(CreatedTime,1d)
```

Visualization:

```text
Line Chart
```

Expected Result:

Incident Trend Displayed.

---

# Step 7 – Create Alert Dashboard

KQL Query:

```kql
SecurityAlert
| summarize Count=count() by AlertName
```

Visualization:

```text
Bar Chart
```

Expected Result:

Alert Summary Displayed.

---

# Step 8 – Create User Activity Dashboard

KQL Query:

```kql
SigninLogs
| summarize Count=count() by UserPrincipalName
```

Visualization:

```text
Table
```

Expected Result:

User Activity Displayed.

---

# Step 9 – Save Workbook

Save As:

```text
SOC Operational Dashboard
```

Expected Result:

Workbook Published.

---

# Step 10 – Review Dashboard

Verify:

✅ Charts

✅ Filters

✅ Tables

✅ Data Population

Expected Result:

Dashboard Fully Functional.

---

# 🧪 Hands-On Exercise – Executive Security Dashboard

## Objective

Create an executive-level dashboard displaying:

✅ Incident Statistics

✅ Security Severity Distribution

✅ User Activity

✅ Alert Trends

✅ Threat Intelligence Metrics

---

### Tasks

✅ Create New Workbook

✅ Add Pie Chart

✅ Add Line Chart

✅ Add Metrics Tile

✅ Save Dashboard

✅ Validate Data Sources

Expected Result:

Executive Security Dashboard Available.

---

# 🎨 Workbook Visualization Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["📥 Security Data"]

--> B["💻 KQL Query"]

--> C["📊 Workbook"]

--> D["📈 Visualization"]

--> E["📋 Dashboard"]

--> F["👨‍💻 SOC Team"]
```

---

# 🎨 Security Analytics Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Security Dashboard Lifecycle

section Collection

Data Collected : 5: Sentinel

section Analytics

Query Executed : 5: Workbook

Data Visualized : 5: Workbook

section Reporting

Dashboard Created : 5: Analyst

Metrics Published : 5: Analyst

section Monitoring

SOC Visibility : 5: SOC

Executive Awareness : 5: Management
```

---

# ✅ Validation

---

## Validation 1

Workbook Created

Expected:

```text
PASS
```

---

## Validation 2

KQL Visualizations Working

Expected:

```text
PASS
```

---

## Validation 3

Dashboard Published

Expected:

```text
PASS
```

---

## Validation 4

Charts Display Data

Expected:

```text
PASS
```

---

## Validation 5

Executive Dashboard Complete

Expected:

```text
PASS
```

---

# 📊 Useful Workbook Queries

## Incident Count By Severity

```kql
SecurityIncident
| summarize Count=count() by Severity
```

---

## Incident Trends

```kql
SecurityIncident
| summarize Count=count() by bin(CreatedTime,1d)
```

---

## Security Alerts

```kql
SecurityAlert
| summarize Count=count() by AlertName
```

---

## Top Active Users

```kql
SigninLogs
| summarize Count=count() by UserPrincipalName
```

---

# 🛠 Troubleshooting

---

## Issue

Workbook Not Loading

**Possible Cause**

Insufficient Permissions

**Resolution**

Review Workbook Access Rights

---

## Issue

Charts Empty

**Possible Cause**

No Data Available

**Resolution**

Verify Data Sources

---

## Issue

Query Errors

**Possible Cause**

Incorrect KQL Syntax

**Resolution**

Validate Query Logic

---

## Issue

Visualizations Missing

**Possible Cause**

Improper Configuration

**Resolution**

Review Visualization Settings

---

# 📸 Screenshots

```text
Lab10-01-WorkbookGallery.png
Lab10-02-NewWorkbook.png
Lab10-03-IncidentChart.png
Lab10-04-TrendChart.png
Lab10-05-ExecutiveDashboard.png
Lab10-06-SOCDashboard.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Workbooks improve security visibility

✅ Dashboards enable executive reporting

✅ KQL powers dynamic visualizations

✅ Security metrics support risk management

✅ Visual reporting improves decision making

✅ Dashboards provide operational awareness

✅ Security data becomes more actionable through visualization

---

# 📚 Microsoft Learn References

Microsoft Sentinel Workbooks provide customizable dashboards, data visualizations, operational monitoring, and executive reporting capabilities using KQL-powered data visualizations.

- https://learn.microsoft.com/azure/sentinel/monitor-your-data
- https://learn.microsoft.com/azure/azure-monitor/visualize/workbooks-overview
- https://learn.microsoft.com/azure/sentinel/
- https://learn.microsoft.com/training/modules/build-monitoring-workbooks/

---

# ✅ Lab Completion Checklist

- [ ] Workbook Gallery Reviewed
- [ ] Workbook Created
- [ ] Visualization Added
- [ ] Dashboard Published
- [ ] Hands-On Exercise Completed
- [ ] Queries Executed
- [ ] Validation Completed
- [ ] Screenshots Captured
- [ ] Lessons Learned Recorded
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 11 – User & Entity Behavior Analytics (UEBA)

Topics:

✅ UEBA Fundamentals

✅ Behavioral Analytics

✅ Risk-Based Investigations

✅ Insider Threat Detection

✅ User Risk Analysis

✅ Entity Analytics

✅ Investigation Prioritization

✅ Advanced Security Analytics
