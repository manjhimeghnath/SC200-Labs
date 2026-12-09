# 🛡️ Microsoft SC-200 & AI-Driven SOC Lab Series

> **Hands-On Security Operations, Threat Hunting, SOAR & Agentic SecOps Blueprints**
>
> Aligned with **Microsoft Exam SC-200 (Security Operations Analyst)** & **Enterprise AI-Driven SOC Architecture**

![Microsoft Security Operations & AI-Driven SOC Architecture](https://images.unsplash.com/photo-1558494949-ef010cbdcc31?auto=format&fit=crop&w=1400&q=80)

## 📌 Project Overview

This repository provides a structured, hands-on curriculum for mastering **Microsoft Sentinel**, **Microsoft Defender XDR**, **Microsoft Purview**, **Kusto Query Language (KQL)**, **Azure Logic Apps SOAR**, **Microsoft Security Copilot**, and **Legacy-to-AI SOC Transformation**. Each guide is designed for practical execution in a lab or consulting environment with architecture diagrams, step-by-step workflows, KQL queries, best practices, and screenshot placeholders.

---

## 📚 Lab & Guidebook Index

| Module | File | Focus Area & Key Topics | 
| ----- | ----- | ----- | 
| **Week 1 Lab** | `sc200_week1_sentinel_ingestion_lab.md` | Sentinel workspace setup, RBAC, Analytics vs. Data Lake tiers, AMA & DCRs (Windows, Syslog/CEF), Azure Policy, custom `_CL` tables, Threat Intelligence | 
| **Week 2 Lab** | `sc200_week2_detections_soar_lab.md` | Scheduled & NRT analytics rules, MITRE ATT&CK, SOC Optimization, MDE Device Groups & remediation levels, Automatic Attack Disruption, Logic Apps playbooks | 
| **Week 3 Lab** | `sc200_week3_xdr_endpoint_ir_lab.md` | Unified portal case management, multi-stage incident triage, MDE device isolation, Device Timelines, Live Response, Investigation Packages, disruption recovery | 
| **Week 4 Lab** | `sc200_week4_m365_purview_copilot_lab.md` | Purview Audit (inbox rules & OAuth consent), eDiscovery Content Search, `MicrosoftGraphActivityLogs`, incident remediation, Security Copilot & Agentic AI | 
| **Week 5 Lab** | `sc200_week5_threat_hunting_graph_lab.md` | Advanced KQL (`join`, `leftanti`, `arg_max`, `make_set`), Threat Analytics, Hunting Graphs, Sentinel Graph, Data Lake KQL Jobs, Summary Rules, Notebooks & MCP Server | 
| **Week 6 Lab** | `sc200_week6_exam_readiness_kql_drills.md` | 10-scenario KQL practice drills, core table schema cheat sheet, Case Study decision matrix, exam trap checklist, timed assessment prep & teardown | 
| **Evangelist Lab** | `sc200_evangelist_soc_maturity_consulting_lab.md` | Enterprise SOC operational maturity assessment (Levels 1–5), cost/noise/MTTT/MTTC KQL diagnostics, 25-point checklist & executive report template | 
| **Transformation Guide** | `sc200_legacy_to_ai_soc_transformation_guidebook.md` | Migrating from a Legacy SOC to an AI-Driven SOC with ASIM normalization, third-party ITSM/NGFW/ChatOps SOAR, Security Copilot, MCP Server & cutover waves | 

---

## 🏗️ High-Level Platform Flow

```
flowchart LR
    Sources["XDR, Sentinel, Purview,<br/>Graph & 3rd-Party Logs"] --> Ingest["AMA / DCR / CCF &<br/>Analytics + Data Lake Tiers"]
    Ingest --> Detect["Scheduled / NRT Rules,<br/>ASIM, KQL & Threat Intel"]
    Detect --> Respond["Attack Disruption, Logic Apps,<br/>Security Copilot & MCP"]
    Respond --> Govern["MITRE ATT&CK, KPIs &<br/>SOC Maturity Roadmap"]
```

---

## 🚀 Quick Start

1. **Start at Week 1 (`sc200_week1_sentinel_ingestion_lab.md`)** to provision your Log Analytics workspace, onboard Microsoft Sentinel, and configure AMA ingestion pipelines.
2. **Progress through Weeks 2–5** to build detections, SOAR playbooks, endpoint/M365 incident response skills, and KQL/Graph/Data Lake hunting workflows.
3. **Use Week 6 & the Transformation Guides** for SC-200 exam drills, customer maturity assessments, and Legacy-to-AI SOC modernization blueprints.
4. **Clean up lab resources** after testing using each guide's teardown checklist to control Azure consumption costs.
