# 🚀 Lab 19 – Microsoft Sentinel Identity Attack Detection & Credential Theft Operations
## 🔐 Detecting Modern Identity-Based Attacks Across The Entire Authentication Lifecycle

> *"Modern attackers no longer break into networks. They log in using stolen identities, abused trust relationships, compromised sessions, and legitimate authentication mechanisms."*

---

# 📋 Executive Summary

This lab focuses on Identity Attack Detection and Credential Theft Operations using Microsoft Sentinel, Microsoft Entra ID, Microsoft Defender XDR, UEBA, and Threat Intelligence.

You will learn how to detect password spraying, credential stuffing, password guessing, MFA fatigue attacks, session hijacking, OAuth abuse, service principal abuse, impossible travel scenarios, and advanced credential compromise techniques through Sentinel detection engineering and investigation workflows.

### 🎯 Business Outcomes

✅ Credential Theft Detection

✅ Identity Attack Visibility

✅ Improved User Risk Detection

✅ Faster Account Compromise Identification

✅ Reduced Identity-Based Risk

✅ Enhanced Zero Trust Operations

---

# 🎨 Microsoft Sentinel Identity Security Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Identity Purple | #5C2D91 | Identity Protection |
| 🟢 Trust Green | #107C10 | Verified Identity |
| 🟠 Risk Orange | #FFB900 | Suspicious Activity |
| 🔴 Identity Threat Red | #D13438 | Credential Attacks |
| 🌊 Identity Analytics Cyan | #06B6D4 | User Risk Analytics |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Identity Workspace | #1E293B | Identity Security Operations |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║      MICROSOFT SENTINEL IDENTITY ATTACK DETECTION OPERATIONS     ║
║                                                                    ║
║      Authenticate → Analyze → Detect → Investigate → Respond     ║
║                                                                    ║
║         Protecting The Modern Identity Attack Surface            ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Identity Security Operations

Modern attackers prefer:

✅ Stealing Credentials

✅ Hijacking Sessions

✅ Abusing Tokens

✅ Exploiting MFA Weaknesses

✅ Misusing Cloud Identities

Because identity attacks often appear legitimate.

The attacker doesn't need malware when they already have:

```text
Valid User Accounts
Valid Tokens
Valid Sessions
```

Think of Identity Security Operations as:

```text
Protecting Human Identity
The New Enterprise Perimeter
```

---

# 🌍 Real World Business Scenario

An attacker obtains credentials through phishing.

The attacker then:

✅ Performs Successful Login

✅ Registers MFA Device

✅ Creates OAuth Consent

✅ Accesses Sensitive Applications

✅ Creates Service Principals

✅ Maintains Persistence

No malware exists.

No endpoint alert exists.

The only evidence exists inside:

```text
Authentication Logs
Identity Activity
Behavior Analytics
```

Microsoft Sentinel helps identify these attacks.

---

# 🏗 Identity Attack Detection Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["👤 User Identities"]

--> B["🔐 Authentication Events"]

--> C["🧠 Identity Analytics"]

--> D["⚖ Risk Evaluation"]

--> E["🚨 Threat Detection"]

--> F["📂 Investigation"]

--> G["🛡 Response Actions"]
```

---

# 📖 Understanding The Architecture

---

## 👤 User Identities

Identity sources include:

✅ Microsoft Entra ID

✅ Hybrid Active Directory

✅ Service Principals

✅ Managed Identities

Purpose:

Provide authentication context.

---

## 🔐 Authentication Events

Authentication telemetry includes:

✅ Successful Logins

✅ Failed Logins

✅ MFA Activity

✅ OAuth Activity

✅ Conditional Access Events

Purpose:

Build attack visibility.

---

## 🧠 Identity Analytics

Behavior models identify:

✅ Unusual Access

✅ Login Anomalies

✅ Authentication Abuse

✅ Session Risk

Purpose:

Detect compromised identities.

---

## ⚖ Risk Evaluation

Risk calculations include:

✅ Location Risk

✅ Device Risk

✅ User Risk

✅ Session Risk

Purpose:

Prioritize investigations.

---

## 🚨 Threat Detection

Sentinel identifies:

✅ Password Spraying

✅ MFA Fatigue

✅ Credential Abuse

✅ OAuth Misuse

✅ Identity Persistence

Purpose:

Generate detections.

---

## 📂 Investigation

Security analysts investigate:

✅ Users

✅ Devices

✅ Sessions

✅ Tokens

✅ Applications

Purpose:

Determine compromise scope.

---

## 🛡 Response Actions

Response actions may include:

✅ Disable Accounts

✅ Block Sign-In

✅ Revoke Sessions

✅ Password Reset

✅ Remove OAuth Consent

Purpose:

Contain identity threats.

---

# 🎨 Identity Attack Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🎣 Credential Theft"]

--> B["🔑 Authentication"]

--> C["🎭 Identity Abuse"]

--> D["⚖ Risk Detection"]

--> E["🚨 Alert"]

--> F["📂 Investigation"]

--> G["🛡 Containment"]
```

---

# 🎯 ATT&CK Coverage

This lab focuses on:

✅ Initial Access

✅ Credential Access

✅ Privilege Escalation

✅ Persistence

✅ Defense Evasion

---

# 🎯 Lab Name

Microsoft Sentinel Identity Attack Detection & Credential Theft Operations

---

# 🚀 Objective

This lab demonstrates advanced identity attack detection and investigation techniques using Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Detect Password Spraying

✅ Detect Credential Stuffing

✅ Investigate Password Guessing Attacks

✅ Identify MFA Fatigue Attacks

✅ Detect OAuth Abuse

✅ Detect Session Hijacking

✅ Investigate Service Principal Abuse

✅ Analyze Identity Threats

---

# 💼 Business Requirement

Organizations require:

✅ Identity Protection

✅ Credential Theft Detection

✅ Cloud Identity Monitoring

✅ Account Compromise Detection

✅ Authentication Analytics

✅ Zero Trust Visibility

Identity monitoring provides these capabilities.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 through Lab 18 Completed

---

## Data Requirements

✅ Entra ID Sign-In Logs

✅ Audit Logs

✅ Defender XDR

✅ UEBA

✅ Conditional Access

✅ Identity Protection

---

## Required Permissions

- Security Administrator

- Sentinel Contributor

- Identity Administrator

- Security Reader

---

# 🚀 Implementation Steps

---

# Step 1 – Review Entra Sign-In Logs

Navigate:

```text
Microsoft Sentinel
↓
Logs
```

Query:

```kql
SigninLogs
| take 100
```

Expected Result:

Authentication Events Visible.

---

# Step 2 – Detect Password Spray Activity

Query:

```kql
SigninLogs
| where ResultType != 0
| summarize Failures=count()
by IPAddress
| where Failures > 20
```

Expected Result:

Mass Authentication Failures Identified.

---

# Step 3 – Investigate Credential Stuffing

Review:

✅ Failed Logins

✅ Multiple Accounts

✅ Common Source IP

Expected Result:

Credential Stuffing Activity Identified.

---

# Step 4 – Review Password Guessing Activity

Identify:

✅ Repeated Attempts

✅ Individual Target Users

✅ Login Failures

Expected Result:

Password Guessing Pattern Found.

---

# Step 5 – Review Impossible Travel

Review:

```text
User Risk Events
```

Expected Result:

Impossible Travel Events Available.

---

# Step 6 – Investigate MFA Fatigue

Review:

✅ Repeated MFA Requests

✅ Authentication Prompts

✅ User Approvals

Expected Result:

MFA Abuse Identified.

---

# Step 7 – Review OAuth Activity

Query:

```kql
AuditLogs
| where OperationName contains "Consent"
```

Expected Result:

OAuth Consent Events Visible.

---

# Step 8 – Investigate Service Principal Activity

Review:

✅ New Service Principals

✅ Credential Changes

✅ Application Permissions

Expected Result:

Service Principal Abuse Visibility Available.

---

# Step 9 – Investigate Session Hijacking Indicators

Review:

✅ Session Activity

✅ Risky Sign-Ins

✅ Device Changes

Expected Result:

Session Risk Evaluated.

---

# Step 10 – Review Privileged Activities

Analyze:

✅ Role Assignments

✅ Privileged Sign-Ins

✅ Administrative Actions

Expected Result:

Privilege Escalation Activity Visible.

---

# Step 11 – Review Persistence Mechanisms

Analyze:

✅ Service Principals

✅ OAuth Grants

✅ Authentication Methods

Expected Result:

Identity Persistence Indicators Available.

---

# 🧪 Hands-On Exercise – Identity Compromise Investigation

## Objective

Investigate a simulated identity compromise scenario.

---

### Exercise Scenario

User Activities:

✅ Multiple Login Failures

✅ Successful Login

✅ MFA Registration

✅ OAuth Consent

✅ Elevated Access

Tasks:

✅ Investigate Authentication Events

✅ Review User Timeline

✅ Analyze Risk Signals

✅ Review Identity Changes

✅ Create Incident

✅ Execute Response

Expected Result:

Compromised Identity Successfully Investigated.

---

# 🎨 Identity Attack Correlation Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🎣 Credential Theft"]

--> B["🔑 Login Activity"]

--> C["📱 MFA Changes"]

--> D["🔓 OAuth Access"]

--> E["⚡ Privilege Abuse"]

--> F["🚨 Detection"]

--> G["📂 Investigation"]
```

---

# 🎨 Identity Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Identity Attack Investigation Lifecycle

section Authentication

Failed Logins : 5: Sentinel

Successful Login : 5: Sentinel

section Compromise

Risk Detected : 5: Sentinel

Privilege Abuse : 5: Sentinel

section Investigation

Analyze User : 5: Analyst

Review Timeline : 5: Analyst

section Response

Contain Identity : 5: SOC

Close Incident : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Password Spray Detection Created

Expected:

```text
PASS
```

---

## Validation 2

OAuth Events Identified

Expected:

```text
PASS
```

---

## Validation 3

Identity Risk Reviewed

Expected:

```text
PASS
```

---

## Validation 4

Detection Triggered

Expected:

```text
PASS
```

---

## Validation 5

Identity Investigation Completed

Expected:

```text
PASS
```

---

# 📊 Useful Identity Detection Queries

## Failed Sign-Ins

```kql
SigninLogs
| where ResultType != 0
```

---

## Risky Users

```kql
RiskyUsers
```

---

## OAuth Consents

```kql
AuditLogs
| where OperationName contains "Consent"
```

---

## Privileged Role Assignments

```kql
AuditLogs
| where OperationName contains "Add member to role"
```

---

# 🛠 Troubleshooting

---

## Issue

No Authentication Events

**Possible Cause**

Sign-In Logs Not Enabled

**Resolution**

Review Entra Configuration

---

## Issue

Identity Risk Missing

**Possible Cause**

Identity Protection Not Enabled

**Resolution**

Review Licensing & Integration

---

## Issue

OAuth Events Not Visible

**Possible Cause**

Audit Collection Disabled

**Resolution**

Verify Audit Logging

---

## Issue

MFA Events Missing

**Possible Cause**

Authentication Logs Incomplete

**Resolution**

Validate Data Sources

---

# 📸 Screenshots

```text
Lab19-01-SignInLogs.png
Lab19-02-PasswordSpray.png
Lab19-03-OAuthActivity.png
Lab19-04-IdentityRisk.png
Lab19-05-IncidentInvestigation.png
Lab19-06-ResponseActions.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Identity is the new security perimeter

✅ Credential attacks often precede larger compromises

✅ MFA can be abused through fatigue attacks

✅ OAuth permissions introduce persistence risks

✅ Service Principals must be monitored continuously

✅ Identity analytics improve detection quality

✅ Risk-based detection improves SOC efficiency

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/
- https://learn.microsoft.com/azure/active-directory/identity-protection/
- https://learn.microsoft.com/entra/identity/
- https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics
- https://learn.microsoft.com/azure/sentinel/investigate-incidents

---

# ✅ Lab Completion Checklist

- [ ] Sign-In Logs Reviewed
- [ ] Password Spray Detected
- [ ] Credential Stuffing Investigated
- [ ] MFA Fatigue Scenario Reviewed
- [ ] OAuth Activity Investigated
- [ ] Service Principal Activity Reviewed
- [ ] Hands-On Exercise Completed
- [ ] Validation Completed
- [ ] Screenshots Captured
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 20 – Microsoft Sentinel Lateral Movement & Ransomware Attack Investigation

Topics:

✅ Lateral Movement Detection

✅ Remote Service Abuse

✅ Administrative Tool Abuse

✅ Ransomware Attack Chains

✅ Attack Timeline Analysis

✅ Privilege Escalation Detection

✅ Collection Activities

✅ Impact Investigation
