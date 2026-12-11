# Microsoft SC-200 KQL Cheat Sheet
`[SC-200 | Kusto Query Language Reference | Joins, Dynamic Arrays, Time Windows & Core Tables]`

> A single-page GitHub KQL reference tailored for **Exam SC-200 (Microsoft Security Operations Analyst)** covering timestamp conventions, string/filtering performance rules, time-window functions, join flavors, dynamic array unpacking, core **Microsoft Defender XDR** vs. **Microsoft Sentinel** tables, and exam-ready detection/hunting patterns.

---

## Table of Contents

1. [Critical SC-200 Schema & Performance Rules](#critical-sc-200-schema--performance-rules)
2. [Core Filtering, Projection & Aggregation Operators](#core-filtering-projection--aggregation-operators)
3. [Time Windows & Date/Time Functions](#time-windows--datetime-functions)
4. [Join Flavors & Correlation Patterns](#join-flavors--correlation-patterns)
5. [Dynamic Arrays & JSON Parsing (`mv-expand`, `bag_unpack`)](#dynamic-arrays--json-parsing-mv-expand-bag_unpack)
6. [Core Microsoft Defender XDR Tables (`Timestamp`)](#core-microsoft-defender-xdr-tables-timestamp)
7. [Core Microsoft Sentinel Tables (`TimeGenerated`)](#core-microsoft-sentinel-tables-timegenerated)
8. [High-Yield SC-200 Query Recipes](#high-yield-sc-200-query-recipes)
9. [Reference Resources](#reference-resources)

---

## Critical SC-200 Schema & Performance Rules

| Rule / Trap | Microsoft Defender XDR (`Advanced hunting`) | Microsoft Sentinel (`Log Analytics`) |
|---|---|---|
| **Primary Timestamp Column** | `Timestamp` | `TimeGenerated` |
| **Token vs. Substring Search** | Prefer `has` / `has_any` (indexed term match) over `contains` | Prefer `has` / `has_any` (indexed term match) over `contains` |
| **Case Sensitivity** | `==` is case-sensitive; `=~`, `has`, `contains`, `in~` are case-insensitive | `==` is case-sensitive; `=~`, `has`, `contains`, `in~` are case-insensitive |
| **Custom Detection Requirements** | Must return `Timestamp` plus an entity identifier (`DeviceId`, `AccountObjectId`, `AccountSid`, `ReportId`, etc.) | Analytics rules map `Account`, `Host`, `IP`, `URL`, `FileHash` via Entity Mapping |
| **Query Order Best Practice** | Filter time and high-selectivity columns (`where`) **before** `join`, `extend`, or `summarize` | Filter time and high-selectivity columns (`where`) **before** `join`, `extend`, or `summarize` |

---

## Core Filtering, Projection & Aggregation Operators

```kusto
// 1. Filter early, project needed columns, compute new fields, and aggregate
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType != "0"
| where UserPrincipalName has_any ("admin", "svc") or IPAddress !startswith "10."
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType
| extend RiskTag = iff(AppDisplayName has "Azure", "ControlPlane", "StandardApp")
| summarize
    FailedAttempts = count(),
    DistinctApps   = dcount(AppDisplayName),
    AppList        = make_set(AppDisplayName, 10),
    FirstSeen      = min(TimeGenerated),
    LastSeen       = max(TimeGenerated)
  by UserPrincipalName, IPAddress, RiskTag
| where FailedAttempts >= 5
| order by FailedAttempts desc
```

### Quick Operator Reference

| Operator | Purpose | Example |
|---|---|---|
| `where` | Filter rows by condition | `\| where ActionType == "ProcessCreated"` |
| `project` / `project-away` | Select or drop specific columns | `\| project Timestamp, DeviceName, FileName` |
| `extend` | Add calculated columns | `\| extend DurationMin = datetime_diff('minute', End, Start)` |
| `summarize` | Aggregate rows (`count()`, `dcount()`, `make_set()`, `make_list()`, `arg_max()`) | `\| summarize arg_max(Timestamp, *) by DeviceId` |
| `distinct` | Return unique combinations | `\| distinct AccountUpn, IPAddress` |
| `parse` / `extract` | Pull structured substrings from text | `\| parse CommandLine with * "-enc " EncodedPayload " "` |
| `iff()` / `case()` | Conditional logic | `\| extend Sev = case(Score >= 80, "High", Score >= 50, "Medium", "Low")` |

---

## Time Windows & Date/Time Functions

### Relative & Fixed Ranges

```kusto
// Relative lookback using ago()
DeviceProcessEvents
| where Timestamp >= ago(7d)

// Fixed UTC window using between()
SecurityEvent
| where TimeGenerated between (datetime(2026-12-10T00:00:00Z) .. datetime(2026-12-11T00:00:00Z))

// Time bucketing with bin() for spike/anomaly charts
SigninLogs
| where TimeGenerated >= ago(24h) and ResultType != "0"
| summarize Failures = count() by bin(TimeGenerated, 15m), UserPrincipalName
```

### Bounded Time-Window Correlation (`datetime_diff`)

```kusto
// Match network activity occurring within 15 minutes after suspicious process launch
let Proc = DeviceProcessEvents
| where Timestamp >= ago(24h) and FileName =~ "powershell.exe"
| project ProcTime = Timestamp, DeviceId, DeviceName, ProcessCommandLine;
let Net = DeviceNetworkEvents
| where Timestamp >= ago(24h)
| project NetTime = Timestamp, DeviceId, RemoteIP, RemotePort;
Proc
| join kind=inner Net on DeviceId
| where NetTime between (ProcTime .. (ProcTime + 15m))
| extend DeltaSeconds = datetime_diff("second", NetTime, ProcTime)
```

---

## Join Flavors & Correlation Patterns

> **Performance Tip:** Put the **smaller** filtered dataset on the **left** side of `join`. Remember that `join` uses default `kind=innerunique` unless you explicitly specify `kind=inner` or `kind=leftouter`!

| Join Kind | Behavior | SC-200 Use Case |
|---|---|---|
| `kind=inner` | Returns all matching rows from both left and right tables | Correlating process execution with outbound network events on `DeviceId` |
| `kind=leftouter` | Keeps all left rows; fills unmatched right columns with nulls | Enriching primary alerts/events with optional Threat Intel or identity context |
| `kind=leftanti` | Keeps left rows that have **no** match in the right table | Finding accounts signing in without MFA or endpoints missing expected baseline activity |
| `kind=leftsemi` | Keeps left rows that have at least one match in the right table (left columns only) | Filtering `SecurityEvent` rows to only IPs present in `ThreatIntelligenceIndicator` |

```kusto
// Example: Match SecurityEvent logins against active Threat Intelligence IPs (leftsemi)
ThreatIntelligenceIndicator
| where TimeGenerated >= ago(14d) and Active == true and isnotempty(NetworkIP)
| distinct NetworkIP
| join kind=leftsemi (
    SecurityEvent
    | where TimeGenerated >= ago(24h) and EventID == 4624
) on $left.NetworkIP ==$right.IpAddress
```

---

## Dynamic Arrays & JSON Parsing (`mv-expand`, `bag_unpack`)

Many Defender XDR and Sentinel columns store JSON objects or arrays as `dynamic` (or JSON strings that need `parse_json()`).

```kusto
// 1. Expand a dynamic array into one row per element using mv-expand
AlertInfo
| where Timestamp >= ago(7d)
| extend Techniques = parse_json(AttackTechniques)
| mv-expand Technique = Techniques to typeof(string)
| summarize AlertCount = count() by Technique
| order by AlertCount desc

// 2. Access nested JSON properties and unpack key-value bags
AuditLogs
| where TimeGenerated >= ago(24h)
| mv-expand Target = TargetResources
| extend TargetName = tostring(Target.displayName),
         TargetType = tostring(Target.type)
| project TimeGenerated, OperationName, TargetType, TargetName
```

### Dynamic Helper Functions

* `parse_json(col)` / `todynamic(col)`: Convert a JSON string into a queryable `dynamic` object/array.
* `mv-expand col`: Flatten a `dynamic` array into individual rows (add `to typeof(string)` to cast cleanly).
* `bag_unpack(col)`: Promote top-level keys of a `dynamic` property bag into separate columns.
* `array_length(arr)` / `set_has_element(arr, val)`: Check array size or membership without expanding.

---

## Core Microsoft Defender XDR Tables (`Timestamp`)

| Table Name | Primary Telemetry | Key Join / Pivot Columns |
|---|---|---|
| `DeviceInfo` | OS version, onboarding status, exposure level, machine group, IP addresses | `DeviceId`, `DeviceName` |
| `DeviceProcessEvents` | Process creation, command lines, parent process, hashes (`SHA256`) | `DeviceId`, `ProcessId`, `InitiatingProcessId`, `AccountUpn` |
| `DeviceNetworkEvents` | Outbound/inbound connections, remote IP/URL/port, protocol | `DeviceId`, `InitiatingProcessId`, `RemoteIP`, `RemoteUrl` |
| `DeviceFileEvents` | File creation, modification, renaming, deletion, hashes | `DeviceId`, `SHA256`, `FolderPath`, `InitiatingProcessFileName` |
| `DeviceRegistryEvents` | Registry key/value creation and modification (persistence) | `DeviceId`, `RegistryKey`, `RegistryValueData` |
| `DeviceLogonEvents` | Interactive, network, RDP, and service logons on endpoints | `DeviceId`, `AccountUpn`, `RemoteIP`, `LogonType` |
| `DeviceEvents` | ASR audit/block events, exploit guard, USB, PowerShell, misc sensor events | `DeviceId`, `ActionType`, `AdditionalFields` |
| `IdentityLogonEvents` | On-prem AD and Entra ID authentication events via Defender for Identity | `AccountUpn`, `DeviceName`, `IPAddress`, `Protocol` |
| `IdentityDirectoryEvents` | AD changes, group membership updates, LDAP queries, Kerberoasting indicators | `AccountUpn`, `TargetAccountUpn`, `ActionType` |
| `EmailEvents` | Inbound/outbound/internal email delivery, verdict, threat types | `NetworkMessageId`, `SenderFromAddress`, `RecipientEmailAddress` |
| `EmailAttachmentInfo` | Attachment filenames, file types, SHA256 hashes | `NetworkMessageId`, `SHA256`, `FileName` |
| `EmailUrlInfo` | URLs embedded in email bodies/attachments | `NetworkMessageId`, `Url`, `UrlDomain` |
| `CloudAppEvents` | SaaS/M365 activity monitored by Defender for Cloud Apps | `AccountId`, `IPAddress`, `Application`, `ActionType` |
| `AlertInfo` / `AlertEvidence` | Defender XDR alert metadata and impacted entities | `AlertId`, `DeviceId`, `AccountUpn`, `RemoteIP` |

---

## Core Microsoft Sentinel Tables (`TimeGenerated`)

| Table Name | Primary Telemetry | Key Join / Pivot Columns |
|---|---|---|
| `SecurityEvent` | Windows Security event logs via AMA (`4624`, `4625`, `4688`, `4720`, etc.) | `Computer`, `Account`, `IpAddress`, `EventID` |
| `WindowsEvent` | Modern Windows event schema via AMA (including `ForwardedEvents` from WEF) | `Computer`, `EventID`, `EventData` |
| `Syslog` | Linux/network appliance Syslog messages via AMA | `Computer`, `Facility`, `SeverityLevel`, `SyslogMessage` |
| `CommonSecurityLog` | Firewall, proxy, and appliance CEF logs via AMA | `DeviceVendor`, `SourceIP`, `DestinationIP`, `DeviceAction` |
| `SigninLogs` | Entra ID interactive user sign-ins, Conditional Access, MFA results | `UserPrincipalName`, `IPAddress`, `AppDisplayName`, `ResultType` |
| `AADNonInteractiveUserSignInLogs` | Token refreshes and background client sign-ins | `UserPrincipalName`, `IPAddress`, `ClientAppUsed` |
| `AuditLogs` | Entra ID directory changes (user/role/app/group modifications) | `InitiatedBy`, `OperationName`, `TargetResources` |
| `AzureActivity` | Azure subscription control-plane operations (ARM create/delete/RBAC) | `Caller`, `CallerIpAddress`, `OperationNameValue`, `ResourceGroup` |
| `MicrosoftGraphActivityLogs` | Microsoft Graph API requests, endpoints, apps, and callers | `UserId`, `AppId`, `IPAddress`, `RequestUri`, `ResponseStatusCode` |
| `OfficeActivity` | Exchange, SharePoint, OneDrive, and Teams audit operations | `UserId`, `ClientIP`, `Operation`, `OfficeWorkload` |
| `ThreatIntelligenceIndicator` | Imported IOCs (IPs, domains, URLs, file hashes) | `NetworkIP`, `DomainName`, `Url`, `FileHashValue`, `Active` |
| `SecurityAlert` / `SecurityIncident` | Sentinel/Defender alerts and incident lifecycle records | `SystemAlertId`, `IncidentNumber`, `Severity`, `Status` |
| `BehaviorAnalytics` | Sentinel UEBA enriched user/entity anomaly insights | `UserPrincipalName`, `ActivityType`, `InvestigationPriority` |

---

## High-Yield SC-200 Query Recipes

### 1. Defender XDR Custom Detection Rule (Suspicious Encoded PowerShell + Network)

```kusto
DeviceProcessEvents
| where Timestamp >= ago(1h)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "FromBase64String", "DownloadString")
| project Timestamp, DeviceId, DeviceName, ReportId, AccountUpn,
          InitiatingProcessFileName, FileName, ProcessCommandLine
```

### 2. Sentinel NRT / Scheduled Brute-Force Followed by Success (`SigninLogs`)

```kusto
let Window = 1h;
let Failures = SigninLogs
| where TimeGenerated >= ago(Window) and ResultType != "0"
| summarize FailCount = count(), FailTime = max(TimeGenerated) by UserPrincipalName, IPAddress
| where FailCount >= 5;
let Successes = SigninLogs
| where TimeGenerated >= ago(Window) and ResultType == "0"
| project SuccessTime = TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName;
Failures
| join kind=inner Successes on UserPrincipalName, IPAddress
| where SuccessTime >= FailTime
| project FailTime, SuccessTime, UserPrincipalName, IPAddress, FailCount, AppDisplayName
```

### 3. Sentinel Threat Intelligence Match Against CEF Firewall Traffic

```kusto
ThreatIntelligenceIndicator
| where TimeGenerated >= ago(14d) and Active == true and isnotempty(NetworkIP)
| summarize arg_max(TimeGenerated, *) by NetworkIP
| join kind=inner (
    CommonSecurityLog
    | where TimeGenerated >= ago(1h)
    | project LogTime = TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DestinationPort, DeviceAction
) on $left.NetworkIP ==$right.DestinationIP
| project LogTime, NetworkIP, ThreatType, ConfidenceScore, SourceIP, DestinationPort, DeviceAction
```

---

## Reference Resources

* [Kusto Query Language (KQL) Documentation](https://learn.microsoft.com/kusto/query/)
* [Microsoft Defender XDR Advanced Hunting Schema](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables)
* [Create Custom Detection Rules in Microsoft Defender XDR](https://learn.microsoft.com/defender-xdr/custom-detection-rules)
* [Microsoft Sentinel Analytics Rules & Entity Mapping](https://learn.microsoft.com/azure/sentinel/detect-threats-built-in)
* [KQL Best Practices for Performance](https://learn.microsoft.com/kusto/query/best-practices)
