# 🛡️ Azure Application Gateway WAF v2 Walkthrough on OWASP Juice Shop

![Status](https://img.shields.io/badge/status-completed-brightgreen)
![Environment](https://img.shields.io/badge/environment-azure%20cloud%20lab-blue)
![Tool](https://img.shields.io/badge/tool-Azure%20WAF%20v2-orange)
![Target](https://img.shields.io/badge/target-OWASP%20Juice%20Shop-red)
![License](https://img.shields.io/badge/license-Educational%20Use-lightgrey)

> A hands-on cloud security exercise deploying an **Azure Application Gateway (`WAF_v2`)** with `Microsoft_DefaultRuleSet_2.2` to protect an **OWASP Juice Shop** container — covering Detection vs. Prevention modes, KQL log analysis, and sanitized lab evidence.

---

## 📑 Table of Contents

- [1. Abstract](#1-abstract)
- [2. Introduction](#2-introduction)
- [3. Discussion](#3-discussion)
  - [3.1 Cloud Environment & Setup](#31-cloud-environment--setup)
  - [3.2 Security Assessment Methodology](#32-security-assessment-methodology)
- [4. Technical Analysis & Impact](#4-technical-analysis--impact)
- [5. Recommended Countermeasures](#5-recommended-countermeasures)
- [6. Conclusion](#6-conclusion)
- [7. Note (Controlled Environment Disclaimer)](#7-note-controlled-environment-disclaimer)

---

## 1. Abstract 🧭

Public-facing web applications are routinely targeted by automated injection, cross-site scripting, and path traversal probes. Without a Layer 7 filtering layer, vulnerable applications process malicious HTTP payloads directly.

In this cloud security lab, an instance of **OWASP Juice Shop** was placed behind an **Azure Application Gateway (`WAF_v2`)** using the **`WAF-Policy-AAU`** policy (`Microsoft_DefaultRuleSet_2.2`). Controlled payloads were executed from Kali Linux in both **Detection** and **Prevention** modes while firewall telemetry was captured and queried in **Azure Log Analytics** (`AGWFirewallLogs`).

✅ **Result:** In Detection mode, OWASP exploit payloads passed through (`200 OK`) while triggering `Matched` / `Detected` alerts in `AGWFirewallLogs`. After switching to Prevention mode, the WAF actively blocked the same payloads at the edge with `HTTP/1.1 403 Forbidden`.

---

## 2. Introduction 🕵️‍♂️

A **Web Application Firewall (WAF)** inspects HTTP/HTTPS requests at Layer 7 against managed signature rule sets and custom policies before traffic reaches the backend server. Deploying a WAF in Detection mode first helps baseline false positives and verify logging telemetry before enforcing active blocking.

The purpose of this assessment is to demonstrate end-to-end Azure WAF v2 deployment, diagnostic log routing, KQL schema troubleshooting, and Prevention-mode enforcement. The following methodology phases were performed:

| Phase | Description |
|-------|-------------|
| 🏗️ **Cloud Lab Deployment** | Provisioning `AAU-AppGateway-WAF` (`WAF_v2`), `WAF-Policy-AAU`, and `WAF-Logs-Workspace` |
| 🔍 **Detection-Mode Testing** | Sending OWASP `curl` payloads while logging `200 OK` pass-through |
| 📊 **KQL Telemetry Analysis** | Querying resource-specific `AGWFirewallLogs` in Log Analytics |
| 🛡️ **Prevention Enforcement** | Switching to Prevention mode and verifying `403 Forbidden` blocks |

---

## 3. Discussion

### 3.1 Cloud Environment & Setup 🖥️

All resources were deployed inside an isolated Azure resource group (`WAF-Project-RG`) on an **Azure for Students** subscription.

#### Environment Components

| Component | Details |
|-----------|---------|
| 🗂️ **Resource Group** | `WAF-Project-RG` |
| 🛡️ **Application Gateway** | `AAU-AppGateway-WAF` (`WAF_v2` tier) |
| 📜 **WAF Policy** | `WAF-Policy-AAU` (`Microsoft_DefaultRuleSet_2.2`) |
| 🎯 **Backend Target** | OWASP Juice Shop container (`http://<WAF_PUBLIC_IP>`) |
| 📈 **Log Analytics** | `WAF-Logs-Workspace` (`switzerlandnorth`, table: `AGWFirewallLogs`) |
| ⚙️ **Diagnostic Setting** | `Send-WAF-Logs` (`allLogs` → Resource specific) |
| 🐉 **Testing Machine** | Kali Linux (`kali@AintUno`) |

![OWASP Juice Shop via WAF Public IP](screenshots/01-juiceshop-via-waf-public-ip.png)
*OWASP Juice Shop loading through the Azure Application Gateway WAF public IP (`http://<WAF_PUBLIC_IP>/#/`)*

<details>
<summary>📋 <strong>Diagnostic Logging Setup Steps (click to expand)</strong></summary>

1. Provisioned `WAF-Project-RG`, `WAF-VNet`, `WAF-Public-IP`, the **OWASP Juice Shop** container (`juiceshop-app`), and **`AAU-AppGateway-WAF`** (`WAF_v2`).
2. Attached **`WAF-Policy-AAU`** configured with **`Microsoft_DefaultRuleSet_2.2`** in **Detection** mode.
3. Configured **`Send-WAF-Logs`** under **Diagnostic settings** to stream `allLogs` to `WAF-Logs-Workspace (switzerlandnorth)` using the **Resource specific** destination table option.

   ![Diagnostic Settings Configuration](screenshots/02-diagnostic-settings-send-waf-logs.png)
   *Azure Diagnostic setting streaming `allLogs` to `WAF-Logs-Workspace` with Resource specific tables enabled*

4. Opened **`WAF-Logs-Workspace`** → **Logs** and toggled **Agent** **OFF** to close the Observability Agent chat.

   ![Log Analytics Observability Agent Mode](screenshots/03-logs-workspace-agent-mode.png)
   *Default Log Analytics view with the Observability Agent toggle enabled*

5. Switched the query dropdown from **Simple mode** to **KQL mode** before executing firewall queries.

   ![Log Analytics Simple Mode](screenshots/04-logs-workspace-simple-mode.png)
   *Query toolbar in Simple mode prior to switching to KQL mode*

</details>

---

### 3.2 Security Assessment Methodology 🎯

#### Step 1 — Detection-Mode Attack Simulation 🔍

With `WAF-Policy-AAU` in **Detection** mode, five OWASP attack payloads were executed from Kali Linux against `http://<WAF_PUBLIC_IP>`:

```bash
# 1. SQL Injection (SQLi)
curl -i "http://<WAF_PUBLIC_IP>/?id=1'%20OR%20'1'='1"

# 2. Cross-Site Scripting (XSS)
curl -i "http://<WAF_PUBLIC_IP>/?q=<script>alert(1)</script>"

# 3. Command Injection
curl -i "http://<WAF_PUBLIC_IP>/?cmd=;cat%20/etc/passwd"

# 4. Path Traversal
curl -i --path-as-is "http://<WAF_PUBLIC_IP>/../../../../etc/passwd"

# 5. Forced Browsing / Sensitive Directory Access
curl -i "http://<WAF_PUBLIC_IP>/ftp"
```

In **Detection** mode, requests still received **`HTTP/1.1 200 OK`** while matching rules were logged in Log Analytics.

#### Step 2 — Troubleshooting the KQL Table Schema ⚙️

An initial query drafted against the legacy `AzureDiagnostics` table failed to resolve expected column names (`clientIp_s`):

```kusto
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.NETWORK"
| where Category == "ApplicationGatewayFirewallLog"
| project TimeGenerated, clientIp_s, requestUri_s, ruleSetType_s, ruleId_s, Message, action_s
| order by TimeGenerated desc
```

![Legacy AzureDiagnostics KQL Query](screenshots/05-logs-kql-azurediagnostics-query.png)
*Initial KQL query targeting the legacy `AzureDiagnostics` table showing unresolved column warnings*

![KQL clientIp_s Error](screenshots/06-logs-kql-clientip-error.png)
*Error confirming that `Send-WAF-Logs` routes telemetry to the resource-specific `AGWFirewallLogs` table instead of `AzureDiagnostics`*

#### Step 3 — Querying `AGWFirewallLogs` Telemetry 📊

Switching to the resource-specific **`AGWFirewallLogs`** table resolved the schema error and surfaced all recorded attack events:

```kusto
AGWFirewallLogs
| project TimeGenerated, ClientIp, RequestUri, RuleSetType, RuleId, Message, Action
| order by TimeGenerated desc
```

![Initial AGWFirewallLogs Query Results](screenshots/07-logs-agwfirewalllogs-initial-results.png)
*Initial `AGWFirewallLogs` output capturing XSS rule hits (`949110`, `941110`, `941160`, `941100`) and numeric-IP `Host` header warnings (`920350`)*

![Expanded AGWFirewallLogs Detection Results](screenshots/08-logs-agwfirewalllogs-detection-results.png)
*Full `AGWFirewallLogs` table displaying `Matched` and `Detected` entries for XSS, SQLi, and Command Injection payloads*

To exclude numeric-IP `Host` header noise (`920350`):

```kusto
AGWFirewallLogs
| where RuleId != "920350"
| project TimeGenerated, ClientIp, RequestUri, RuleSetType, RuleId, Message, Action
| order by TimeGenerated desc
```

#### Step 4 — Prevention Mode Enforcement & Verification 🛡️

1. Opened **`WAF-Policy-AAU`** → **Overview** and switched **Policy mode** to **Prevention**.
2. Re-ran the `curl` payloads from Kali Linux and confirmed **`HTTP/1.1 403 Forbidden`** responses at the WAF edge.
3. Verified blocked events in `WAF-Logs-Workspace`:

```kusto
AGWFirewallLogs
| where Action == "Blocked"
| project TimeGenerated, ClientIp, RequestUri, RuleSetType, RuleId, Message, Action
| order by TimeGenerated desc
```

#### Step 5 — Results & Rule Analysis 📈

- 🟡 **Detection Mode:** Allowed requests through (`HTTP/1.1 200 OK`) while logging rule hits as `Matched` / `Detected`.
- ✅ **Prevention Mode:** Blocked matching payloads at the edge with **`HTTP/1.1 403 Forbidden`**.

**📈 Summary of Triggered WAF Rule IDs**

| Rule ID | Rule Description | Attack Vector | Detection Action | Prevention Action |
|:-------:|------------------|---------------|:----------------:|:-----------------:|
| `942100` | SQL Injection Attack Detected via libinjection | SQLi (`/?id=1'%20OR%20'1'='1`) | `Matched` | `Blocked` (`403`) |
| `941110` / `941160` | XSS Filter / NoScript XSS InjectionChecker | XSS (`/?q=<script>alert(1)</script>`) | `Matched` | `Blocked` (`403`) |
| `932100` / `932160` | Remote Command Execution: Unix Command Injection | Command Injection (`/?cmd=;cat%20/etc/passwd`) | `Matched` | `Blocked` (`403`) |
| `930120` | OS File Access Attempt | Command Injection / Path Traversal | `Matched` | `Blocked` (`403`) |
| `949110` | Inbound Anomaly Score Exceeded | Aggregated OWASP anomaly threshold | `Detected` | `Blocked` (`403`) |
| `920350` | Host header is a numeric IP address | Direct IP access without a domain | `Matched` | — *(Noise filter)* |

---

## 4. Technical Analysis & Impact ⚠️

### 🚩 Key Observations

- **Resource-Specific Logging Schema** — When diagnostic settings use the **Resource specific** option, legacy `AzureDiagnostics` queries fail; KQL queries must target `AGWFirewallLogs`.
- **Numeric IP `Host` Header Noise (`920350`)** — Accessing the app via raw IP triggers rule `920350` on background `/socket.io/` requests.
- **Detection vs. Prevention Trade-off** — Detection mode enables safe baselining and false-positive tuning, whereas Prevention mode actively drops malicious requests at the gateway edge.

### 💥 Layer 7 WAF Limitations

Managed OWASP rules inspect HTTP **payloads** only. Without additional layers, volumetric Layer 3/4 floods, valid high-rate HTTP floods, or direct-to-origin requests bypassing `AAU-AppGateway-WAF` can still disrupt backend availability.

---

## 5. Recommended Countermeasures 🛡️

To harden production deployments beyond managed OWASP rules, implement the following controls:

- [ ] **Prevention Mode Enforcement** — Keep `WAF-Policy-AAU` in Prevention mode after tuning false positives
- [ ] **Custom Rate-Limiting Rules** — Add IP-based request thresholds (e.g., `50` requests / `1 minute`) to mitigate Layer 7 HTTP floods
- [ ] **Azure DDoS Protection** — Protect the Application Gateway public IP and virtual network against volumetric Layer 3/4 floods
- [ ] **Origin Lockdown (VNet / NSGs)** — Restrict backend container ingress so traffic can only enter via `AAU-AppGateway-WAF`
- [ ] **Custom Domain & TLS (HTTPS)** — Bind a domain name and TLS certificate to encrypt traffic and eliminate raw-IP `920350` warnings
- [ ] **Resource Cleanup** — Delete `WAF-Project-RG` after completing lab testing to stop ongoing `WAF_v2` billing

---

## 6. Conclusion ✅

This walkthrough demonstrated how **Azure Application Gateway (`WAF_v2`)** with `Microsoft_DefaultRuleSet_2.2` detects and blocks common OWASP exploit payloads in front of a vulnerable web application. Querying resource-specific `AGWFirewallLogs` telemetry and transitioning from Detection (`200 OK`, `Matched` / `Detected`) to Prevention (`403 Forbidden`, `Blocked`) underscored the value of layered cloud defenses combining WAF policies, rate limiting, DDoS protection, and origin lockdown.

---

## 7. Note (Controlled Environment Disclaimer) ⚖️

> **This evaluation was performed strictly in an isolated, educational Azure for Students laboratory environment.** All screenshots, logs, and commands have been sanitized to redact account emails, university tenant names, browser correlation IDs, request UUIDs, Socket.IO session IDs (`sid`), and public IP addresses (`<WAF_PUBLIC_IP>`, `<CLIENT_IP>`). No external systems or unauthorized targets were tested.

---

<div align="center">

**Made with 🧠 and 🍵 for educational purposes**

</div>
