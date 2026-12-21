# Azure Application Gateway WAF v2 Lab Walkthrough

End-to-end walkthrough of deploying and testing an **Azure Application Gateway (`WAF_v2`)** protecting an **OWASP Juice Shop** container, configuring resource-specific diagnostic logging, analyzing Detection-mode firewall telemetry in **Log Analytics**, troubleshooting KQL table schemas, and enforcing **Prevention mode**.

> **Privacy & redaction:** All included screenshots and commands have been sanitized to redact account emails, university tenant names, browser correlation IDs, request UUIDs, Socket.IO session IDs (`sid`), and public IP addresses (`<WAF_PUBLIC_IP>`, `<CLIENT_IP>`).

---

## Lab Architecture

| Component | Resource / Value |
| :--- | :--- |
| **Resource Group** | `WAF-Project-RG` |
| **Application Gateway** | `AAU-AppGateway-WAF` (`WAF_v2` tier) |
| **WAF Policy** | `WAF-Policy-AAU` |
| **Managed Rule Set** | `Microsoft_DefaultRuleSet_2.2` (based on OWASP CRS 3.3.2) |
| **Backend Application** | OWASP Juice Shop container (`http://<WAF_PUBLIC_IP>`) |
| **Log Workspace** | `WAF-Logs-Workspace` (`switzerlandnorth`, resource-specific table: `AGWFirewallLogs`) |
| **Diagnostic Setting** | `Send-WAF-Logs` (`allLogs` → Log Analytics) |
| **Testing Host** | Kali Linux (`kali@AintUno`) |

---

## Screenshots Included

| File | Description |
| :--- | :--- |
| `screenshots/01-juiceshop-via-waf-public-ip.png` | OWASP Juice Shop loading successfully through the Application Gateway WAF public IP (`http://<WAF_PUBLIC_IP>/#/`). |
| `screenshots/02-diagnostic-settings-send-waf-logs.png` | `AAU-AppGateway-WAF` → **Diagnostic settings** (`Send-WAF-Logs`) configured with `allLogs` streaming to `WAF-Logs-Workspace (switzerlandnorth)` using the **Resource specific** destination table. |
| `screenshots/03-logs-workspace-agent-mode.png` | Opening `WAF-Logs-Workspace` → **Logs** with the **Observability Agent** toggle enabled (`Agent: ON`). Toggle this **OFF** to access the query editor. |
| `screenshots/04-logs-workspace-simple-mode.png` | After disabling the Agent toggle, the query bar defaults to **Simple mode**. Switch the dropdown to **KQL mode**. |
| `screenshots/05-logs-kql-azurediagnostics-query.png` | Initial query drafted in **KQL mode** against the legacy `AzureDiagnostics` table (red underlines indicate unresolved columns). |
| `screenshots/06-logs-kql-clientip-error.png` | Error: `'project' operator: Failed to resolve scalar expression named 'clientIp_s'` — confirms diagnostic settings use **resource-specific** tables (`AGWFirewallLogs`) instead of `AzureDiagnostics`. |
| `screenshots/07-logs-agwfirewalllogs-initial-results.png` | First successful `AGWFirewallLogs` query displaying XSS (`/?q=<script>alert(1)</script>`) rule hits (`949110`, `941110`, `941160`, `941100`) alongside numeric-IP `Host` header warnings (`920350`). |
| `screenshots/08-logs-agwfirewalllogs-detection-results.png` | Expanded `AGWFirewallLogs` results view showing `TimeGenerated`, `ClientIp`, `RequestUri`, `RuleSetType`, `RuleId`, `Message`, and `Action` (`Matched` / `Detected`) for XSS, SQLi, and Command Injection payloads. |

> *Excluded from this package:* Duplicate `input_file_1.png` (identical to `01-juiceshop-via-waf-public-ip.png`) and the rubric feedback snippet.

---

## Step-by-Step Walkthrough

### 1. Detection-Mode Attack Simulation (`curl`)

With `WAF-Policy-AAU` in **Detection** mode, run the five OWASP test payloads from Kali Linux:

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

In **Detection** mode, traffic still receives `HTTP/1.1 200 OK` while the WAF logs every rule match.

### 2. Querying Firewall Logs in Log Analytics (`AGWFirewallLogs`)

1. Open **`WAF-Logs-Workspace`** → **Logs**.
2. Turn **OFF** the **Agent** toggle (top right) so the Observability Agent chat closes.
3. Change **`Simple mode`** to **`KQL mode`**.
4. Query the resource-specific `AGWFirewallLogs` table (instead of legacy `AzureDiagnostics`):

```kusto
AGWFirewallLogs
| project TimeGenerated, ClientIp, RequestUri, RuleSetType, RuleId, Message, Action
| order by TimeGenerated desc
```

#### Key Rule IDs Observed

| Rule ID | Meaning | Attack Vector |
| :--- | :--- | :--- |
| `942100` | SQL Injection Attack Detected via libinjection | SQLi (`/?id=1'%20OR%20'1'='1`) |
| `941110` / `941160` | XSS Filter / NoScript XSS InjectionChecker | XSS (`/?q=<script>alert(1)</script>`) |
| `932100` / `932160` | Remote Command Execution: Unix Command Injection | Command Injection (`/?cmd=;cat%20/etc/passwd`) |
| `930120` | OS File Access Attempt | Command Injection / Path Traversal |
| `949110` | Inbound Anomaly Score Exceeded | Aggregated anomaly score |
| `920350` | Host header is a numeric IP address | Requests targeting raw IP instead of a domain |

To filter out numeric-IP noise (`920350`):

```kusto
AGWFirewallLogs
| where RuleId != "920350"
| project TimeGenerated, ClientIp, RequestUri, RuleSetType, RuleId, Message, Action
| order by TimeGenerated desc
```

### 3. Switching to Prevention Mode & Verifying Blocks

1. Open **`WAF-Policy-AAU`** → **Overview** → click **Switch to prevention mode**.
2. Re-run the `curl` payloads from Kali and confirm **`HTTP/1.1 403 Forbidden`** responses.
3. Wait ~3 minutes and query blocked events in `WAF-Logs-Workspace`:

```kusto
AGWFirewallLogs
| where Action == "Blocked"
| project TimeGenerated, ClientIp, RequestUri, RuleSetType, RuleId, Message, Action
| order by TimeGenerated desc
```

### 4. Layer 7 Rate-Limiting / DoS Notes

Prevention mode with managed rules alone does **not** stop volumetric Layer 3/4 floods or valid high-rate HTTP floods. To harden against Layer 7 DoS:

- Add a **Custom Rate-Limiting Rule** (e.g., `RateLimit-DoS-Test`, `50` requests / `1 minute`, action `Deny traffic`).
- Validate safely with bounded HTTP tools (`ab -n 150 -c 10 http://<WAF_PUBLIC_IP>/` or `slowhttptest`).
- In production, pair with **Azure DDoS Protection** and lock down the backend container origin so traffic can only enter through `AAU-AppGateway-WAF`.

---

## Remaining Screenshots to Add Locally (Optional)

Before pushing to GitHub, drop in any remaining local captures you saved:
- `AAU-AppGateway-WAF` **Overview** (`WAF_v2` tier, Frontend IP, attached `WAF-Policy-AAU`) and **Backend pools**
- Kali terminal outputs for Detection (`200 OK`) and Prevention (`403 Forbidden`) `curl` runs
- `WAF-Policy-AAU` Overview showing **Policy mode: Prevention**

---

## Cleanup

Delete the **`WAF-Project-RG`** resource group in the Azure Portal when finished to stop ongoing `WAF_v2` hourly billing.
