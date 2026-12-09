"""Standalone Interactive Visual Labs: Guided SOC, Firewall & Network Dashboard."""
import re
from collections import Counter
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
app = FastAPI(title="Certivva Interactive Visual Labs", version="2.0.0")


class LabAction(BaseModel):
    tool: str
    action: str = "run"
    payload: dict = {}


@app.get("/health")
def health():
    return {"status": "ok", "service": "certiva-visual-labs"}


@app.get("/", response_class=HTMLResponse)
def labs_home(request: Request, tool: str = "dashboard"):
    valid_tools = {"dashboard", "wazuh", "splunk", "suricata", "opnsense", "cisco", "bots"}
    selected = tool.lower() if tool.lower() in valid_tools else "dashboard"
    return templates.TemplateResponse(request, "labs.html", {"default_tool": selected})


@app.post("/api/lab")
def run_lab(req: LabAction):
    t = req.tool.lower()
    p = req.payload or {}

    if t == "wazuh":
        log = str(p.get("log", "")).strip()
        low = log.lower()
        if "failed" in low or "invalid" in low or "4625" in low:
            return JSONResponse({
                "explanation": "Phase 1 identified an authentication log. Phase 2 extracted source IP 203.0.113.45 and target user 'admin'. Phase 3 matched SSH Brute-Force rule 5720 (Severity 10 -> MITRE T1110), triggering an active-response alert.",
                "phase1": "Pre-decoding completed (program: sshd / Windows Security 4625)",
                "phase2": {"decoder": "sshd", "srcip": "203.0.113.45", "user": "admin"},
                "phase3": {"rule_id": "5720", "level": 10, "mitre": "T1110 (Brute Force)", "alert": True},
            })
        if "sudo" in low or "suid" in low or "root" in low:
            return JSONResponse({
                "explanation": "Phase 1 classified a Linux privilege-escalation log. Phase 2 parsed the user and elevated command. Phase 3 triggered rule 5402 (Level 9 -> MITRE T1548) to warn SOC analysts of sudo/SUID abuse.",
                "phase1": "Pre-decoding completed (program: sudo / auditd)",
                "phase2": {"decoder": "sudo", "srcuser": "dev-intern", "dstuser": "root"},
                "phase3": {"rule_id": "5402", "level": 9, "mitre": "T1548 (Privilege Escalation)", "alert": True},
            })
        return JSONResponse({
            "explanation": "Phase 1 identified a File Integrity Monitoring (FIM) event from syscheck. Phase 2 extracted the modified path and checksum delta. Phase 3 matched rule 550 (Integrity Checksum Changed, MITRE T1565).",
            "phase1": "Pre-decoding completed (syscheck realtime)",
            "phase2": {"decoder": "syscheck_integrity_changed", "agent": "web-01", "file": "/etc/passwd"},
            "phase3": {"rule_id": "550", "level": 7, "mitre": "T1565 (Data Manipulation)", "alert": True},
        })

    if t == "splunk":
        events = [
            {"index": "security", "sourcetype": "auth", "src_ip": "203.0.113.45", "user": "admin", "event_id": "4625", "action": "failure"},
            {"index": "security", "sourcetype": "auth", "src_ip": "203.0.113.45", "user": "admin", "event_id": "4625", "action": "failure"},
            {"index": "security", "sourcetype": "auth", "src_ip": "203.0.113.45", "user": "admin", "event_id": "4624", "action": "success"},
            {"index": "security", "sourcetype": "sysmon", "src_ip": "10.10.20.15", "user": "admin", "event_id": "4688", "action": "powershell_encoded"},
            {"index": "security", "sourcetype": "web", "src_ip": "203.0.113.77", "user": "anon", "event_id": "403", "action": "sqli_probe"},
            {"index": "security", "sourcetype": "web", "src_ip": "198.51.100.12", "user": "anon", "event_id": "200", "action": "ok"},
        ]
        q = str(p.get("query", ""))
        m_st = re.search(r"sourcetype=([A-Za-z0-9_-]+)", q)
        if m_st:
            events = [e for e in events if e["sourcetype"] == m_st.group(1)]
        m_stats = re.search(r"\|\s*(?:stats\s+count\s+by|top)\s+([A-Za-z0-9_]+)", q, re.I)
        if m_stats:
            field = m_stats.group(1)
            counts = Counter(e.get(field, "unknown") for e in events)
            return JSONResponse({
                "explanation": f"Splunk filtered {len(events)} matching SIEM events and aggregated them by '{field}', helping analysts spot the top noisy attacker IP or repeated behavior immediately.",
                "columns": [field, "count"],
                "rows": [[k, v] for k, v in counts.most_common()],
            })
        return JSONResponse({
            "explanation": f"Splunk returned {len(events)} raw correlated log rows matching your search filter. Notice how Event 4625 failures from 203.0.113.45 led to Event 4624 (compromised login) followed by Sysmon 4688 PowerShell execution.",
            "columns": ["sourcetype", "src_ip", "user", "event_id", "action"],
            "rows": [[e["sourcetype"], e["src_ip"], e["user"], e["event_id"], e["action"]] for e in events],
        })

    if t == "suricata":
        rule = str(p.get("rule", "")).strip()
        low = rule.lower()
        is_drop = low.startswith("drop")
        if "/admin" in low or "select" in low or "union" in low or "or 1=1" in low or "alert" in low or is_drop:
            action = "DROP" if is_drop else "ALERT"
            uri = "/api/search?q=' OR 1=1--" if ("select" in low or "union" in low or "or 1=1" in low) else "/admin/login"
            sig = "SQLi Exploit Blocked" if ("select" in low or "union" in low or "or 1=1" in low) else "Sensitive /admin URI Probe"
            return JSONResponse({
                "explanation": f"Suricata parsed your rule and inspected the HTTP request to '{uri}'. Because the rule action is '{action}', Suricata {'dropped the malicious packet inline (IPS mode)' if is_drop else 'logged an alert to eve.json without blocking (IDS mode)'}.",
                "matched": True,
                "action": action,
                "eve": {
                    "timestamp": "2026-12-09T08:15:12.104Z",
                    "event_type": "alert" if not is_drop else "drop",
                    "src_ip": "203.0.113.77",
                    "dest_ip": "10.10.20.15",
                    "proto": "TCP",
                    "http": {"url": uri, "http_method": "GET"},
                    "alert": {"signature": sig, "severity": 1},
                },
            })
        return JSONResponse({
            "explanation": "Your rule syntax did not match the sample HTTP attack payload. Try matching '/admin' or 'OR 1=1' or prefix with 'drop http ...' to test IPS blocking.",
            "matched": False,
            "action": "PASS",
            "eve": {"info": "No signature match in current traffic sample."},
        })

    if t == "opnsense":
        dst_port = str(p.get("port", "443")).strip()
        if dst_port in {"443", "80"}:
            return JSONResponse({
                "explanation": f"Packet to port {dst_port} matched Rule #1 (Permit HTTPS/HTTP to DMZ Web Server 192.168.50.10). OPNsense creates a stateful session entry so return traffic is automatically allowed.",
                "verdict": "PASS",
                "interface": "WAN -> DMZ",
                "port": dst_port,
                "rule": "Rule #1: Permit Web Traffic to DMZ (192.168.50.10)",
            })
        return JSONResponse({
            "explanation": f"Packet to port {dst_port} did not match any explicit Allow rule, so OPNsense hit Rule #2 (Default Deny All) and dropped the connection silently before reaching internal hosts.",
            "verdict": "BLOCK",
            "interface": "WAN -> DMZ",
            "port": dst_port,
            "rule": "Rule #2: Default Deny All (Implicit WAN Block)",
        })

    if t == "bot":
        scenario = str(p.get("scenario", "bruteforce")).lower()
        scenarios = {
            "ransomware": {
                "alert_id": "ALT-9042", "source": "Wazuh EDR + Suricata IPS", "severity": "CRITICAL (15)",
                "mitre": "T1490 / T1486", "host": "db-01 (10.10.30.20)", "src_ip": "10.10.30.20",
                "summary": "vssadmin delete shadows /all + high-entropy mass file encryption detected",
                "ips_action": "BLOCKED outbound SMB", "soar_options": ["Isolate Host", "Kill Process", "Escalate to DFIR"],
                "explanation": "Ransomware attempts to delete Windows/backup Volume Shadow Copies before encrypting files. Isolating the host immediately stops lateral spread to shared drives.",
            },
            "sqli": {
                "alert_id": "ALT-9043", "source": "Suricata IPS", "severity": "HIGH (12)",
                "mitre": "T1190", "host": "web-01 (192.168.50.10)", "src_ip": "203.0.113.77",
                "summary": "GET /api/search?q=' OR 1=1-- matched ET WEB_SERVER SQLi signature",
                "ips_action": "DROPPED (IPS Inline)", "soar_options": ["Block IP", "Rate-Limit Subnet", "False Positive"],
                "explanation": "An attacker injected SQL syntax into a search parameter to dump database rows. Suricata IPS dropped it inline; blocking the IP prevents follow-up scans.",
            },
            "ddos": {
                "alert_id": "ALT-9044", "source": "Wazuh + OPNsense + Anycast", "severity": "CRITICAL (15)",
                "mitre": "T1498.001", "host": "dmz-web-01", "src_ip": "Botnet (412 IPs)",
                "summary": "Distributed SYN Flood (18,400 pkt/s) saturating SYN_RECV backlog on port 443",
                "ips_action": "SCRUBBING + SYN Cookies Active", "soar_options": ["Enable Anycast Scrubbing", "Rate-Limit Edge", "Escalate to NOC"],
                "explanation": "Hundreds of compromised botnet IPs opened half-complete TCP handshakes to exhaust server memory. Edge scrubbing and SYN cookies keep legitimate customers online.",
            },
            "dos": {
                "alert_id": "ALT-9045", "source": "Suricata + Nginx", "severity": "HIGH (11)",
                "mitre": "T1499.002", "host": "web-01", "src_ip": "203.0.113.88",
                "summary": "Slowloris DoS holding 450 half-open HTTP sockets via partial headers",
                "ips_action": "DROPPED (Timeout Enforced)", "soar_options": ["Block Source IP", "Tune client_header_timeout", "False Positive"],
                "explanation": "Slowloris ties up all web worker slots using tiny partial HTTP headers from a single machine. Tightening header timeouts and blocking the IP restores service immediately.",
            },
            "mitm_zap": {
                "alert_id": "ALT-9046", "source": "OWASP ZAP Proxy + IDS", "severity": "HIGH (12)",
                "mitre": "T1557 / T1190", "host": "web-01", "src_ip": "10.10.10.99 (ZAP Proxy)",
                "summary": "MitM HTTP/TLS interception & active parameter tampering detected on /api/login",
                "ips_action": "ALERTED (HSTS Check)", "soar_options": ["Enforce HSTS + TLS 1.3", "Revoke Session Tokens", "Block Proxy IP"],
                "explanation": "An intercepting proxy (like OWASP ZAP on an untrusted Wi-Fi network) tampered with login parameters mid-flight. Revoking active tokens protects stolen sessions.",
            },
            "malware": {
                "alert_id": "ALT-9047", "source": "Wazuh FIM + Sysmon", "severity": "CRITICAL (14)",
                "mitre": "T1055 / T1547.001", "host": "win-ws-04", "src_ip": "10.10.20.44",
                "summary": "Unsigned payload dropped in C:\\Users\\Public\\svchost_upd.exe + Run key persistence",
                "ips_action": "QUARANTINED + Terminated", "soar_options": ["Isolate Endpoint", "Extract SHA-256 & YARA", "Dump Memory for DFIR"],
                "explanation": "Malware masqueraded as svchost inside a public folder and added a startup Registry Run key for persistence. Isolating the workstation lets DFIR extract indicators safely.",
            },
            "phishing": {
                "alert_id": "ALT-9048", "source": "Email Gateway + DMARC + SIEM", "severity": "HIGH (11)",
                "mitre": "T1566.001", "host": "mail-gw-01", "src_ip": "185.220.101.9 (SPF Fail)",
                "summary": "Spear-phishing email (SPF/DMARC fail, Reply-To mismatch) targeting finance@certiva.lab",
                "ips_action": "QUARANTINED in Mailbox", "soar_options": ["Purge Across Mailboxes", "Revoke OAuth/Sessions", "Block Sender Domain"],
                "explanation": "The spoofed email failed SPF and DMARC checks while hiding a credential-harvesting link. Purging it across all mailboxes protects staff who have not opened it yet.",
            },
            "privesc": {
                "alert_id": "ALT-9049", "source": "Linux auditd + Wazuh", "severity": "HIGH (12)",
                "mitre": "T1548.003", "host": "app-02", "src_ip": "10.10.20.22",
                "summary": "Low-priv user executed writable SUID script /opt/backup/run.sh escalating to UID=0 (root)",
                "ips_action": "ALERTED (auditd execve)", "soar_options": ["Revoke SUID Bit", "Lock Compromised Account", "Escalate to SOC Tier 2"],
                "explanation": "A misconfigured SUID file allowed an unprivileged service user to execute commands as root (UID=0). Removing the SUID permission and locking the account closes the hole.",
            },
            "dns_c2": {
                "alert_id": "ALT-9050", "source": "Suricata DNS + Splunk", "severity": "HIGH (11)",
                "mitre": "T1071.004", "host": "ws-11", "src_ip": "10.10.20.31",
                "summary": "High-entropy Base32 DNS tunneling TXT queries (*.c2.bad-domain.xyz) every 5s",
                "ips_action": "SINKHOLED (RPZ)", "soar_options": ["Sinkhole C2 Domain", "Isolate ws-11", "Capture PCAP"],
                "explanation": "Attackers hide exfiltrated data inside DNS TXT queries because firewalls rarely block port 53. Sinkholing the domain cuts C2 communication cleanly.",
            },
        }
        res = scenarios.get(scenario, {
            "alert_id": "ALT-9041", "source": "Wazuh + Splunk SIEM", "severity": "HIGH (10)",
            "mitre": "T1110.001", "host": "web-01 (10.10.20.15)", "src_ip": "203.0.113.45",
            "summary": "14x SSH failed logins followed by root authentication attempt",
            "ips_action": "ALERTED (IDS)", "soar_options": ["Block IP (Active Response)", "Disable Account", "False Positive"],
            "explanation": "An external IP tested 14 password guesses in seconds against SSH port 22. Choosing 'Block IP' triggers Wazuh Active Response / firewall drop.",
        })
        return JSONResponse(res)

    if t == "soar":
        action = str(p.get("action", "Block IP"))
        alert_id = str(p.get("alert_id", "ALT-9041"))
        return JSONResponse({
            "status": "EXECUTED",
            "alert_id": alert_id,
            "playbook": action,
            "explanation": f"SOAR Automation completed '{action}' for {alert_id}: containment rule pushed, ticket updated, and audit trail saved for compliance.",
            "result": f"SOAR playbook '{action}' completed for {alert_id} (host/firewall updated).",
        })

    if t == "cisco":
        cmd = str(p.get("command", "")).lower()
        if "nmap" in cmd:
            return JSONResponse({
                "explanation": "Nmap sent TCP SYN probes from the workstation through Router-1 across the DMZ to discover open ports (80/HTTP and 443/HTTPS) on server 192.168.50.10.",
                "output": "Starting Nmap 7.95 [Virtual Lab Network]\n10.10.10.15 (PC-1)        UP  - 22/tcp ssh\n192.168.50.10 (DMZ-Web) UP  - 80/tcp http, 443/tcp https\n93.184.216.34 (Internet) UP - 443/tcp https",
                "hop_active": True,
                "packets": [
                    [1, "0.000", "10.10.10.15", "192.168.50.10", "TCP", "SYN -> Port 80, 443 (Port Probe)"],
                    [2, "0.002", "192.168.50.10", "10.10.10.15", "TCP", "SYN, ACK <- Port 443 Open"],
                ],
            })
        if "tshark" in cmd or "wireshark" in cmd or "capture" in cmd:
            return JSONResponse({
                "explanation": "Wireshark/TShark captured live traffic crossing Router-1 interface Gi0/0: first a DNS lookup resolved the domain name, then an HTTP GET request fetched JSON status data.",
                "output": "Live Packet Capture (Router-1 Gi0/0): 4 packets captured across LAN & DMZ.",
                "hop_active": True,
                "packets": [
                    [1, "0.000", "10.10.10.15", "93.184.216.34", "DNS", "Standard query A cdn.certiva.net"],
                    [2, "0.004", "93.184.216.34", "10.10.10.15", "DNS", "Response A 93.184.216.34"],
                    [3, "0.008", "10.10.10.15", "192.168.50.10", "HTTP", "GET /api/status HTTP/1.1"],
                    [4, "0.011", "192.168.50.10", "10.10.10.15", "HTTP", "200 OK (application/json)"],
                ],
            })
        if "ping" in cmd:
            return JSONResponse({
                "explanation": "ICMP Ping verified end-to-end Layer 3 connectivity from PC-1 (VLAN 10) -> Router-1 -> DMZ Server (192.168.50.10) with 0% packet loss and 2 ms average latency.",
                "output": "Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to 192.168.50.10:\n!!!!!\nSuccess rate is 100 percent (5/5), round-trip min/avg/max = 1/2/3 ms",
                "hop_active": True,
                "packets": [
                    [1, "0.001", "10.10.10.15", "192.168.50.10", "ICMP", "Echo (ping) request"],
                    [2, "0.003", "192.168.50.10", "10.10.10.15", "ICMP", "Echo (ping) reply"],
                ],
            })
        if "vlan" in cmd:
            return JSONResponse({
                "explanation": "VLAN segmentation separates Finance workstations (VLAN 10) from the public-facing DMZ web servers (VLAN 20) so broadcast traffic and lateral attacks cannot jump directly between them.",
                "output": "VLAN Name                             Status    Ports\n10   FINANCE                          active    Gi0/1, Gi0/2\n20   DMZ_WEB                          active    Gi0/3",
                "hop_active": False,
                "packets": [],
            })
        return JSONResponse({
            "explanation": "Router-1 shows its routing table: subnet 10.10.10.0/24 is directly connected ('C'), while 192.168.50.0/24 was learned dynamically via OSPF ('O').",
            "output": "Codes: C - connected, O - OSPF\nC    10.10.10.0/24 is directly connected, Gi0/0\nO    192.168.50.0/24 [110/2] via 10.10.10.1",
            "hop_active": True,
            "packets": [],
        })

    return JSONResponse({"ok": True})
