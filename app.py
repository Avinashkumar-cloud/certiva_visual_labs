"""Standalone Interactive Visual Labs: Wazuh, Splunk, Suricata, OPNsense, Cisco Packet Tracer & Attack Bots."""
import re
from collections import Counter
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
app = FastAPI(title="Certivva Interactive Visual Labs", version="1.0.0")


class LabAction(BaseModel):
    tool: str
    action: str = "run"
    payload: dict = {}


@app.get("/health")
def health():
    return {"status": "ok", "service": "certiva-visual-labs"}


@app.get("/", response_class=HTMLResponse)
def labs_home(request: Request, tool: str = "wazuh"):
    return templates.TemplateResponse(request, "labs.html", {"default_tool": tool.lower()})


@app.post("/api/lab")
def run_lab(req: LabAction):
    t = req.tool.lower()
    p = req.payload or {}
    if t == "wazuh":
        log = str(p.get("log", "")).strip()
        rule_sid = "5720" if "failed" in log.lower() else "550"
        lvl = 10 if rule_sid == "5720" else 7
        return JSONResponse({
            "phase1": "Pre-decoding completed (sshd / syscheck)",
            "phase2": {"decoder": "sshd" if rule_sid == "5720" else "syscheck_mod", "srcip": "203.0.113.45", "user": "admin"},
            "phase3": {"rule_id": rule_sid, "level": lvl, "mitre": "T1110" if rule_sid == "5720" else "T1565", "alert": True},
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
            return JSONResponse({"columns": [field, "count"], "rows": [[k, v] for k, v in counts.most_common()]})
        return JSONResponse({"columns": ["sourcetype", "src_ip", "user", "event_id", "action"], "rows": [[e["sourcetype"], e["src_ip"], e["user"], e["event_id"], e["action"]] for e in events]})
    if t == "suricata":
        rule = str(p.get("rule", "")).lower()
        matched = ("/admin" in rule or "alert" in rule)
        return JSONResponse({
            "matched": matched,
            "action": "DROP" if rule.startswith("drop") else "ALERT",
            "eve": {
                "timestamp": "2026-12-08T17:40:12.104Z",
                "event_type": "alert",
                "src_ip": "203.0.113.77",
                "dest_ip": "10.10.20.15",
                "proto": "TCP",
                "http": {"url": "/admin/login", "http_method": "GET"},
                "alert": {"signature": "Custom Suricata Rule Match", "severity": 1},
            },
        })
    if t == "opnsense":
        dst_port = str(p.get("port", "443"))
        verdict = "PASS" if dst_port in {"443", "80"} else "BLOCK"
        return JSONResponse({"verdict": verdict, "interface": "WAN -> DMZ", "port": dst_port, "rule": "Permit HTTPS DMZ" if verdict == "PASS" else "Default Deny All"})
    if t == "bot":
        scenario = str(p.get("scenario", "bruteforce")).lower()
        if scenario == "ransomware":
            return JSONResponse({
                "alert_id": "ALT-9042", "source": "Wazuh + IPS", "severity": "CRITICAL (15)",
                "mitre": "T1490 / T1486", "host": "db-01", "src_ip": "10.10.30.20",
                "summary": "vssadmin delete shadows /all + high-entropy mass file writes detected",
                "ips_action": "BLOCKED outbound SMB", "soar_options": ["Isolate Host", "Kill Process", "Escalate to DFIR"],
            })
        if scenario == "sqli":
            return JSONResponse({
                "alert_id": "ALT-9043", "source": "Suricata IDS/IPS", "severity": "HIGH (12)",
                "mitre": "T1190", "host": "web-01", "src_ip": "203.0.113.77",
                "summary": "GET /api/search?q=' OR 1=1-- matched ET WEB_SERVER SQLi signature",
                "ips_action": "DROPPED (IPS Inline)", "soar_options": ["Block IP", "Rate-Limit Subnet", "False Positive"],
            })
        if scenario == "ddos":
            return JSONResponse({
                "alert_id": "ALT-9044", "source": "Wazuh + OPNsense + Anycast", "severity": "CRITICAL (15)",
                "mitre": "T1498.001", "host": "dmz-web-01", "src_ip": "Botnet (412 IPs)",
                "summary": "Distributed SYN Flood (18,400 pkt/s) saturating SYN_RECV backlog on port 443",
                "ips_action": "SCRUBBING + SYN Cookies Active", "soar_options": ["Enable Anycast Scrubbing", "Rate-Limit Edge", "Escalate to NOC"],
            })
        if scenario == "dos":
            return JSONResponse({
                "alert_id": "ALT-9045", "source": "Suricata + Nginx", "severity": "HIGH (11)",
                "mitre": "T1499.002", "host": "web-01", "src_ip": "203.0.113.88",
                "summary": "Slowloris DoS holding 450 half-open HTTP sockets via partial headers",
                "ips_action": "DROPPED (Timeout Enforced)", "soar_options": ["Block Source IP", "Tune client_header_timeout", "False Positive"],
            })
        if scenario == "mitm_zap":
            return JSONResponse({
                "alert_id": "ALT-9046", "source": "OWASP ZAP Proxy + IDS", "severity": "HIGH (12)",
                "mitre": "T1557 / T1190", "host": "web-01", "src_ip": "10.10.10.99 (ZAP Proxy)",
                "summary": "MitM HTTP/TLS interception & active parameter tampering detected on /api/login",
                "ips_action": "ALERTED (HSTS + Cert Pinning Check)", "soar_options": ["Enforce HSTS + TLS 1.3", "Revoke Session Tokens", "Block Proxy IP"],
            })
        if scenario == "malware":
            return JSONResponse({
                "alert_id": "ALT-9047", "source": "Wazuh FIM + Sysmon", "severity": "CRITICAL (14)",
                "mitre": "T1055 / T1547.001", "host": "win-ws-04", "src_ip": "10.10.20.44",
                "summary": "Unsigned payload dropped in C:\\Users\\Public\\svchost_upd.exe + Run key persistence + CreateRemoteThread",
                "ips_action": "QUARANTINED + Process Terminated", "soar_options": ["Isolate Endpoint", "Extract SHA-256 & YARA", "Dump Memory for DFIR"],
            })
        if scenario == "phishing":
            return JSONResponse({
                "alert_id": "ALT-9048", "source": "SEG + DMARC + SIEM", "severity": "HIGH (11)",
                "mitre": "T1566.001", "host": "mail-gw-01", "src_ip": "185.220.101.9 (SPF Fail)",
                "summary": "Spear-phishing email (SPF/DMARC fail, Reply-To mismatch) with HTML smuggling attachment to finance@certiva.lab",
                "ips_action": "QUARANTINED in Mailbox", "soar_options": ["Purge Across Mailboxes", "Revoke OAuth/Sessions", "Block Sender Domain"],
            })
        if scenario == "privesc":
            return JSONResponse({
                "alert_id": "ALT-9049", "source": "Linux auditd + Wazuh", "severity": "HIGH (12)",
                "mitre": "T1548.003", "host": "app-02", "src_ip": "10.10.20.22",
                "summary": "Low-priv user executed writable SUID binary /opt/backup/run.sh escalating to UID=0 (root)",
                "ips_action": "ALERTED (auditd execve)", "soar_options": ["Revoke SUID Bit", "Lock Compromised Account", "Escalate to SOC Tier 2"],
            })
        if scenario == "dns_c2":
            return JSONResponse({
                "alert_id": "ALT-9050", "source": "Suricata DNS + Splunk", "severity": "HIGH (11)",
                "mitre": "T1071.004", "host": "ws-11", "src_ip": "10.10.20.31",
                "summary": "High-entropy Base32 DNS tunneling TXT queries (*.c2.bad-domain.xyz) every 5s",
                "ips_action": "SINKHOLED (RPZ)", "soar_options": ["Sinkhole C2 Domain", "Isolate ws-11", "Capture PCAP"],
            })
        return JSONResponse({
            "alert_id": "ALT-9041", "source": "Wazuh + Splunk SIEM", "severity": "HIGH (10)",
            "mitre": "T1110.001", "host": "web-01", "src_ip": "203.0.113.45",
            "summary": "14x SSH Event 4625/sshd failures followed by login attempt",
            "ips_action": "ALERTED (IDS)", "soar_options": ["Block IP (Active Response)", "Disable Account", "False Positive"],
        })
    if t == "soar":
        action = str(p.get("action", "Block IP"))
        alert_id = str(p.get("alert_id", "ALT-9041"))
        return JSONResponse({"status": "EXECUTED", "alert_id": alert_id, "playbook": action, "result": f"SOAR playbook '{action}' completed for {alert_id} (host/firewall updated)."})
    if t == "cisco":
        cmd = str(p.get("command", "")).lower()
        if "nmap" in cmd:
            return JSONResponse({
                "output": "Starting Nmap 7.95 [Virtual Lab Network]\n10.10.10.15 (PC-1)   UP  - 22/tcp ssh\n192.168.50.10 (DMZ-Web) UP - 80/tcp http, 443/tcp https\n93.184.216.34 (Internet-Bot) UP - 443/tcp https",
                "hop_active": True,
                "packets": [
                    [1, "0.000", "10.10.10.99", "192.168.50.10", "TCP", "SYN -> 80, 443"],
                    [2, "0.002", "192.168.50.10", "10.10.10.99", "TCP", "SYN, ACK <- 443"],
                ],
            })
        if "tshark" in cmd or "wireshark" in cmd or "capture" in cmd:
            return JSONResponse({
                "output": "Live Packet Capture (Router-1 Gi0/0): 4 packets captured from Internet-Bot & DMZ-Web.",
                "hop_active": True,
                "packets": [
                    [1, "0.000", "10.10.10.15", "93.184.216.34", "DNS", "Standard query A cdn.certiva.net"],
                    [2, "0.004", "93.184.216.34", "10.10.10.15", "DNS", "Response A 93.184.216.34"],
                    [3, "0.008", "10.10.10.15", "192.168.50.10", "HTTP", "GET /api/status HTTP/1.1"],
                    [4, "0.011", "192.168.50.10", "10.10.10.15", "HTTP", "200 OK (application/json)"],
                ],
            })
        if "ping" in cmd:
            return JSONResponse({"output": "Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to 192.168.50.10:\n!!!!!\nSuccess rate is 100 percent (5/5), round-trip min/avg/max = 1/2/3 ms", "hop_active": True, "packets": [[1, "0.001", "10.10.10.15", "192.168.50.10", "ICMP", "Echo (ping) request"], [2, "0.003", "192.168.50.10", "10.10.10.15", "ICMP", "Echo (ping) reply"]]})
        if "vlan" in cmd:
            return JSONResponse({"output": "VLAN Name                             Status    Ports\n10   FINANCE                          active    Gi0/1, Gi0/2\n20   DMZ_WEB                          active    Gi0/3", "hop_active": False, "packets": []})
        return JSONResponse({"output": "Codes: C - connected, O - OSPF\nC    10.10.10.0/24 is directly connected, Gi0/0\nO    192.168.50.0/24 [110/2] via 10.10.10.1", "hop_active": True, "packets": []})
    return JSONResponse({"ok": True})
