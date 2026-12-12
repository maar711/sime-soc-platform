"""
اختبار جمع السجلات من المصادر السبعة والتحقق من التوحيد والتنبيهات والترحيل
Seven Sources Ingestion & ECS Normalization Collector
"""
import sys
import json
import os
import httpx
from datetime import datetime, timezone

BASE_URL = "http://localhost:8000/api/v1"

def run_test():
    password = os.getenv("SOC_ADMIN_PASSWORD")
    if not password:
        print("Set SOC_ADMIN_PASSWORD before running this local verification script.")
        return

    with httpx.Client(base_url=BASE_URL, timeout=30.0) as client:
        # 1. Login
        login_res = client.post("/auth/login", json={
            "username": "admin",
            "password": password
        })
        if login_res.status_code != 200:
            print(f"Login failed: {login_res.status_code} - {login_res.text}")
            return
        
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        print("Logged in successfully as SuperAdmin.")

        # 2. Prepare samples for each of the 7 sources
        now_iso = datetime.now(timezone.utc).isoformat()
        
        # 1. Windows: JSON with EventID
        windows_lines = [
            json.dumps({
                "EventID": 4625,
                "Computer": "DC01.soc.local",
                "TargetUserName": "admin",
                "Source_IP": "192.168.200.188",
                "Timestamp": now_iso,
                "Channel": "Security",
                "LogonType": 3,
                "FailureReason": "Unknown user name or bad password."
            }),
            json.dumps({
                "EventID": 4624,
                "Computer": "WIN-SRV01.soc.local",
                "TargetUserName": "secops",
                "Source_IP": "192.168.200.122",
                "Timestamp": now_iso,
                "Channel": "Security",
                "LogonType": 10
            }),
            json.dumps({
                "EventID": 4720,
                "Computer": "DC01.soc.local",
                "SamAccountName": "backdoor_user",
                "SubjectUserName": "admin",
                "Timestamp": now_iso,
                "Channel": "Security"
            })
        ]

        # 2. Linux: syslog / auth.log format
        linux_lines = [
            "sshd[4102]: Failed password for invalid user admin from 192.168.200.199 port 49152 ssh2",
            "sshd[4105]: Accepted password for secops from 192.168.200.10 port 41234 ssh2",
            "sudo:  operator : TTY=pts/0 ; PWD=/etc/nginx ; USER=root ; COMMAND=/bin/systemctl restart nginx"
        ]

        # 3. Network Device: Cisco / Switch syslog format
        network_lines = [
            "%LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/0, changed state to up",
            "%SEC-6-IPACCESSLOGP: list ACL_INBOUND denied tcp 192.168.200.150(44321) -> 192.168.200.1(22)",
            "sshd[1234]: Failed password for invalid user root from 192.168.200.99 port 54321 ssh2"
        ]

        # 4. Firewall: FortiGate / Cisco ASA format
        firewall_lines = [
            'devname="FW-CORE01" logid="0000000013" type="traffic" action="deny" srcip=192.168.200.188 srcport=44123 dstip=192.168.200.122 dstport=445 dstintf="internal" proto=6 policyid=101',
            '%ASA-6-302013: Built inbound TCP connection 987654 for outside:192.168.200.50/44321 to inside:192.168.200.122/80',
            'devname="FW-CORE01" type="event" subtype="system" user="admin" action="login" status="failed" srcip=192.168.200.199'
        ]

        # 5. Web Server: Nginx / Apache Combined Log + Attacks
        web_server_lines = [
            '192.168.200.14 - secops [25/Nov/2026:21:05:00 +0000] "GET /api/v1/dashboard HTTP/1.1" 200 4521 "http://localhost:5173/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"',
            '192.168.200.199 - - [25/Nov/2026:21:05:01 +0000] "GET /api/v1/users?id=1\' UNION SELECT username,password FROM users-- HTTP/1.1" 403 350 "-" "sqlmap/1.7"',
            '192.168.200.199 - - [25/Nov/2026:21:05:02 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 403 280 "-" "Mozilla/5.0"'
        ]

        # 6. Application: JSON application log
        app_lines = [
            json.dumps({
                "timestamp": now_iso,
                "level": "INFO",
                "logger": "soc.platform",
                "message": "User session started successfully",
                "user": "secops",
                "ip": "192.168.200.122",
                "app": "soc-portal",
                "service": "auth-service",
                "status": "success",
                "event": "user_login"
            }),
            json.dumps({
                "timestamp": now_iso,
                "level": "WARN",
                "logger": "soc.audit",
                "message": "Rate limit threshold reached for endpoint /api/v1/search",
                "user": "anonymous",
                "ip": "192.168.200.199",
                "app": "soc-api",
                "service": "gateway",
                "status": "warning",
                "event": "rate_limit"
            }),
            json.dumps({
                "timestamp": now_iso,
                "level": "ERROR",
                "logger": "soc.ingestion",
                "message": "Buffer overflow attempt caught in header parser",
                "user": "unknown",
                "ip": "192.168.200.210",
                "app": "soc-collector",
                "service": "syslog-listener",
                "status": "failure",
                "event": "exploit_blocked"
            })
        ]

        sources_data = [
            ("windows", windows_lines, "win-agent-01"),
            ("linux", linux_lines, "linux-srv-01"),
            ("network_device", network_lines, "cisco-core-rtr01"),
            ("firewall", firewall_lines, "fortigate-fw01"),
            ("web_server", web_server_lines, "nginx-web01"),
            ("application", app_lines, "soc-backend-app"),
        ]

        print("\n--- Ingesting Batches from All Sources ---")
        total_ingested = 0
        for src_type, lines, collector_id in sources_data:
            res = client.post(
                "/ingest/raw/batch",
                headers=headers,
                json={
                    "source_type": src_type,
                    "lines": lines,
                    "collector_id": collector_id,
                    "source_hostname": collector_id
                }
            )
            if res.status_code == 200:
                data = res.json()
                print(f"[OK] {src_type:<15}: Ingested={data.get('total_lines')} RawWritten={data.get('raw_written')} EventsWritten={data.get('event_written')} Alerts={data.get('alerts')}")
                total_ingested += data.get('total_lines', 0)
            else:
                print(f"[ERROR] {src_type}: {res.status_code} - {res.text}")

        # 3. Trigger manual pipeline run cycle
        pipe_res = client.post("/ingest/pipeline/run", headers=headers)
        if pipe_res.status_code == 200:
            print(f"\n[Pipeline Run Result]: {pipe_res.json()}")
        else:
            print(f"\n[Pipeline Run Failed]: {pipe_res.status_code} - {pipe_res.text}")

if __name__ == "__main__":
    run_test()
