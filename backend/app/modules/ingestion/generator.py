"""مولد السجلات الأمنية — المصادر المدعومة.

هذا الوحدة تولّد سجلات تجريبية واقعية من كل مصدر من المصادر المدعومة:
1. Windows Security — فشل دخول، تغييرات السياسة
2. Windows System — خدمات، أخطاء
3. Linux Syslog — kernel, cron, daemon
4. Linux Auth — SSH, sudo, PAM
5. Network Devices — Router/Switch
6. Firewall — alerts, blocks
7. Web Server — Apache/Nginx access/error

كل سجل يُولَّد بـ:
- timestamp واقعي
- source_metadata (source_type, collector_id)
- تنسيق RFC 3164/5424
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime

# ─── بيانات تجريبية ──────────────────────────────────────────────
_WINDOWS_HOSTS = ["DC01", "WIN-SRV01", "WIN-CLIENT01", "EXCHANGE01"]
_LINUX_HOSTS = ["web-server-01", "db-server-01", "app-server-01", "ldap-server"]
_NETWORK_HOSTS = ["core-rtr-01", "dist-rtr-01", "edge-fw-01", "core-sw-01"]
_WEB_SERVERS = ["web-nginx-01", "web-apache-01"]

_USERS = ["admin", "jsmith", "mwilson", "rjohnson", "operator", "service_account"]
_SRC_IPS = ["192.168.1.100", "10.0.0.50", "172.16.0.25", "192.168.2.10", "203.0.113.50"]
_DST_IPS = ["10.10.10.5", "10.10.10.20", "172.16.1.100"]

_WINDOWS_EVENT_CODES = {
    "4624": "Successful logon",
    "4625": "Failed logon",
    "4634": "Logoff",
    "4648": "Explicit credentials",
    "4672": "Special privileges assigned",
    "4719": "Audit policy changed",
    "4720": "User account created",
    "4722": "User account enabled",
    "4723": "Password change attempt",
    "4724": "Password reset attempt",
    "4725": "User account disabled",
    "4726": "User account deleted",
    "4732": "Member added to security group",
    "4733": "Member removed from group",
    "4740": "Account locked out",
    "4767": "Account unlocked",
    "4768": "Kerberos TGT requested",
    "4769": "Kerberos service ticket",
    "4776": "NTLM authentication",
}

_SSH_LOGIN_RESULTS = ["Accepted", "Failed", "Disconnected"]
_SUDO_COMMANDS = [
    "su -", "systemctl restart nginx", "iptables -L", "useradd newuser",
    "passwd admin", "cat /etc/shadow", "mount /dev/sdb1", "docker ps",
    "kubectl get pods", "mysql -u root -e 'SELECT * FROM users'",
]

_FIREWALL_ACTIONS = ["ACCEPT", "DROP", "REJECT", "LOG"]
_PORTS = [22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 8080]
_PROTOCOLS = ["TCP", "UDP", "ICMP"]

_HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH"]
_HTTP_CODES = [200, 201, 204, 301, 302, 400, 401, 403, 404, 500, 502, 503]
_HTTP_PATHS = [
    "/", "/api/v1/users", "/api/v1/login", "/api/v1/logout", "/admin/dashboard",
    "/api/v1/events", "/static/css/main.css", "/api/v1/search", "/health",
    "/api/v1/alerts", "/api/v1/assets",
]
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",
    "curl/7.88.1",
    "python-requests/2.31.0",
    "Wget/1.21.4",
]

_NGINX_ERROR_TYPES = ["error", "crit", "alert", "emerg"]


# ─── dataclasses ──────────────────────────────────────────────────
@dataclass
class LogEntry:
    """سجل واحد موحّد."""
    timestamp: datetime
    source_type: str
    source_name: str
    hostname: str
    message: str
    level: str = "info"
    event_id: str | None = None
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "@timestamp": self.timestamp.isoformat(),
            "soc.source_type": self.source_type,
            "soc.source_name": self.source_name,
            "host.name": self.hostname,
            "message": self.message,
            "log.level": self.level,
            "event.code": self.event_id,
            **self.extra,
        }


# ─── المولدات ──────────────────────────────────────────────────────
def _now() -> datetime:
    return datetime.now(UTC)


def generate_fake_ip() -> str:
    """عنوان IP عشوائي واقعي."""
    return f"{random.choice(['192.168', '10.', '172.16'])}.{random.randint(0,255)}.{random.randint(1,254)}"


class WindowsSecurityGenerator:
    """مولد سجلات Windows Security."""

    def generate(self) -> LogEntry:
        event_id = random.choice(list(_WINDOWS_EVENT_CODES.keys()))
        event_desc = _WINDOWS_EVENT_CODES[event_id]

        if event_id in ("4624", "4625"):
            msg = f"Logon attempt: User={random.choice(_USERS)} SourceIP={generate_fake_ip()} LogonType={random.randint(2,12)}"
        elif event_id == "4672":
            msg = f"Special privileges assigned: User={random.choice(_USERS)} Privileges=SeSecurityPrivilege, SeBackupPrivilege"
        elif event_id == "4719":
            msg = "Audit policy changed: Subcategory=Logon Category=System"
        elif event_id == "4720":
            msg = f"User account created: TargetAccount={random.choice(_USERS)}"
        elif event_id == "4740":
            msg = f"Account locked out: TargetAccount={random.choice(_USERS)} SourceIP={generate_fake_ip()}"
        else:
            msg = f"{event_desc}: {random.choice(_USERS)}"

        return LogEntry(
            timestamp=_now(),
            source_type="windows_security",
            source_name="Microsoft-Windows-Security-Auditing",
            hostname=random.choice(_WINDOWS_HOSTS),
            message=f"[{event_id}] {event_desc}. {msg}",
            level="info" if event_id == "4624" else "warning",
            event_id=event_id,
            extra={
                "soc.event_category": "authentication" if event_id in ("4624", "4625", "4672") else "policy_change",
                "user.name": random.choice(_USERS),
                "source.ip": generate_fake_ip(),
                "network.transport": "tcp",
            },
        )


class WindowsSystemGenerator:
    """مولد سجلات Windows System."""

    def generate(self) -> LogEntry:
        event_id = str(random.randint(1, 1000))
        messages = [
            f"Service Control Manager: The {random.choice(['Windows Update', 'W32Time', 'BITS', 'EventLog'])} service entered running state",
            f"The system time has been synchronized with {generate_fake_ip()}",
            "Disk: The driver detected a controller error on \\Device\\Harddisk0\\DR0",
            f"Application Error: {random.choice(_WINDOWS_HOSTS)} faulted in module ntdll.dll",
        ]
        return LogEntry(
            timestamp=_now(),
            source_type="windows_system",
            source_name="Microsoft-Windows-System Events",
            hostname=random.choice(_WINDOWS_HOSTS),
            message=random.choice(messages),
            level=random.choice(["info", "warning", "error"]),
            event_id=event_id,
            extra={"service.name": random.choice(["wuauserv", "EventLog", "BITS", "W32Time"])},
        )


class LinuxSyslogGenerator:
    """مولد سجلات Linux Syslog."""

    def generate(self) -> LogEntry:
        facility = random.choice(["kernel", "cron", "daemon", "lpr", "news", "uucp"])
        messages = {
            "kernel": [
                "Out of memory: Kill process 1234 (java) score 850 or sacrifice child",
                "TCP: time wait bucket table overflow (CTnetisn: 16)",
                "EXT4-fs: mounted filesystem with ordered data mode",
                "Device {random.choice(['sd', 'nvme'])}{random.choice(['a', 'b'])} did not respond within timeout",
            ],
            "cron": [
                "(root) CMD (/usr/lib/sa/sa1 1 1)",
                "(jsmith) CMD (/usr/bin/backup.sh)",
                "(root) CMD (/usr/sbin/logrotate)",
            ],
            "daemon": [
                "sshd[1234]: Server listening on 0.0.0.0 port 22.",
                "systemd[1]: Started Daily apt download activities.",
                "postfix/master[999]: daemon started",
            ],
        }
        return LogEntry(
            timestamp=_now(),
            source_type="linux_syslog",
            source_name="syslog",
            hostname=random.choice(_LINUX_HOSTS),
            message=f"{facility}: {random.choice(messages.get(facility, messages['daemon']))}",
            level=random.choice(["info", "warning", "error"]),
            extra={"syslog.facility": facility, "process.name": random.choice(["cron", "sshd", "systemd", "postfix"])},
        )


class LinuxAuthGenerator:
    """مولد سجلات Linux Authentication (Auth/Authpriv)."""

    def generate(self) -> LogEntry:
        event_type = random.choice(["ssh", "sudo", "pam", "login"])
        messages = {
            "ssh": [
                f"Accepted {'password' if random.random() > 0.3 else 'publickey'} for {random.choice(_USERS)} from {generate_fake_ip()} port {random.randint(40000, 60000)}",
                f"Failed password for {random.choice(_USERS)} from {generate_fake_ip()} port {random.randint(40000, 60000)} ssh2",
                f"Disconnected from user {random.choice(_USERS)} {generate_fake_ip()} port {random.randint(40000, 60000)}",
            ],
            "sudo": [
                f"{random.choice(_USERS)} : TTY=pts/0 ; PWD=/home/{random.choice(_USERS)} ; USER=root ; COMMAND={random.choice(_SUDO_COMMANDS)}",
                f"{random.choice(_USERS)} is not in the sudoers file. This incident will be reported.",
                "USER=root ; COMMAND=/bin/bash -i",
            ],
            "pam": [
                f"authentication failure; logname= uid={random.randint(1000,65534)} euid={random.randint(1000,65534)} tty=ssh ruser= rhost={generate_fake_ip()} user={random.choice(_USERS)}",
                "session opened for user root by (uid=0)",
                "session closed for user root",
            ],
            "login": [
                f"pam_unix(login:session): session opened for user {random.choice(_USERS)} by LOGIN(uid=0)",
                f"FAILED LOGIN {random.randint(1,5)} ON {random.choice(['tty1', 'pts/0'])} FOR {random.choice(_USERS)}, Authentication failure",
            ],
        }
        msg = random.choice(messages[event_type])
        return LogEntry(
            timestamp=_now(),
            source_type="linux_auth",
            source_name="auth.log",
            hostname=random.choice(_LINUX_HOSTS),
            message=msg,
            level="warning" if "Failed" in msg or "failure" in msg or "not in the sudoers" in msg else "info",
            extra={
                "soc.event_category": event_type,
                "user.name": random.choice(_USERS),
                "source.ip": generate_fake_ip(),
            },
        )


class NetworkDeviceGenerator:
    """مولد سجلات أجهزة الشبكة (Router/Switch)."""

    def generate(self) -> LogEntry:
        event_type = random.choice(["interface", "routing", "spanning_tree", "acl"])
        messages = {
            "interface": [
                "%LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/0, changed state to up",
                "%LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to down",
                "%LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to down",
            ],
            "routing": [
                f"%BGP-5-ADJCHANGE: neighbor {generate_fake_ip()} is UP",
                f"%BGP-3-NOTIFICATION: received from neighbor {generate_fake_ip()}:/holdtime expired",
                f"%OSPF-5-ADJCHG: Process 1, Nbr {generate_fake_ip()} on GigabitEthernet0/0 from FULL to DOWN",
            ],
            "spanning_tree": [
                f"%SPANTREE-6-BLOCKPORT: Blocking Port-channel1 on VLAN{random.randint(1,100)}",
                "%SPANTREE-6-UNBLOCKPORT: Port-channel1 has become root port",
                "%SPANTREE-2-ROOTGUARD: Root guard triggered on Port-channel1",
            ],
            "acl": [
                f"%SEC-6-IPACCESSLOGP: list ACL_INBOUND denied tcp {generate_fake_ip()}(12345) -> {generate_fake_ip()}({random.choice(_PORTS)})",
                f"%PIX-6-302001: Built inbound TCP connection for fwd_out interface: {generate_fake_ip()}/{random.randint(1024,65535)} to inside:{generate_fake_ip()}/{random.choice(_PORTS)}",
            ],
        }
        return LogEntry(
            timestamp=_now(),
            source_type="network_device",
            source_name=random.choice(_NETWORK_HOSTS),
            hostname=random.choice(_NETWORK_HOSTS),
            message=random.choice(messages[event_type]),
            level="info" if "UP" in messages[event_type][0] or "unblock" in messages[event_type][0] else "warning",
            extra={
                "soc.event_category": event_type,
                "network.type": "layer3" if event_type == "routing" else "layer2",
            },
        )


class FirewallGenerator:
    """مولد سجلات الجدار الناري."""

    def generate(self) -> LogEntry:
        action = random.choice(_FIREWALL_ACTIONS)
        src_ip = generate_fake_ip()
        dst_ip = generate_fake_ip()
        port = random.choice(_PORTS)
        proto = random.choice(_PROTOCOLS)

        if action == "DROP":
            msg = f"IPTABLES DROP: IN=eth0 OUT= MAC={':'.join(f'{random.randint(0,255):02x}' for _ in range(6))} SRC={src_ip} DST={dst_ip} PROTO={proto} DPT={port}"
        elif action == "ACCEPT":
            msg = f"ACCEPT: IN=eth0 OUT= SRC={src_ip} DST={dst_ip} PROTO={proto} DPT={port} LEN={random.randint(40,1500)}"
        else:
            msg = f"{action}: SRC={src_ip} DST={dst_ip} PROTO={proto} DPT={port}"

        return LogEntry(
            timestamp=_now(),
            source_type="firewall",
            source_name="iptables",
            hostname=random.choice(_NETWORK_HOSTS),
            message=msg,
            level="warning" if action in ("DROP", "REJECT") else "info",
            extra={
                "soc.event_category": "network_traffic",
                "source.ip": src_ip,
                "destination.ip": dst_ip,
                "network.protocol": proto.lower(),
                "destination.port": port,
                "network.action": action.lower(),
            },
        )


class WebServerGenerator:
    """مولد سجلات خادم الويب (Apache/Nginx)."""

    def generate(self) -> LogEntry:
        is_access = random.random() > 0.15

        if is_access:
            src_ip = generate_fake_ip()
            method = random.choice(_HTTP_METHODS)
            path = random.choice(_HTTP_PATHS)
            code = random.choice(_HTTP_CODES)
            size = random.randint(200, 500000) if code < 400 else 0
            round(random.uniform(0.001, 2.5), 3)

            # Apache Combined Log Format
            msg = f'{src_ip} - - [{_now().strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {code} {size} "{random.choice(_HTTP_PATHS)}" "{random.choice(_USER_AGENTS)}"'
            return LogEntry(
                timestamp=_now(),
                source_type="webserver_access",
                source_name=random.choice(_WEB_SERVERS),
                hostname=random.choice(_WEB_SERVERS),
                message=msg,
                level="info",
                extra={
                    "soc.event_category": "access",
                    "source.ip": src_ip,
                    "http.request.method": method,
                    "url.path": path,
                    "http.response.status_code": code,
                    "http.response.body.bytes": size,
                },
            )
        else:
            # Nginx Error Log
            level = random.choice(_NGINX_ERROR_TYPES)
            msgs = [
                f"*{random.randint(1000,9999)} connect() failed (111: Connection refused) while connecting to upstream",
                f"*{random.randint(1000,9999)} upstream timed out (110: Connection timed out) while reading response header",
                f"*{random.randint(1000,9999)} client intended to send too large body",
                f"open() {random.choice(_HTTP_PATHS)} failed (13: Permission denied)",
            ]
            return LogEntry(
                timestamp=_now(),
                source_type="webserver_error",
                source_name=random.choice(_WEB_SERVERS),
                hostname=random.choice(_WEB_SERVERS),
                message=f'[{_now().strftime("%Y/%m/%d %H:%M:%S")}] [{level}] {random.choice(msgs)}',
                level=level,
                extra={"soc.event_category": "error"},
            )


# ─── Factory ──────────────────────────────────────────────────────
_GENERATORS = {
    "windows_security": WindowsSecurityGenerator,
    "windows_system": WindowsSystemGenerator,
    "linux_syslog": LinuxSyslogGenerator,
    "linux_auth": LinuxAuthGenerator,
    "network_device": NetworkDeviceGenerator,
    "firewall": FirewallGenerator,
    "webserver_access": WebServerGenerator,
    "webserver_error": WebServerGenerator,
}


def get_all_generators() -> list[type]:
    return list(_GENERATORS.values())


def generate_random_log() -> LogEntry:
    generator_class = random.choice(list(_GENERATORS.values()))
    return generator_class().generate()


def generate_batch(count: int = 10) -> list[dict]:
    return [generate_random_log().to_dict() for _ in range(count)]
