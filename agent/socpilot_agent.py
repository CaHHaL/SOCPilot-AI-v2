#!/usr/bin/env python3
"""
SOCPilot Agent — lightweight log forwarder
===========================================
Runs on the machine you want to monitor. It tails log files, flags lines that
match suspicious patterns, and sends them to your SOCPilot server, where the AI
investigator picks them up and writes a report you can read in the dashboard.

* Python 3.8+, standard library only (nothing to pip install)
* Linux, macOS and Windows (file based logs)
* Outbound HTTPS/HTTP only - no inbound ports are opened on the monitored host

Quick start:
    python socpilot_agent.py --server http://SOCPILOT_HOST:8000 --token YOUR_TOKEN \\
        --watch /var/log/auth.log --watch /var/log/syslog

Test your connection without watching anything:
    python socpilot_agent.py --server http://SOCPILOT_HOST:8000 --token YOUR_TOKEN --test

For full Windows Event Log / file-integrity coverage use the Wazuh agent instead
(see the Setup guide) - SOCPilot ingests both through the same server.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import signal
import socket
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional, Tuple

__version__ = "1.0.0"

# (rule id, title, severity 1-15, compiled regex)
# Severity uses the same 1-15 scale as Wazuh; the server drops anything below
# WAZUH_MIN_ALERT_LEVEL (default 5).
RULES: List[Tuple[str, str, int, "re.Pattern[str]"]] = [
    ("ssh-fail", "SSH authentication failure", 6,
     re.compile(r"Failed password|authentication failure|Invalid user", re.I)),
    ("ssh-root", "Successful root login over SSH", 9,
     re.compile(r"Accepted (password|publickey) for root", re.I)),
    ("sudo-fail", "Failed sudo attempt", 7,
     re.compile(r"sudo:.*(authentication failure|NOT in sudoers|incorrect password)", re.I)),
    ("user-add", "New user account created", 8,
     re.compile(r"useradd\[|new user: name=|net user .* /add", re.I)),
    ("ps-enc", "Encoded PowerShell command", 10,
     re.compile(r"powershell(\.exe)?\s+.*-(enc|encodedcommand)\s", re.I)),
    ("certutil", "certutil used as downloader (LOLBin)", 10,
     re.compile(r"certutil(\.exe)?\s+.*-urlcache", re.I)),
    ("regsvr32", "regsvr32 remote scriptlet (Squiblydoo)", 11,
     re.compile(r"regsvr32(\.exe)?\s+.*/i:https?://", re.I)),
    ("mimikatz", "Credential dumping tool reference", 13,
     re.compile(r"mimikatz|sekurlsa|lsass\.dmp|procdump.*lsass", re.I)),
    ("revshell", "Possible reverse shell", 12,
     re.compile(r"(nc|ncat|netcat)\s+.*-e\s+/bin/(ba)?sh|bash -i >& /dev/tcp/|/dev/tcp/\d", re.I)),
    ("curl-pipe", "Remote script piped to shell", 9,
     re.compile(r"(curl|wget)\s+[^|]*\|\s*(ba)?sh", re.I)),
    ("log4shell", "Log4Shell / JNDI exploitation attempt", 12,
     re.compile(r"\$\{jndi:(ldap|rmi|dns)", re.I)),
    ("webshell", "Possible web shell / command injection", 9,
     re.compile(r"(cmd=|exec=)[^ ]*(whoami|/etc/passwd|cat%20)|\.php\?.*(system|passthru)\(", re.I)),
    ("kernel-oom", "Process killed / segfault", 5,
     re.compile(r"segfault at|Out of memory: Kill", re.I)),
]

IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
BURST_WINDOW_S = 60
BURST_THRESHOLD = 5      # N matches of the same rule in a window => escalate
DEDUPE_WINDOW_S = 60     # identical rule+IP is only sent once per window

_running = True


def log(msg: str) -> None:
    print(f"{datetime.now().strftime('%H:%M:%S')} [socpilot-agent] {msg}", flush=True)


def post_alert(server: str, token: str, payload: dict, timeout: int = 10) -> bool:
    """POST one alert to /webhook/generic. Returns True when the server accepted it."""
    url = server.rstrip("/") + "/webhook/generic"
    headers = {"Content-Type": "application/json", "User-Agent": f"socpilot-agent/{__version__}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode(errors="replace")
                log(f"-> {resp.status} {body[:140]}")
                return True
        except urllib.error.HTTPError as e:
            log(f"server rejected alert: HTTP {e.code} {e.read().decode(errors='replace')[:140]}")
            if e.code in (400, 401, 403, 404, 422):
                return False  # retrying will not help
        except Exception as e:  # network down, DNS, timeout...
            log(f"send failed ({e}); retry {attempt + 1}/3")
        time.sleep(2 ** attempt)
    return False


class Detector:
    """Matches lines against RULES, with burst escalation and de-duplication."""

    def __init__(self) -> None:
        self.hits: Dict[str, Deque[float]] = defaultdict(deque)
        self.last_sent: Dict[Tuple[str, str], float] = {}

    def check(self, line: str) -> Optional[Tuple[str, str, int, dict]]:
        now = time.time()
        for rule_id, title, level, rx in RULES:
            if not rx.search(line):
                continue
            ips = IPV4.findall(line)
            fields: dict = {"rule": rule_id}
            if ips:
                fields["src_ip"] = ips[0]

            q = self.hits[rule_id]
            q.append(now)
            while q and now - q[0] > BURST_WINDOW_S:
                q.popleft()
            if len(q) >= BURST_THRESHOLD:
                level = min(15, level + 4)
                title += f" (burst: {len(q)} events/{BURST_WINDOW_S}s)"
                fields["burst_count"] = len(q)

            key = (rule_id, fields.get("src_ip", ""))
            if now - self.last_sent.get(key, 0) < DEDUPE_WINDOW_S and "burst_count" not in fields:
                return None
            self.last_sent[key] = now
            return rule_id, title, level, fields
        return None


def tail_files(paths: List[str], from_start: bool):
    """Yield (path, line) for new lines in each file; survives rotation/truncation."""
    handles: Dict[str, Tuple[object, int]] = {}
    announced_missing = set()
    while _running:
        got_data = False
        for path in paths:
            try:
                st = os.stat(path)
            except OSError:
                if path not in announced_missing:
                    log(f"waiting for {path} to exist")
                    announced_missing.add(path)
                continue
            announced_missing.discard(path)
            fh, ino = handles.get(path, (None, None))
            if fh is None or st.st_ino != ino or st.st_size < fh.tell():  # new/rotated/truncated
                if fh:
                    fh.close()
                fh = open(path, "r", encoding="utf-8", errors="replace")
                if not from_start and path not in handles:
                    fh.seek(0, os.SEEK_END)
                handles[path] = (fh, st.st_ino)
                log(f"watching {path}")
            while True:  # readline (not `for line in fh`) keeps fh.tell() usable
                line = fh.readline()
                if not line:
                    break
                got_data = True
                yield path, line.rstrip("\n")
        if not got_data:
            time.sleep(1)


def main() -> int:
    ap = argparse.ArgumentParser(description="SOCPilot log-forwarding agent")
    ap.add_argument("--server", default=os.getenv("SOCPILOT_SERVER", ""),
                    help="SOCPilot server base URL, e.g. http://10.0.0.5:8000 (env SOCPILOT_SERVER)")
    ap.add_argument("--token", default=os.getenv("SOCPILOT_TOKEN", ""),
                    help="Webhook bearer token (env SOCPILOT_TOKEN)")
    ap.add_argument("--watch", action="append", default=[], metavar="FILE",
                    help="Log file to watch (repeatable). Default: common system logs")
    ap.add_argument("--host", default=os.getenv("SOCPILOT_HOSTNAME", socket.gethostname()),
                    help="Hostname to report (default: this machine)")
    ap.add_argument("--from-start", action="store_true", help="Process existing log content too")
    ap.add_argument("--dry-run", action="store_true", help="Print matches instead of sending")
    ap.add_argument("--test", action="store_true", help="Send one test alert and exit")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args()

    if not args.server and not args.dry_run:
        ap.error("--server is required (or set SOCPILOT_SERVER)")

    if args.test:
        ok = post_alert(args.server, args.token, {
            "host": args.host, "source": "socpilot-agent --test", "level": 10,
            "title": "SOCPilot agent connectivity test",
            "message": "Test event: Failed password for root from 185.220.101.34 port 4444 ssh2",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "fields": {"src_ip": "185.220.101.34"},
        })
        log("connection OK - check the dashboard in ~30s" if ok else "connection FAILED")
        return 0 if ok else 1

    watch = args.watch or (
        ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages"]
        if platform.system() != "Windows" else []
    )
    if not watch:
        ap.error("on Windows pass at least one --watch FILE")

    signal.signal(signal.SIGINT, lambda *_: globals().update(_running=False))
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: globals().update(_running=False))

    log(f"v{__version__} host={args.host} server={args.server or '(dry-run)'} files={watch}")
    det = Detector()
    for path, line in tail_files(watch, args.from_start):
        hit = det.check(line)
        if not hit:
            continue
        rule_id, title, level, fields = hit
        payload = {
            "host": args.host, "source": os.path.basename(path), "level": level,
            "title": title, "message": line[:2000], "fields": fields,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if args.dry_run:
            log(f"MATCH [{level}] {title}: {line[:160]}")
        else:
            post_alert(args.server, args.token, payload)
    log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
