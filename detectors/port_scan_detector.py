import json
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from scapy.all import sniff, IP, TCP

WINDOW = 10
THRESHOLD = 15
COOLDOWN = 60
LOG_FILE = "/var/log/pi-sentinel/events.jsonl"

seen = defaultdict(list)
last_alert = {}

def save_alert(event):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")
    print("ALERT saved:", event)

def show(pkt):
    if IP in pkt and TCP in pkt and pkt[TCP].flags == "S":
        ip = pkt[IP].src
        port = pkt[TCP].dport
        now = time.time()
        seen[ip].append((now, port))
        seen[ip] = [(t, p) for (t, p) in seen[ip] if now - t <= WINDOW]
        ports = {p for (t, p) in seen[ip]}
        if len(ports) >= THRESHOLD and now - last_alert.get(ip, 0) > COOLDOWN:
            last_alert[ip] = now
            save_alert({
                "time": datetime.now(timezone.utc).isoformat(),
                "type": "port_scan",
                "src_ip": ip,
                "ports_seen": len(ports),
                "mitre": "T1046 Network Service Discovery",
                "severity": "medium",
            })

print("Pi Sentinel: watching eth0 for port scans...")
sniff(iface="eth0", prn=show, filter="tcp")
