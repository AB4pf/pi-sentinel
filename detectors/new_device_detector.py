import json
import os
from datetime import datetime, timezone
from scapy.all import sniff, ARP

KNOWN_FILE = "/var/lib/pi-sentinel/known_devices.json"
LOG_FILE = "/var/log/pi-sentinel/events.jsonl"

def load_known():
    if os.path.exists(KNOWN_FILE):
        with open(KNOWN_FILE) as f:
            return json.load(f)
    return {}

def save_known(known):
    os.makedirs(os.path.dirname(KNOWN_FILE), exist_ok=True)
    with open(KNOWN_FILE, "w") as f:
        json.dump(known, f, indent=2)

def save_alert(event):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")
    print("ALERT saved:", event)

known = load_known()
print("Pi Sentinel: watching eth0 for new devices... known:", len(known))

def show(pkt):
    if ARP in pkt:
        mac = pkt[ARP].hwsrc
        ip = pkt[ARP].psrc
        if mac not in known:
            known[mac] = ip
            save_known(known)
            save_alert({
                "time": datetime.now(timezone.utc).isoformat(),
                "type": "new_device",
                "src_ip": ip,
                "mac": mac,
                "mitre": "T1200 Hardware Additions",
                "severity": "low",
            })

sniff(iface="eth0", prn=show, filter="arp", store=False)
