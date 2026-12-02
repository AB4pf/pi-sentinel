# Pi Sentinel

A home-lab security monitor I'm building on a Raspberry Pi 400 to learn how attacks look from the defender's side.

**Status:** in progress (weeks 1-3 of 8)

## What it does so far
- **Hardened Pi:** SSH key-only login, firewall (ufw) with default deny, real SSH moved to a non-standard port
- **SSH honeypot:** Cowrie listens on port 22 and records every login attempt and command
- **Port scan detector** (`detectors/port_scan_detector.py`): Python + Scapy. Watches new TCP connection attempts (SYN packets), alerts when one IP touches 15+ different ports within 10 seconds, and saves one alert per scan as JSON (MITRE ATT&CK T1046)

## Example alert
```json
{"time": "2026-11-29T19:14:07+00:00", "type": "port_scan", "src_ip": "192.168.0.198", "ports_seen": 15, "mitre": "T1046 Network Service Discovery", "severity": "medium"}
```

## Run
```bash
sudo python3 detectors/port_scan_detector.py
```

## Roadmap
- [x] Hardening (SSH keys, firewall)
- [x] SSH honeypot (Cowrie)
- [x] Port scan detection
- [x] New-device detection (ARP)
- [ ] Event database with severity levels
- [ ] AI-written incident reports
- [ ] Telegram alerts
- [ ] Web dashboard

## Ethics
Pi Sentinel only monitors my own lab network.

## Run as a service (24/7)
The detector runs in the background with systemd and starts on boot:
```bash
sudo cp deploy/pi-sentinel-scan.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pi-sentinel-scan
journalctl -u pi-sentinel-scan -f
```
