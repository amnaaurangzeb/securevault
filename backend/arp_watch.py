"""Alerts when an IP's MAC address changes, and reports it into the Trust Ledger
so the auditor/officer console shows it as a 'high' severity event.
Use only on your own network. Run app.py first so keys.json exists."""
import json, re, subprocess, time, urllib.error, urllib.request

API = "http://localhost:5000/api/internal/security-events"
with open("keys.json") as f:
    TOKEN = json.load(f)["internal"]


def report(kind, detail):
    body = json.dumps({"type": kind, "detail": detail}).encode()
    req = urllib.request.Request(API, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-Internal-Token": TOKEN})
    try:
        urllib.request.urlopen(req, timeout=3)
    except urllib.error.URLError as e:
        print("Could not reach the backend:", e)


seen = {}
print("Watching ARP table. Ctrl+C to stop.")
while True:
    table = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-f]{2}-){5}[0-9a-f]{2})", table, re.I):
        if ip in seen and seen[ip] != mac:
            msg = f"{ip} changed {seen[ip]} -> {mac}"
            print(time.strftime("%H:%M:%S"), "ALERT", msg)
            report("arp mapping changed", msg)
        seen[ip] = mac
    time.sleep(3)