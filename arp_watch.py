"""Watches this computer's ARP table for signs of ARP spoofing.

ARP spoofing: an attacker on the same network sends fake messages so that your
computer believes the router's IP address belongs to the ATTACKER's hardware (MAC)
address. All your traffic then flows through the attacker.

How we detect it
  1. --learn records which MAC address belongs to which IP address while the
     network is known to be clean (the baseline).
  2. While watching, if a known IP suddenly belongs to a different MAC and STAYS
     that way for CONFIRM_POLLS checks in a row, that is an ALERT.
  3. Two different IPs sharing one MAC is a WARN (sometimes innocent, for example
     a router with several addresses).
  4. A new, unknown host is only INFO.

Where we set the threshold (detection versus false alarms)
  - One odd reading is ignored (ARP tables flicker). Two in a row, about 10 seconds
    at the default interval, raises an ALERT.
  - In a 3-machine office the machines keep fixed addresses, so ANY confirmed MAC
    change of a known address deserves a look. We accept an occasional false
    alarm (for example after a network card is replaced) rather than miss a
    poisoning.

Usage
  python arp_watch.py --selftest    checks the detector on made-up data (any computer)
  python arp_watch.py --learn       record the baseline (do this on a clean network)
  python arp_watch.py               watch; ALERT and WARN go to the audit log
  python arp_watch.py --no-log      watch, printing only
"""
import ipaddress
import json
import re
import subprocess
import sys
import time
from pathlib import Path

BASELINE_FILE = Path(__file__).resolve().parent / "instance" / "arp_baseline.json"
CONFIRM_POLLS = 2        # readings in a row before a MAC change is an ALERT
INTERVAL_SECONDS = 5

ARP_LINE = re.compile(
    r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+\w+"
)


def parse_arp(text):
    """Turn the output of `arp -a` into {ip: mac}, leaving out broadcast and
    multicast entries, which are normal and uninteresting."""
    table = {}
    for line in text.splitlines():
        match = ARP_LINE.match(line)
        if not match:
            continue
        ip = match.group(1)
        mac = match.group(2).lower().replace("-", ":")
        address = ipaddress.ip_address(ip)
        if address.is_multicast or ip == "255.255.255.255":
            continue
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e"):
            continue
        table[ip] = mac
    return table


class ArpWatcher:
    def __init__(self, baseline, confirm_polls=CONFIRM_POLLS):
        self.baseline = dict(baseline)       # ip -> mac we trust
        self.confirm = confirm_polls
        self.pending = {}                    # ip -> (suspicious mac, readings in a row)
        self.alerted = set()                 # (ip, mac) already reported
        self.warned = set()                  # (mac, ip, ip) already reported

    def check(self, current):
        """Compare one reading of the ARP table. Returns [(severity, message)]."""
        events = []

        for ip, mac in sorted(current.items()):
            trusted = self.baseline.get(ip)

            if trusted is None:                       # a host we have not seen
                self.baseline[ip] = mac
                events.append(("INFO", f"New host {ip} at {mac}"))
                continue

            if mac == trusted:                        # all normal
                self.pending.pop(ip, None)
                back = {pair for pair in self.alerted if pair[0] == ip}
                if back:
                    self.alerted -= back
                    events.append(("INFO", f"{ip} is back to its normal address {mac}"))
                continue

            seen_mac, count = self.pending.get(ip, (None, 0))
            count = count + 1 if seen_mac == mac else 1
            self.pending[ip] = (mac, count)

            if count >= self.confirm and (ip, mac) not in self.alerted:
                self.alerted.add((ip, mac))
                events.append((
                    "ALERT",
                    f"Possible ARP spoofing: {ip} was {trusted} and is now {mac} "
                    f"(seen {count} times in a row)",
                ))

        by_mac = {}
        for ip, mac in current.items():
            by_mac.setdefault(mac, []).append(ip)
        for mac, ips in by_mac.items():
            if len(ips) > 1:
                key = (mac, *sorted(ips))
                if key not in self.warned:
                    self.warned.add(key)
                    events.append((
                        "WARN",
                        f"{', '.join(sorted(ips))} all share MAC {mac} "
                        "(innocent for a router with several addresses, "
                        "suspicious otherwise)",
                    ))
        return events


def read_arp_table():
    result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=15)
    return parse_arp(result.stdout)


def log_event(severity, message):
    """Write an ALERT or WARN into the tamper-evident audit log."""
    from audit_chain import add_entry
    from database import get_db

    conn = get_db()
    add_entry(conn, "arp_watch", "System", f"[{severity}] {message}"[:300])
    conn.commit()
    conn.close()


def selftest():
    sample = """
Interface: 192.168.1.20 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.30          aa-bb-cc-dd-ee-30     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
"""
    clean = {"192.168.1.1": "aa:bb:cc:dd:ee:01", "192.168.1.30": "aa:bb:cc:dd:ee:30"}
    evil = "11:22:33:44:55:66"
    passed = 0
    total = 0

    def check(label, condition):
        nonlocal passed, total
        total += 1
        passed += bool(condition)
        print(f"{'PASS' if condition else 'FAIL  <<<'}  {label}")

    print("READING THE ARP TABLE")
    check("Parses addresses and ignores broadcast and multicast",
          parse_arp(sample) == clean)

    print("\nDETECTION")
    watcher = ArpWatcher(clean)
    check("A normal table raises nothing", watcher.check(clean) == [])

    spoofed = dict(clean, **{"192.168.1.1": evil})
    first = watcher.check(spoofed)
    check("ONE odd reading is ignored (limits false alarms)", first == [])
    check("A normal reading afterwards resets the count",
          watcher.check(clean) == [] and watcher.pending == {})

    watcher.check(spoofed)
    second = watcher.check(spoofed)
    check("The same change twice in a row raises an ALERT",
          [e[0] for e in second] == ["ALERT"])
    check("The alert names the router and both addresses",
          "192.168.1.1" in second[0][1] and evil in second[0][1]
          and "aa:bb:cc:dd:ee:01" in second[0][1])
    check("The same attack is not reported again and again",
          watcher.check(spoofed) == [])
    back = watcher.check(clean)
    check("When the table returns to normal, that is reported",
          [e[0] for e in back] == ["INFO"])

    newcomer = dict(clean, **{"192.168.1.77": "aa:bb:cc:dd:ee:77"})
    events = ArpWatcher(clean).check(newcomer)
    check("A new device is INFO only, not an alert",
          [e[0] for e in events] == ["INFO"])

    twins = dict(clean, **{"192.168.1.30": clean["192.168.1.1"]})
    events = ArpWatcher(clean).check(twins)
    check("Two addresses sharing one MAC is a WARN",
          "WARN" in [e[0] for e in events])

    one_poll = ArpWatcher(clean, confirm_polls=1)
    check("The threshold is adjustable (1 reading alerts at once)",
          [e[0] for e in one_poll.check(spoofed)] == ["ALERT"])

    print("-" * 60)
    print(f"{passed} of {total} checks passed.")
    return passed == total


def main(argv):
    if "--selftest" in argv:
        sys.exit(0 if selftest() else 1)

    if "--learn" in argv:
        table = read_arp_table()
        BASELINE_FILE.parent.mkdir(exist_ok=True)
        BASELINE_FILE.write_text(json.dumps(table, indent=2))
        print(f"Baseline saved: {len(table)} hosts")
        for ip, mac in sorted(table.items()):
            print(f"  {ip:<16} {mac}")
        return

    if not BASELINE_FILE.exists():
        sys.exit("No baseline yet. On a clean network run:  python arp_watch.py --learn")

    watcher = ArpWatcher(json.loads(BASELINE_FILE.read_text()))
    log_to_db = "--no-log" not in argv
    print(f"Watching the ARP table every {INTERVAL_SECONDS}s "
          f"(alert after {CONFIRM_POLLS} readings). Press Ctrl+C to stop.")

    try:
        while True:
            for severity, message in watcher.check(read_arp_table()):
                stamp = time.strftime("%H:%M:%S")
                print(f"{stamp}  {severity:<5} {message}")
                if log_to_db and severity in ("ALERT", "WARN"):
                    log_event(severity, message)
            time.sleep(INTERVAL_SECONDS)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main(sys.argv[1:])