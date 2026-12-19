"""Audits this computer and the project against the hardening in our design.

Read-only: it changes nothing. Checks that do not apply (or need Administrator
rights) say SKIP instead of failing.

Usage:  python harden_check.py [--host 127.0.0.1] [--port 5000]
Start the site first (python run.py) so the network checks can run.
"""
import argparse
import base64
import platform
import re
import socket
import ssl
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
INSTANCE = BASE / "instance"

# The firewall rules our policy creates (the commands are in the design notes).
FIREWALL_RULES = [
    "SecureVault HTTPS (LAN only)",
    "SecureVault block SMB in",
    "SecureVault block RDP in",
    "SecureVault block Telnet in",
]
RISKY_PRINCIPALS = ["Everyone", "BUILTIN\\Users", "NT AUTHORITY\\Authenticated Users"]

results = []


def record(status, name, detail=""):
    results.append(status)
    line = f"{status:<5} {name}"
    print(line + (f"  -  {detail}" if detail else ""))


def run(command):
    """Run a command. Returns (exit code, text), or (None, reason) if it cannot run."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=20)
        return done.returncode, (done.stdout + done.stderr)
    except Exception as error:
        return None, str(error)


# ---------- parsers (kept separate so they can be tested) ----------

def parse_firewall_profiles(text):
    """Output of `netsh advfirewall show allprofiles` -> {profile: {setting: value}}"""
    profiles, current = {}, None
    for line in text.splitlines():
        line = line.strip()
        header = re.match(r"(\w+) Profile Settings:", line)
        if header:
            current = header.group(1)
            profiles[current] = {}
            continue
        if current:
            setting = re.match(r"(State|Firewall Policy)\s+(.+)$", line)
            if setting:
                profiles[current][setting.group(1)] = setting.group(2).strip()
    return profiles


def bitlocker_protection(text):
    """Output of `manage-bde -status C:` -> 'on', 'off' or None."""
    match = re.search(r"Protection Status:\s*(.+)", text)
    if not match:
        return None
    return "on" if "Protection On" in match.group(1) else "off"


def risky_acl_principals(text):
    """Output of `icacls <folder>` -> broad groups that have access."""
    return [name for name in RISKY_PRINCIPALS if name.lower() in text.lower()]


# ---------- network helpers ----------

def tls_details(host, port):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE          # our certificate is self-signed
    try:
        with socket.create_connection((host, port), timeout=4) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return tls.version(), tls.cipher()[0]
    except Exception as error:
        return None, str(error)


def live_server_header(host, port):
    import http.client
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        connection = http.client.HTTPSConnection(host, port, timeout=4, context=context)
        connection.request("GET", "/login")
        value = connection.getresponse().getheader("Server", "")
        connection.close()
        return value
    except Exception:
        return None


def answers_plain_http(host, port):
    try:
        with socket.create_connection((host, port), timeout=4) as raw:
            raw.settimeout(4)
            raw.sendall(b"GET /login HTTP/1.0\r\nHost: test\r\n\r\n")
            return raw.recv(64).startswith(b"HTTP/")
    except Exception:
        return False


# ---------- the checks ----------

def check_application():
    print("\nAPPLICATION")
    app_text = (BASE / "app.py").read_text(encoding="utf-8")
    run_file = BASE / "run.py"
    run_text = run_file.read_text(encoding="utf-8") if run_file.exists() else ""

    if "debug=True" in app_text:
        record("FAIL", "Developer mode is not hard-wired on", "app.py contains debug=True")
    elif "SECUREVAULT_DEBUG" in run_text:
        record("PASS", "Developer mode is off unless asked for",
               "run.py needs SECUREVAULT_DEBUG=1 and refuses it on network addresses")
    else:
        record("WARN", "Developer mode setting not found", "run.py is missing")

    try:
        from app import app
    except Exception as error:
        record("FAIL", "The application loads", str(error))
        return

    config = app.config
    record("PASS" if len(str(config["SECRET_KEY"])) >= 32 else "FAIL",
           "Session signing key is long and random", f"{len(str(config['SECRET_KEY']))} characters")
    record("PASS" if config["SESSION_COOKIE_SECURE"] else "FAIL",
           "Session cookie is Secure (HTTPS only)")
    record("PASS" if config["SESSION_COOKIE_HTTPONLY"] else "FAIL",
           "Session cookie is HttpOnly (scripts cannot read it)")
    record("PASS" if config["SESSION_COOKIE_SAMESITE"] else "FAIL",
           "Session cookie is SameSite", str(config["SESSION_COOKIE_SAMESITE"]))

    response = app.test_client().get("/login")
    wanted = ["Content-Security-Policy", "X-Frame-Options",
              "X-Content-Type-Options", "Referrer-Policy"]
    missing = [name for name in wanted if name not in response.headers]
    record("PASS" if not missing else "FAIL", "Security headers are sent",
           "missing: " + ", ".join(missing) if missing else "4 of 4 present")


def check_keys():
    print("\nKEYS AND SECRETS")
    for name in ("secret_key.txt", "data_key.txt", "audit_key.txt", "key.pem"):
        path = INSTANCE / name
        record("PASS" if path.exists() else "WARN", f"instance/{name} exists")

    data_key = INSTANCE / "data_key.txt"
    if data_key.exists():
        size = len(base64.urlsafe_b64decode(data_key.read_text().strip()))
        record("PASS" if size == 32 else "FAIL", "Data key is 256 bits", f"{size * 8} bits")

    gitignore = BASE / ".gitignore"
    covered = gitignore.exists() and "instance" in gitignore.read_text()
    record("PASS" if covered else "WARN", "Keys and database are kept out of version control",
           ".gitignore lists instance/" if covered else "add 'instance/' to .gitignore")

    if platform.system() == "Windows":
        code, text = run(["icacls", str(INSTANCE)])
        if code is None or code != 0:
            record("SKIP", "Only the owner can read the instance folder", "icacls could not run")
        else:
            risky = risky_acl_principals(text)
            record("PASS" if not risky else "WARN",
                   "Only the owner can read the instance folder",
                   "broad access for: " + ", ".join(risky) if risky else "no broad groups")
    else:
        record("SKIP", "Folder permissions", "Windows only")


def check_network(host, port):
    print(f"\nNETWORK EXPOSURE ({host}:{port})")
    version, detail = tls_details(host, port)
    if version is None:
        if answers_plain_http(host, port):
            record("FAIL", "Traffic is encrypted", "the site answers in PLAIN HTTP (demo mode?)")
        else:
            record("SKIP", "Traffic is encrypted", f"site not reachable: {detail}")
        return

    record("PASS" if version in ("TLSv1.3", "TLSv1.2") else "FAIL",
           "Modern TLS is used", f"{version}, {detail}")
    record("FAIL" if answers_plain_http(host, port) else "PASS",
           "The site does not answer in plain HTTP")

    header = live_server_header(host, port)
    if header is not None:
        leaks = "werkzeug" in header.lower() or "python" in header.lower()
        record("WARN" if leaks else "PASS",
               "The site does not advertise its software versions",
               f"Server: {header}" if header else "no Server header")


def check_windows():
    print("\nWINDOWS ENDPOINT")
    if platform.system() != "Windows":
        record("SKIP", "Windows checks", "this is not a Windows computer")
        return

    code, text = run(["netsh", "advfirewall", "show", "allprofiles"])
    if code != 0:
        record("SKIP", "Windows Firewall", "netsh could not run")
    else:
        profiles = parse_firewall_profiles(text)
        off = [name for name, s in profiles.items() if s.get("State") != "ON"]
        record("PASS" if profiles and not off else "FAIL",
               "Firewall is ON for every profile", "off: " + ", ".join(off) if off else "")
        loose = [name for name, s in profiles.items()
                 if not s.get("Firewall Policy", "").startswith("BlockInbound")]
        record("PASS" if profiles and not loose else "WARN",
               "Inbound traffic is blocked by default",
               "not blocked on: " + ", ".join(loose) if loose else "")

    for rule in FIREWALL_RULES:
        code, text = run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule}"])
        found = code == 0 and "Rule Name" in text
        record("PASS" if found else "WARN", f"Firewall rule: {rule}",
               "" if found else "not created yet")

    code, text = run(["powershell", "-NoProfile", "-Command",
                      "(Get-MpComputerStatus).RealTimeProtectionEnabled"])
    if code != 0:
        record("SKIP", "Antivirus real-time protection", "Windows Defender not readable")
    else:
        record("PASS" if text.strip() == "True" else "FAIL",
               "Antivirus real-time protection is on")

    code, text = run(["manage-bde", "-status", "C:"])
    state = bitlocker_protection(text) if code == 0 else None
    if state is None:
        record("SKIP", "Disk encryption (BitLocker)", "needs an Administrator terminal")
    else:
        record("PASS" if state == "on" else "WARN", "Disk encryption (BitLocker) is on")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    check_application()
    check_keys()
    check_network(args.host, args.port)
    check_windows()

    print("-" * 70)
    counts = {s: results.count(s) for s in ("PASS", "WARN", "FAIL", "SKIP")}
    print("  ".join(f"{name}: {n}" for name, n in counts.items()))
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()