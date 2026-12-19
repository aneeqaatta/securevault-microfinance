"""Tests the hardening: security headers, safe start-up rules, and the parsers
used by harden_check.py. Runs on a temporary copy of the database.
Usage:  python test_hardening.py
"""
import shutil
import sys
import tempfile
import time
from pathlib import Path

import database

tmp_dir = tempfile.mkdtemp()
tmp_db = Path(tmp_dir) / "test.db"
shutil.copy(database.DB_PATH, tmp_db)
database.DB_PATH = tmp_db

from app import app  # noqa: E402
from harden_check import (  # noqa: E402
    bitlocker_protection, parse_firewall_profiles, risky_acl_principals,
)
from run import read_settings  # noqa: E402

results = []


def check(label, condition):
    results.append(bool(condition))
    print(f"{'PASS' if condition else 'FAIL  <<<'}  {label}")


print("SECURITY HEADERS")
login_page = app.test_client().get("/login")
h = login_page.headers
check("Clicking-jacking blocked (X-Frame-Options: DENY)", h.get("X-Frame-Options") == "DENY")
check("File-type guessing blocked (nosniff)", h.get("X-Content-Type-Options") == "nosniff")
check("Pages cannot be framed (CSP frame-ancestors none)",
      "frame-ancestors 'none'" in h.get("Content-Security-Policy", ""))
check("Scripts only from our own site (CSP script-src 'self')",
      "script-src 'self'" in h.get("Content-Security-Policy", ""))
check("The QR code image is still allowed by the policy",
      "img-src 'self' data:" in h.get("Content-Security-Policy", ""))
check("No URLs leak to other sites (Referrer-Policy)", h.get("Referrer-Policy") == "no-referrer")

from werkzeug.serving import WSGIRequestHandler  # noqa: E402

check("The server is set not to advertise Werkzeug or Python versions",
      WSGIRequestHandler.server_version == "SecureVault"
      and WSGIRequestHandler.sys_version == "")

print("\nCACHING")
client = app.test_client()
with client.session_transaction() as sess:
    sess["user_id"], sess["username"] = 1, "officer.ahmed"
    sess["role"], sess["customer_id"] = "Loan Officer", None
check("Signed-in pages are not cached (Back button after sign-out)",
      "no-store" in client.get("/dashboard").headers.get("Cache-Control", ""))
half = app.test_client()
with half.session_transaction() as sess:
    sess["mfa_user_id"] = 1                       # password accepted, code still owed
    sess["mfa_started"] = int(time.time())
check("Half-signed-in pages are not cached either",
      "no-store" in half.get("/login/mfa").headers.get("Cache-Control", ""))

print("\nSAFE START-UP")
check("Developer mode is off by default", read_settings({})[2] is False)
check("Listens on this computer only by default", read_settings({})[0] == "127.0.0.1")
try:
    read_settings({"SECUREVAULT_DEBUG": "1", "SECUREVAULT_HOST": "0.0.0.0"})
    refused = False
except SystemExit:
    refused = True
check("Developer mode is refused on a network address", refused)
check("Developer mode is allowed on this computer only",
      read_settings({"SECUREVAULT_DEBUG": "1"})[2] is True)

print("\nAUDIT SCRIPT PARSERS")
netsh = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Firewall Policy                       AllowInbound,AllowOutbound
"""
profiles = parse_firewall_profiles(netsh)
check("Reads the firewall state of each profile",
      profiles["Domain"]["State"] == "ON" and profiles["Public"]["State"] == "OFF")
check("Reads the default inbound policy",
      profiles["Private"]["Firewall Policy"].startswith("BlockInbound")
      and profiles["Public"]["Firewall Policy"].startswith("AllowInbound"))
check("Reads BitLocker 'on'", bitlocker_protection("    Protection Status:    Protection On") == "on")
check("Reads BitLocker 'off'", bitlocker_protection("    Protection Status:    Protection Off") == "off")
check("Reads BitLocker 'unknown'", bitlocker_protection("Access is denied") is None)
check("Spots broad access to a folder",
      risky_acl_principals("instance BUILTIN\\Users:(OI)(CI)(R)\n NT AUTHORITY\\SYSTEM:(F)") == ["BUILTIN\\Users"])
check("A private folder has no broad access",
      risky_acl_principals("instance LAPTOP\\owner:(OI)(CI)(F)") == [])

passed = sum(results)
print("-" * 70)
print(f"{passed} of {len(results)} checks passed.")
shutil.rmtree(tmp_dir, ignore_errors=True)
sys.exit(0 if passed == len(results) else 1)