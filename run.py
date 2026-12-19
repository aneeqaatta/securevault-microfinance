"""Starts SecureVault. Settings come from environment variables:

  SECUREVAULT_HOST   address to listen on. Default 127.0.0.1 = this computer only.
                     Use 0.0.0.0 to let the other office machines connect.
  SECUREVAULT_PORT   port number (default 5000)
  SECUREVAULT_HTTP   1 = plain HTTP, ONLY for the packet-capture demo
  SECUREVAULT_DEBUG  1 = developer mode (auto-reload, detailed error pages).
                     Never on an address other people can reach: the debugger
                     lets anyone who gets in run code on this computer.

Usage:  python run.py
"""
import os

from werkzeug.serving import WSGIRequestHandler

from app import app

# The built-in server announces "Werkzeug/x.y Python/3.z" on every response, which
# tells an attacker exactly which versions to look up weaknesses for.
WSGIRequestHandler.server_version = "SecureVault"
WSGIRequestHandler.sys_version = ""


def read_settings(env):
    host = env.get("SECUREVAULT_HOST", "127.0.0.1")
    port = int(env.get("SECUREVAULT_PORT", "5000"))
    debug = env.get("SECUREVAULT_DEBUG") == "1"
    http_only = env.get("SECUREVAULT_HTTP") == "1"

    if debug and host not in ("127.0.0.1", "localhost"):
        raise SystemExit(
            "Refusing to start: developer mode (SECUREVAULT_DEBUG=1) lets anyone "
            "who can reach the page run code on this computer. Use it only with "
            "the default address 127.0.0.1."
        )
    return host, port, debug, http_only


def main():
    host, port, debug, http_only = read_settings(os.environ)

    if http_only:
        app.config["SESSION_COOKIE_SECURE"] = False
        print("WARNING: plain HTTP demo mode. Traffic is NOT encrypted.")
        app.run(host=host, port=port, debug=debug)
        return

    cert, key = app.config["TLS_CERT"], app.config["TLS_KEY"]
    if not (cert.exists() and key.exists()):
        raise SystemExit("No certificate found. Run:  python make_cert.py")
    app.run(host=host, port=port, debug=debug,
            ssl_context=(str(cert), str(key)))


if __name__ == "__main__":
    main()