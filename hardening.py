"""Browser-side hardening applied to every response.

Each header closes one specific hole (see the comments), and the cache rule keeps
customer data from being left behind on a shared workstation.
"""
from flask import session

# Where the browser may load things from. The site only needs its own files,
# inline styles, and the inline QR-code image.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; "
    "frame-ancestors 'none'; "      # nobody may put our pages inside a frame
    "form-action 'self'; "          # forms may only post back to us
    "base-uri 'self'"
)


def apply_hardening(app):
    @app.after_request
    def add_security_headers(response):
        headers = response.headers
        headers["X-Content-Type-Options"] = "nosniff"     # no guessing file types
        headers["X-Frame-Options"] = "DENY"               # blocks click-jacking
        headers["Referrer-Policy"] = "no-referrer"        # no URLs leaked to others
        headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        # Pages shown to a signed-in (or half signed-in) person must not be kept
        # in the browser cache: the Back button after sign-out would show them.
        if "user_id" in session or "mfa_user_id" in session:
            headers["Cache-Control"] = "no-store"
        return response