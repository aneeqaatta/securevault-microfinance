import os
import time
from datetime import date, datetime, timedelta
from functools import wraps

from cryptography.exceptions import InvalidTag
from flask import (
    Flask, abort, make_response, redirect, render_template, request,
    session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from audit_chain import add_entry, verify_chain
from crypto_utils import (
    decrypt_field, encrypt_field, field_context, mask_national_id,
)
from database import get_db
from permissions import has_permission
from totp import generate_secret, group, provisioning_uri, verify_code

try:                      # optional: draws the QR code on the MFA setup page
    import segno
except ImportError:       # without it, the setup key is still shown as text
    segno = None

app = Flask(__name__)
app.config.from_object("config")

# A throwaway hash, used so that "unknown username" takes as long to
# check as "wrong password" (stops username guessing by timing).
DUMMY_HASH = generate_password_hash("not-a-real-password")

LOCK_FORMAT = "%Y-%m-%d %H:%M:%S"
GENERIC_LOGIN_ERROR = (
    "Invalid username or password, or the account is temporarily locked."
)


def log_action(conn, username, role, action):
    """Record an action in the tamper-evident audit log. The caller must commit."""
    add_entry(conn, username, role, action)


def login_required(view):
    """Send visitors who are not logged in to the login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def permission_required(permission):
    """Allow the page only to roles that hold this permission."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))

            if not has_permission(session["role"], permission):
                conn = get_db()
                log_action(
                    conn, session["username"], session["role"],
                    f"Access denied: {request.method} {request.path[:80]} "
                    f"(needs {permission})",
                )
                conn.commit()
                conn.close()
                return render_template("403.html"), 403

            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.context_processor
def inject_permissions():
    """Make can('permission') available in every template."""
    def can(permission):
        return "role" in session and has_permission(session["role"], permission)
    return {"can": can}


MFA_PENDING_SECONDS = 300   # time allowed between the password and the code


def totp_context(user_id):
    """Binds an encrypted MFA secret to its owner."""
    return f"users:{user_id}:totp_secret"


def qr_code_uri(text):
    """The QR code as an inline image address, or None if it cannot be made."""
    if segno is None:
        return None
    try:
        return segno.make_qr(text, error="m").svg_data_uri(
            scale=5, border=2, dark="#0b1f3a"
        )
    except Exception:
        return None


def account_is_locked(user, now):
    return bool(
        user["locked_until"]
        and now < datetime.strptime(user["locked_until"], LOCK_FORMAT)
    )


def pending_mfa_user(conn):
    """The user who has passed the password step and now owes a code, or None.
    This state grants NO access to any page."""
    user_id = session.get("mfa_user_id")
    started = session.get("mfa_started", 0)
    if not user_id or time.time() - started > MFA_PENDING_SECONDS:
        return None
    return conn.execute(
        "SELECT id, username, role, status, failed_attempts, locked_until, "
        "customer_id, mfa_enabled, totp_secret_enc, last_totp_step "
        "FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()


def finish_login(conn, user):
    """Both factors passed: start the real session. The caller must commit."""
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["customer_id"] = user["customer_id"]
    session.permanent = True

    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (user["id"],),
    )
    log_action(conn, user["username"], user["role"], "Logged in (password + MFA)")


def record_failed_code(conn, user, now):
    """A wrong MFA code counts toward the same lockout as a wrong password.
    Returns True if this attempt locked the account. The caller must commit."""
    attempts = user["failed_attempts"] + 1
    if attempts >= app.config["MAX_FAILED_LOGINS"]:
        until = now + timedelta(minutes=app.config["LOCKOUT_MINUTES"])
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
            (until.strftime(LOCK_FORMAT), user["id"]),
        )
        log_action(
            conn, user["username"], user["role"],
            "Account locked after repeated failed logins",
        )
        return True

    conn.execute(
        "UPDATE users SET failed_attempts = ? WHERE id = ?",
        (attempts, user["id"]),
    )
    log_action(conn, user["username"], user["role"], "Failed MFA code")
    return False


def load_customer(conn, customer_id, show_full_id):
    """Fetch one customer and decrypt the protected fields.

    If a stored value fails its integrity check (it was changed, moved to another
    record, or the key is wrong), the page still loads: decrypt_ok is False and the
    protected fields are left out. Returns None if the customer does not exist.
    """
    row = conn.execute(
        "SELECT * FROM customers WHERE id = ?", (customer_id,)
    ).fetchone()
    if row is None:
        return None

    customer = {key: row[key] for key in ("id", "name", "email", "phone", "city")}
    try:
        national_id = decrypt_field(
            row["national_id_enc"], field_context(row["id"], "national_id")
        )
        income = int(decrypt_field(
            row["monthly_income_enc"], field_context(row["id"], "monthly_income")
        ))
        customer["national_id"] = (
            national_id if show_full_id else mask_national_id(national_id)
        )
        customer["monthly_income"] = income
        customer["decrypt_ok"] = True
    except (InvalidTag, ValueError):
        customer["national_id"] = None
        customer["monthly_income"] = None
        customer["decrypt_ok"] = False
    return customer


@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
    # Customers have their own page instead of the staff dashboard.
    if session["role"] == "Customer":
        return redirect(url_for("my_account"))

    conn = get_db()

    total_customers = conn.execute(
        "SELECT COUNT(*) FROM customers"
    ).fetchone()[0]

    status_rows = conn.execute(
        "SELECT status, COUNT(*) AS n FROM loans GROUP BY status"
    ).fetchall()
    counts = {row["status"]: row["n"] for row in status_rows}

    recent_activity = conn.execute(
        "SELECT created_at AS time, username AS user, action "
        "FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 5"
    ).fetchall()

    conn.close()

    stats = {
        "total_customers": total_customers,
        "total_applications": sum(counts.values()),
        "pending": counts.get("Pending", 0),
        "approved": counts.get("Approved", 0),
        "rejected": counts.get("Rejected", 0),
    }

    return render_template(
        "dashboard.html", stats=stats, recent_activity=recent_activity
    )


@app.route("/my-account")
@permission_required("customer.view_own")
def my_account():
    # The customer ID comes from the signed session, never from the URL.
    customer_id = session.get("customer_id")
    if not customer_id:
        abort(404)

    conn = get_db()
    customer = load_customer(conn, customer_id, show_full_id=True)
    if customer is None:
        conn.close()
        abort(404)

    my_loans = conn.execute(
        "SELECT * FROM loans WHERE customer_id = ? ORDER BY applied_on DESC",
        (customer_id,),
    ).fetchall()

    log_action(
        conn, session["username"], session["role"], "Viewed own account"
    )
    if not customer["decrypt_ok"]:
        log_action(
            conn, session["username"], session["role"],
            f"Decryption check FAILED for customer {customer_id}: "
            "stored data may have been altered",
        )
    conn.commit()
    conn.close()

    return render_template("my_account.html", customer=customer, loans=my_loans)


@app.route("/customers")
@permission_required("customers.view")
def customers():
    query = request.args.get("q", "").strip()

    # The list never touches the encrypted columns: nothing sensitive is
    # decrypted until someone opens a single record.
    columns = "id, name, email, phone, city"
    conn = get_db()
    if query:
        like = f"%{query}%"
        rows = conn.execute(
            f"SELECT {columns} FROM customers "
            "WHERE name LIKE ? OR id LIKE ? OR email LIKE ? OR city LIKE ? "
            "ORDER BY id",
            (like, like, like, like),
        ).fetchall()
    else:
        rows = conn.execute(
            f"SELECT {columns} FROM customers ORDER BY id"
        ).fetchall()
    conn.close()

    return render_template("customers.html", customers=rows, query=query)


@app.route("/customers/<customer_id>")
@permission_required("customers.view")
def customer_detail(customer_id):
    show_full_id = has_permission(session["role"], "customers.view_full_id")

    conn = get_db()
    customer = load_customer(conn, customer_id, show_full_id)
    if customer is None:
        conn.close()
        abort(404)

    level = "full ID" if show_full_id else "ID masked"
    log_action(
        conn, session["username"], session["role"],
        f"Viewed customer record {customer_id} ({level})",
    )
    if not customer["decrypt_ok"]:
        log_action(
            conn, session["username"], session["role"],
            f"Decryption check FAILED for customer {customer_id}: "
            "stored data may have been altered",
        )
    conn.commit()
    conn.close()

    return render_template("customer_detail.html", customer=customer)


@app.route("/loans")
@permission_required("loans.view_all")
def loans():
    status = request.args.get("status", "").strip()
    if status not in ("Pending", "Approved", "Rejected"):
        status = ""  # ignore anything unexpected and show all

    sql = (
        "SELECT loans.*, customers.name AS customer_name "
        "FROM loans JOIN customers ON loans.customer_id = customers.id"
    )
    params = ()
    if status:
        sql += " WHERE loans.status = ?"
        params = (status,)
    sql += " ORDER BY loans.id"

    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()

    return render_template("loans.html", loans=rows, status=status)


@app.route("/loans/<int:loan_id>/decision", methods=["POST"])
@permission_required("loans.decide")
def loan_decision(loan_id):
    decision = request.form.get("decision")

    # Never trust form data: only accept the two values we expect.
    if decision not in ("Approved", "Rejected"):
        abort(400)

    conn = get_db()

    loan = conn.execute(
        "SELECT id FROM loans WHERE id = ?", (loan_id,)
    ).fetchone()
    if loan is None:
        conn.close()
        abort(404)

    # "AND status = 'Pending'" means a loan that was already decided can
    # never be changed, even if someone sends the request by hand.
    cur = conn.execute(
        "UPDATE loans SET status = ?, decided_by = ?, decided_on = ? "
        "WHERE id = ? AND status = 'Pending'",
        (decision, session["user_id"], date.today().isoformat(), loan_id),
    )

    # Only log if a row really changed.
    if cur.rowcount == 1:
        log_action(
            conn, session["username"], session["role"],
            f"{decision} loan #{loan_id}",
        )

    conn.commit()
    conn.close()

    return redirect(url_for("loans"))


@app.route("/audit")
@permission_required("audit.view")
def audit():
    conn = get_db()

    decisions = conn.execute(
        "SELECT loans.id, customers.name AS customer_name, loans.amount, "
        "loans.applied_on, loans.status "
        "FROM loans JOIN customers ON loans.customer_id = customers.id "
        "WHERE loans.status != 'Pending' ORDER BY loans.id"
    ).fetchall()

    activity = conn.execute(
        "SELECT id, created_at AS time, username AS user, role, action "
        "FROM audit_logs ORDER BY created_at DESC, id DESC"
    ).fetchall()

    # Check the whole hash chain every time the page is opened.
    ok, bad_id, message = verify_chain(conn)

    conn.close()

    integrity = {"ok": ok, "bad_id": bad_id, "message": message}
    return render_template(
        "audit.html", decisions=decisions, activity=activity, integrity=integrity
    )


@app.route("/users")
@permission_required("users.view")
def users():
    conn = get_db()
    rows = conn.execute(
        "SELECT username, full_name, role, status FROM users ORDER BY id"
    ).fetchall()
    conn.close()

    return render_template("users.html", users=rows)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            error = "Please enter both your username and password."
        else:
            conn = get_db()
            user = conn.execute(
                "SELECT id, username, role, status, password_hash, "
                "failed_attempts, locked_until, customer_id, mfa_enabled "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            now = datetime.now()
            is_locked = bool(
                user and user["locked_until"]
                and now < datetime.strptime(user["locked_until"], LOCK_FORMAT)
            )

            # Always do one hash check, whether or not the user exists.
            hash_to_check = (
                user["password_hash"]
                if user and user["password_hash"]
                else DUMMY_HASH
            )
            password_ok = check_password_hash(hash_to_check, password)

            # Success: right password, active account, not locked.
            if user and password_ok and user["status"] == "Active" and not is_locked:
                # The password is right, but the login is NOT finished until
                # the MFA code is accepted. The failure counter is not reset
                # here, so guessing codes cannot be restarted by re-entering
                # the password.
                session.clear()
                session["mfa_user_id"] = user["id"]
                session["mfa_started"] = int(time.time())
                log_action(
                    conn, user["username"], user["role"],
                    "Password accepted, waiting for MFA code",
                )
                conn.commit()
                conn.close()
                if user["mfa_enabled"]:
                    return redirect(url_for("mfa_verify"))
                return redirect(url_for("mfa_setup"))

            # Failure: record what kind it was.
            if is_locked:
                log_action(
                    conn, user["username"], user["role"],
                    "Login blocked: account is locked",
                )
            elif user and not password_ok:
                attempts = user["failed_attempts"] + 1
                if attempts >= app.config["MAX_FAILED_LOGINS"]:
                    until = now + timedelta(minutes=app.config["LOCKOUT_MINUTES"])
                    conn.execute(
                        "UPDATE users SET failed_attempts = 0, locked_until = ? "
                        "WHERE id = ?",
                        (until.strftime(LOCK_FORMAT), user["id"]),
                    )
                    log_action(
                        conn, user["username"], user["role"],
                        "Account locked after repeated failed logins",
                    )
                else:
                    conn.execute(
                        "UPDATE users SET failed_attempts = ? WHERE id = ?",
                        (attempts, user["id"]),
                    )
                    log_action(
                        conn, user["username"], user["role"],
                        "Failed login attempt",
                    )
            else:
                # Unknown username, or a disabled account.
                who = user["username"] if user else username[:50]
                role = user["role"] if user else "Unknown"
                log_action(conn, who, role, "Failed login attempt")

            conn.commit()
            conn.close()
            error = GENERIC_LOGIN_ERROR

    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    username = session.get("username")
    role = session.get("role")

    if username:
        conn = get_db()
        log_action(conn, username, role, "Logged out")
        conn.commit()
        conn.close()

    session.clear()
    return redirect(url_for("login"))


@app.route("/login/mfa", methods=["GET", "POST"])
def mfa_verify():
    conn = get_db()
    user = pending_mfa_user(conn)
    now = datetime.now()
    if user is None or user["status"] != "Active" or account_is_locked(user, now):
        conn.close()
        session.clear()
        return redirect(url_for("login"))
    if not user["mfa_enabled"]:
        conn.close()
        return redirect(url_for("mfa_setup"))

    error = None
    if request.method == "POST":
        code = request.form.get("code", "").replace(" ", "")
        secret = decrypt_field(user["totp_secret_enc"], totp_context(user["id"]))
        step = verify_code(secret, code, user["last_totp_step"])

        if step is not None:
            conn.execute(
                "UPDATE users SET last_totp_step = ? WHERE id = ?",
                (step, user["id"]),
            )
            finish_login(conn, user)
            conn.commit()
            conn.close()
            return redirect(url_for("dashboard"))

        locked = record_failed_code(conn, user, now)
        conn.commit()
        conn.close()
        if locked:
            session.clear()
            return render_template("login.html", error=GENERIC_LOGIN_ERROR)
        return render_template("mfa_verify.html", error="Invalid or expired code.")

    conn.close()
    return render_template("mfa_verify.html", error=error)


@app.route("/mfa/setup", methods=["GET", "POST"])
def mfa_setup():
    conn = get_db()
    user = pending_mfa_user(conn)
    now = datetime.now()
    if user is None or user["status"] != "Active" or account_is_locked(user, now):
        conn.close()
        session.clear()
        return redirect(url_for("login"))
    if user["mfa_enabled"]:
        conn.close()
        return redirect(url_for("mfa_verify"))

    # The secret is created once and kept ENCRYPTED until the first code proves
    # that the person's app has it.
    if user["totp_secret_enc"]:
        secret = decrypt_field(user["totp_secret_enc"], totp_context(user["id"]))
    else:
        secret = generate_secret()
        conn.execute(
            "UPDATE users SET totp_secret_enc = ? WHERE id = ?",
            (encrypt_field(secret, totp_context(user["id"])), user["id"]),
        )
        conn.commit()

    error = None
    if request.method == "POST":
        code = request.form.get("code", "").replace(" ", "")
        step = verify_code(secret, code, user["last_totp_step"])

        if step is not None:
            conn.execute(
                "UPDATE users SET mfa_enabled = 1, last_totp_step = ? WHERE id = ?",
                (step, user["id"]),
            )
            log_action(conn, user["username"], user["role"], "MFA enrolled")
            finish_login(conn, user)
            conn.commit()
            conn.close()
            return redirect(url_for("dashboard"))

        locked = record_failed_code(conn, user, now)
        conn.commit()
        if locked:
            conn.close()
            session.clear()
            return render_template("login.html", error=GENERIC_LOGIN_ERROR)
        error = "That code is not correct. Check the setup key and your phone's clock."

    conn.close()
    response = make_response(render_template(
        "mfa_setup.html",
        secret=group(secret),
        qr_uri=qr_code_uri(provisioning_uri(secret, user["username"])),
        username=user["username"],
        error=error,
    ))
    # This page shows a secret, so the browser must not keep a copy of it.
    response.headers["Cache-Control"] = "no-store"
    return response


# Security headers and no-cache rules for every response (see hardening.py).
from hardening import apply_hardening  # noqa: E402

apply_hardening(app)


if __name__ == "__main__":
    raise SystemExit("Start the site with:  python run.py")
