"""The one place where a customer is stored.

Every CNIC passes through here before it reaches the database:
  1. it is checked (exactly 13 digits) and put into the standard format,
  2. a keyed fingerprint is made and compared with existing customers, so the same
     CNIC cannot be registered twice,
  3. the CNIC and the income are encrypted (AES-256-GCM),
  4. only the encrypted values and the fingerprint are written.
The plain CNIC is never stored and never written into an error message.
"""
import sqlite3

from crypto_utils import (
    cnic_fingerprint, encrypt_field, field_context, format_cnic, normalize_cnic,
)


class InvalidCnicError(ValueError):
    """The CNIC is not 13 digits."""


class DuplicateCnicError(ValueError):
    """Another customer already has this CNIC."""


def add_customer(conn, customer_id, name, email, phone, city, monthly_income, national_id):
    """Store one customer. The caller must commit."""
    try:
        digits = normalize_cnic(national_id)
    except ValueError as error:
        raise InvalidCnicError(str(error)) from None

    if isinstance(monthly_income, bool) or not isinstance(monthly_income, int) \
            or monthly_income <= 0:
        raise ValueError("Monthly income must be a positive whole number.")

    fingerprint = cnic_fingerprint(digits)
    existing = conn.execute(
        "SELECT id FROM customers WHERE national_id_fp = ?", (fingerprint,)
    ).fetchone()
    if existing:
        raise DuplicateCnicError(
            f"This CNIC is already registered to customer {existing['id']}."
        )

    try:
        conn.execute(
            "INSERT INTO customers (id, name, email, phone, city, "
            "national_id_enc, national_id_fp, monthly_income_enc) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                customer_id, name, email, phone, city,
                encrypt_field(format_cnic(digits), field_context(customer_id, "national_id")),
                fingerprint,
                encrypt_field(str(monthly_income), field_context(customer_id, "monthly_income")),
            ),
        )
    except sqlite3.IntegrityError as error:
        # Two requests at the same moment: the database's UNIQUE rule is the backstop.
        if "national_id_fp" in str(error):
            raise DuplicateCnicError("This CNIC is already registered.") from None
        raise
