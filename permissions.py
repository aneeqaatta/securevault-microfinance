# The single place that says who may do what.
# Roles map to sets of permissions. Anything not listed is denied.

ROLE_PERMISSIONS = {
    "Customer": {
        "customer.view_own",
        "loans.view_own",
    },
    "Loan Officer": {
        "customers.view",
        "customers.view_full_id",   # sees the whole national ID number
        "loans.view_all",
        "loans.decide",
    },
    "Auditor": {
        "customers.view",           # sees the ID masked, income in full
        "loans.view_all",
        "audit.view",
    },
    "IT Administrator": {
        "users.view",
        "audit.view",
    },
}


def has_permission(role, permission):
    """True only if this role was explicitly given this permission."""
    return permission in ROLE_PERMISSIONS.get(role, set())