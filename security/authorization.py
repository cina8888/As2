"""Layer 3 - Authorization: least privilege by role, plus record ownership."""

# Anything not listed here is denied
PERMISSIONS = {
    "admin": {"ping_device"},
    "doctor": {"read_record"},
    "nurse": set(),
}


def has_permission(user, action):
    return action in PERMISSIONS.get(user["role"], set())


def owns_record(user, filename, conn):
    row = conn.execute(
        "SELECT 1 FROM patients WHERE record_file = ? AND doctor_id = ?",
        (filename, user["id"]),
    ).fetchone()
    return row is not None
