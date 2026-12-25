"""The hospital application: login, device ping and patient record reader.

Each service passes the request through the enabled layers in the same order.
With every layer off, the service is deliberately VULNERABLE (local demo only).
"""
import sqlite3
import subprocess

from database import BASE_DIR, get_connection
from security import authentication, authorization, safe_execution, validation
from security.audit_log import log_event
from security.layers import Result

RECORDS_DIR = BASE_DIR / "data" / "records"


# ---------- Login (targets: SQL injection, brute force) ----------
def login(username, password, layers):
    result = _login(username, password, layers)
    log_event(username, "login", "", result)
    return result


def _login(username, password, layers):
    if layers.validation and not validation.valid_username(username):
        return Result("BLOCKED", "Invalid username format", "validation")

    if layers.authentication and authentication.is_locked(username):
        return Result("BLOCKED", "Account temporarily locked", "authentication")

    # With hashing, the password is checked in Python and not in the SQL query
    conditions = {"username": username}
    if not layers.authentication:
        conditions["password"] = password

    conn = get_connection()
    try:
        if layers.safe_execution:
            row, query = safe_execution.find_user(conn, conditions)
        else:
            row, query = _find_user_vulnerable(conn, conditions)
    except sqlite3.Error as error:
        return Result("FAILED", f"Database error: {error}")
    finally:
        conn.close()

    if layers.authentication:
        if row is None or not authentication.verify_password(password, row[3]):
            authentication.record_failure(username)
            row = None
        else:
            authentication.clear_failures(username)

    if row is None:
        return Result("FAILED", "Invalid username or password", executed=query)
    return Result("ALLOWED", f"Logged in as {row[1]} (role: {row[2]})", executed=query)


def _find_user_vulnerable(conn, conditions):
    # VULNERABLE: user input is joined directly into the SQL string
    where = " AND ".join(f"{column} = '{value}'" for column, value in conditions.items())
    query = f"SELECT id, username, role, password_hash FROM users WHERE {where}"
    return conn.execute(query).fetchone(), query


# ---------- Device ping (target: shell injection) ----------
def ping_device(user, host, layers):
    result = _ping_device(user, host, layers)
    log_event(user["username"], "ping_device", host, result)
    return result


def _ping_device(user, host, layers):
    if layers.validation and not validation.valid_host(host):
        return Result("BLOCKED", "Invalid host format", "validation")

    if layers.authorization and not authorization.has_permission(user, "ping_device"):
        return Result("BLOCKED", "Permission denied", "authorization")

    try:
        if layers.safe_execution:
            output, command = safe_execution.ping(host, BASE_DIR)
        else:
            output, command = _ping_vulnerable(host)
    except subprocess.TimeoutExpired:
        return Result("FAILED", "Ping timed out")
    return Result("ALLOWED", output.strip(), executed=command)


def _ping_vulnerable(host):
    # VULNERABLE: the shell interprets & and | inside the user input
    command = f"ping {safe_execution.COUNT_FLAG} 1 {host}"
    done = subprocess.run(command, shell=True, capture_output=True, text=True,
                          errors="replace", timeout=15, cwd=BASE_DIR)
    return done.stdout + done.stderr, command


# ---------- Patient record reader (target: path traversal) ----------
def read_record(user, filename, layers):
    result = _read_record(user, filename, layers)
    log_event(user["username"], "read_record", filename, result)
    return result


def _read_record(user, filename, layers):
    if layers.validation and not validation.valid_record_file(filename):
        return Result("BLOCKED", "Invalid file name", "validation")

    if layers.authorization:
        conn = get_connection()
        allowed = (authorization.has_permission(user, "read_record")
                   and authorization.owns_record(user, filename, conn))
        conn.close()
        if not allowed:
            return Result("BLOCKED", "Permission denied", "authorization")

    if layers.safe_execution:
        path = safe_execution.resolve_inside(RECORDS_DIR, filename)
        if path is None:
            return Result("BLOCKED", "Path is outside the records folder", "safe_execution")
    else:
        # VULNERABLE: "../" can leave the records folder
        path = RECORDS_DIR / filename

    try:
        return Result("ALLOWED", path.read_text(encoding="utf-8").strip(), executed=str(path))
    except OSError:
        return Result("FAILED", "File not found")
