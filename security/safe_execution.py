"""Layer 4 - Safe execution: input is always treated as data, never as code."""
import os
import subprocess

COUNT_FLAG = "-n" if os.name == "nt" else "-c"


def find_user(conn, conditions):
    """Parameterized query. Column names come from our code, values from the user."""
    where = " AND ".join(f"{column} = ?" for column in conditions)
    query = f"SELECT id, username, role, password_hash FROM users WHERE {where}"
    return conn.execute(query, tuple(conditions.values())).fetchone(), query


def ping(host, cwd):
    """No shell: the host is one single argument, so & and | have no meaning."""
    command = ["ping", COUNT_FLAG, "1", host]
    done = subprocess.run(command, capture_output=True, text=True, errors="replace",
                          timeout=15, cwd=cwd)
    return done.stdout + done.stderr, str(command)


def resolve_inside(folder, filename):
    """Return the real path, or None if it is outside the allowed folder."""
    path = (folder / filename).resolve()
    return path if path.is_relative_to(folder.resolve()) else None
