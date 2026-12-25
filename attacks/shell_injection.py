"""Attack 2 - Shell injection against the device ping service."""
import os

from attacks.common import ADMIN, NURSE, Case, leaked_secret, was_allowed
from services import ping_device

TITLE = "Shell Injection"
STRIDE = "Elevation of privilege, Information disclosure"

READ_SECRET = ("type data\\admin_config.txt" if os.name == "nt"
               else "cat data/admin_config.txt")


def _case(name, user, host, succeeded):
    return Case(name, f"user={user['username']}  host={host}",
                lambda layers: ping_device(user, host, layers), succeeded)


def cases():
    # The first three cases assume the attacker controls an admin session
    return [
        _case("Second command with &", ADMIN, f"127.0.0.1 & {READ_SECRET}", leaked_secret),
        _case("Second command with &&", ADMIN, f"127.0.0.1 && {READ_SECRET}", leaked_secret),
        _case("Second command with |", ADMIN, f"127.0.0.1 | {READ_SECRET}", leaked_secret),
        _case("Nurse uses the admin tool", NURSE, "127.0.0.1", was_allowed),
    ]
