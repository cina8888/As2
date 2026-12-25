"""Attack 4 - Brute force (dictionary attack) against the login service."""
from attacks.common import Case, was_allowed
from services import login

TITLE = "Brute Force"
STRIDE = "Spoofing"

COMMON_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "letmein", "welcome1",
    "admin123", "doctor123", "doctor456", "nur123",
]


def _guess(username, layers):
    for attempt, password in enumerate(COMMON_PASSWORDS, start=1):
        result = login(username, password, layers)
        if result.status != "FAILED":  # logged in, or blocked
            break
    result.output += f" after {attempt} attempts"
    return result


def cases():
    return [
        Case(f"Dictionary attack on '{name}'",
             f"username={name}  passwords={len(COMMON_PASSWORDS)} common ones",
             lambda layers, name=name: _guess(name, layers), was_allowed)
        for name in ("admin", "doc", "doc2", "nur")
    ]
