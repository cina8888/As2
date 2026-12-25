"""Attack 1 - SQL injection against the login service."""
from attacks.common import Case, was_allowed
from security.authentication import hash_password
from services import login

TITLE = "SQL Injection"
STRIDE = "Spoofing, Tampering, Information disclosure"


def _case(name, username, password):
    return Case(name, f"username={username}  password={password}",
                lambda layers: login(username, password, layers), was_allowed)


def cases():
    # The attacker makes the database return a hash that the attacker created
    own_hash = hash_password("attacker")
    union = f"nobody' UNION SELECT 1, 'admin', 'admin', '{own_hash}' --"
    return [
        _case("Comment out the password check", "admin' --", "wrong"),
        _case("Always-true condition in username", "' OR '1'='1' --", "wrong"),
        _case("Always-true condition in password", "admin", "' OR '1'='1"),
        _case("UNION with attacker-made hash", union, "attacker"),
    ]
