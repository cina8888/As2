"""Layer 2 - Authentication: salted password hashing and account lockout."""
import hashlib
import hmac
import os
import time

MAX_ATTEMPTS = 5
LOCK_SECONDS = 60

_failures = {}  # username -> (number of failures, time of the last failure)


def _scrypt(password, salt):
    # scrypt is slow and memory-hard, which makes offline guessing expensive
    return hashlib.scrypt(
        password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024
    )


def hash_password(password):
    salt = os.urandom(16)
    return salt.hex() + "$" + _scrypt(password, salt).hex()


def verify_password(password, stored):
    salt, expected = stored.split("$")
    actual = _scrypt(password, bytes.fromhex(salt))
    # compare_digest takes constant time, so timing does not leak the hash
    return hmac.compare_digest(actual, bytes.fromhex(expected))


def is_locked(username):
    count, last = _failures.get(username, (0, 0))
    if count and time.monotonic() - last >= LOCK_SECONDS:
        del _failures[username]
        return False
    return count >= MAX_ATTEMPTS


def record_failure(username):
    count, _ = _failures.get(username, (0, 0))
    _failures[username] = (count + 1, time.monotonic())


def clear_failures(username=None):
    if username is None:
        _failures.clear()
    else:
        _failures.pop(username, None)
