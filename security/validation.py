"""Layer 1 - Input validation: accept only the expected format (allowlist)."""
import re

USERNAME = re.compile(r"[a-z0-9_]{3,20}")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
RECORD_FILE = re.compile(r"[A-Za-z0-9_]+\.txt")


def valid_username(value):
    return USERNAME.fullmatch(value) is not None


def valid_host(value):
    return HOST.fullmatch(value) is not None


def valid_record_file(value):
    return RECORD_FILE.fullmatch(value) is not None
