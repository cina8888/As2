"""Shared pieces for the attack modules."""
from dataclasses import dataclass
from typing import Callable

SECRET = "FAKE-KEY-12345"  # stored in data/admin_config.txt

ADMIN = {"id": 1, "username": "admin", "role": "admin"}
DOCTOR = {"id": 2, "username": "doc", "role": "doctor"}
NURSE = {"id": 4, "username": "nur", "role": "nurse"}


@dataclass
class Case:
    name: str
    payload: str
    run: Callable        # run(layers) -> Result
    succeeded: Callable  # succeeded(result) -> True if the attacker reached the goal


def was_allowed(result):
    return result.status == "ALLOWED"


def leaked_secret(result):
    return SECRET in result.output
