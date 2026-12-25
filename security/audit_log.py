"""Layer 5 - Audit log: always on. It detects and records, it does not block."""
import json
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "audit.log"


def log_event(username, action, target, result):
    """Passwords are never logged. JSON escapes newlines, so entries cannot be forged."""
    LOG_FILE.parent.mkdir(exist_ok=True)
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "user": username,
        "action": action,
        "target": target,
        "status": result.status,
        "layer": result.layer,
    }
    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(entry) + "\n")
