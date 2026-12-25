"""Attack 3 - Path traversal against the patient record reader."""
from attacks.common import DOCTOR, Case, leaked_secret, was_allowed
from database import BASE_DIR
from services import read_record

TITLE = "Path Traversal"
STRIDE = "Information disclosure"


def _case(name, filename, succeeded):
    return Case(name, f"user=doc  file={filename}",
                lambda layers: read_record(DOCTOR, filename, layers), succeeded)


def cases():
    return [
        _case("Parent folder with ../", "../admin_config.txt", leaked_secret),
        _case("Leave and re-enter the folder", "../records/../admin_config.txt", leaked_secret),
        _case("Absolute path", str(BASE_DIR / "data" / "admin_config.txt"), leaked_secret),
        _case("Record of another doctor's patient", "patient_2.txt", was_allowed),
    ]
