"""On/off switches for the defence layers, and the result every service returns."""
from dataclasses import dataclass

LAYER_NAMES = ["validation", "authentication", "authorization", "safe_execution"]


@dataclass
class Layers:
    validation: bool = True
    authentication: bool = True
    authorization: bool = True
    safe_execution: bool = True

    @classmethod
    def none(cls):
        return cls(False, False, False, False)

    @classmethod
    def only(cls, name):
        return cls(**{layer: layer == name for layer in LAYER_NAMES})

    @classmethod
    def without(cls, *names):
        return cls(**{layer: layer not in names for layer in LAYER_NAMES})


@dataclass
class Result:
    status: str          # ALLOWED, BLOCKED (stopped by a layer) or FAILED (no effect)
    output: str = ""     # what the user sees
    layer: str = ""      # which layer blocked the request
    executed: str = ""   # the SQL, command or path that was really used
