"""Small, explicit execution environment for the inventory and local TLS test."""
import os


def local_tool_environment():
    # Retain binary discovery, platform loader requirements and temporary paths.
    # Diagnostics use a fixed locale so error-reason checks are reproducible.
    env = {"LC_ALL": "C"}
    for name in ("PATH", "SYSTEMROOT", "WINDIR", "PATHEXT", "TMPDIR", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value is not None:
            env[name] = value
    return env
