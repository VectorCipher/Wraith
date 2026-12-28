"""Standard-library policy checks for the CLI bootstrap."""
import os
from pathlib import Path


def marker():
    return Path.home() / ".wraith" / "local.lock"


def policy():
    lock = os.getenv("WRAITH_LOCAL_LOCK", "0")
    headless = os.getenv("WRAITH_HEADLESS", "0")
    if lock not in ("0", "1") or headless not in ("0", "1"):
        raise ValueError("Privacy flags require 0 or 1.")
    try:
        marker().lstat()
    except FileNotFoundError:
        saved = False
    else:
        saved = True
    return dict(local_lock=saved or lock == "1" or headless == "1",
                saved_lock=saved, environment_lock=lock == "1", headless=headless == "1")


def live_block():
    try:
        if policy()["local_lock"]:
            return "Local Lock blocks live commands. Use privacy status for details."
    except (OSError, RuntimeError, ValueError):
        return "Cannot verify privacy policy. Live commands blocked."
    return None
