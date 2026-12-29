"""Standard-library policy checks for the CLI bootstrap."""
import os
import socket
import sys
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


def _deny_network(event, args):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.spawn",
                 "os.posix_spawn", "os.startfile", "os.fork", "os.forkpty"):
        raise PermissionError("Local Lock blocks child processes.")
    # Block before DNS or socket I/O.
    if event == "socket.__new__":
        if args[1] in (socket.AF_INET, socket.AF_INET6):
            raise PermissionError("Local Lock blocks Internet sockets.")
    elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        if args[0].family in (socket.AF_INET, socket.AF_INET6):
            raise PermissionError("Local Lock blocks Internet traffic.")
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
                   "socket.getnameinfo"):
        raise PermissionError("Local Lock blocks network access.")


def protect_cli():
    """Install once at standalone CLI startup. Audit hooks last until process exit."""
    # Reject extra credential arguments before Click can echo them in an error.
    if sys.argv[1:2] == ["credentials"]:
        fields = [arg for arg in sys.argv[2:] if arg not in ("--json", "--help")]
        if len(fields) > 2 or any(arg.startswith("-") for arg in fields):
            raise SystemExit("Use credentials ACTION PROFILE [--json]. Never pass keys as arguments.")
    if live_block():
        sys.addaudithook(_deny_network)
