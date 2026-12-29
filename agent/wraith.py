#!/usr/bin/env python3
import sys
import os

# Add the current directory to sys.path so we can run directly
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Help must remain available even when optional services cannot be imported.
if __name__ == "__main__" and sys.argv[1:] in ([], ["--help"]):
    from cli.help_text import root_help

    print(root_help())
    raise SystemExit(0)

from cli.help_text import OFFLINE_COMMANDS

if __name__ == "__main__":
    from privacy import protect_cli

    protect_cli()
    # Reject extra credential arguments before Click can echo them in an error.
    if sys.argv[1] == "credentials":
        fields = [arg for arg in sys.argv[2:] if arg not in ("--json", "--help")]
        if len(fields) > 2 or any(arg.startswith("-") for arg in fields):
            raise SystemExit("Use credentials ACTION PROFILE [--json]. Never pass keys as arguments.")

if __name__ == "__main__" and sys.argv[1] in OFFLINE_COMMANDS:
    from cli.knowledge import offline_app as app
else:
    if __name__ == "__main__" and sys.argv[1] != "report":
        from privacy import live_block

        reason = live_block()
        if reason:
            raise SystemExit(reason)
    from cli.main import app

if __name__ == "__main__":
    app()
