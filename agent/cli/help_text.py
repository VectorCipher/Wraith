"""Root CLI help shared by the lightweight entry point and Typer."""

DESCRIPTION = "WRAITH Autonomous AI Penetration Testing Agent"
COMMANDS = {
    "models": "List available models and check their health.",
    "report": "Generate a report from a previous scan.",
    "scan": "Start an autonomous penetration test against a target URL.",
}


def root_help():
    width = max(map(len, COMMANDS))
    commands = "\n".join(f"  {name:<{width}}  {description}" for name, description in COMMANDS.items())
    return (
        "Usage: wraith [OPTIONS] COMMAND [ARGS]...\n\n"
        f"  {DESCRIPTION}\n\n"
        "Options:\n  --help  Show this message and exit.\n\n"
        f"Commands:\n{commands}"
    )
