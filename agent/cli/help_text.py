"""Root CLI help shared by the lightweight entry point and Typer."""

DESCRIPTION = "WRAITH Autonomous AI Penetration Testing Agent"
OFFLINE_COMMANDS = {
    "privacy": "Show privacy status, lock or unlock live CLI commands.",
    "credentials": "Set, check or remove an offline profile credential in the OS vault.",
    "providers": "List providers or inspect one provider's capabilities.",
    "profiles": "Manage offline model profiles and the preferred entry.",
    "setup": "Initialize the offline catalog and optionally choose a provider profile.",
    "doctor": "Check catalog integrity or inspect saved provider profiles offline.",
    "demo": "Try a synthetic catalog in a temporary directory.",
    "knowledge": "Inspect the offline catalog with knowledge status.",
}
COMMANDS = {
    **OFFLINE_COMMANDS,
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
