"""Mask credential values before formatting terminal, file and HTML output."""
import logging
import os
import re
import sys


_FIELD = re.compile(
    r"""(?ix)(\b(?:[\w-]*?(?:api[_-]?key|token|password|passwd|secret)|
    authorization|cookie|set-cookie|sessionid)\b["']?\s*[:=]\s*)
    (?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n]+)"""
)
_BEARER = re.compile(r"(?i)\b(?:Bearer|Basic)\s+[^\s,;]+")
_USERINFO = re.compile(r"(://)[^/\s?#@]+@")
_KEY = re.compile(r"\b(?:sk-|ghp_|github_pat_|AIza|hf_)[\w-]{8,}")
_ENV_KEYS = ("OPENROUTER_API_KEY", "NVD_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
             "GEMINI_API_KEY", "GOOGLE_API_KEY", "HF_TOKEN", "GITHUB_TOKEN")


def redact(text):
    settings = getattr(sys.modules.get("config"), "settings", None)
    values = [os.getenv(key) for key in _ENV_KEYS]
    values.extend(getattr(settings, field, None) for field in ("openrouter_api_key", "nvd_api_key"))
    for value in sorted({v for v in values if isinstance(v, str) and v}, key=len, reverse=True):
        text = text.replace(value, "[REDACTED]")
    text = _USERINFO.sub(r"\1[REDACTED]@", text)
    text = _FIELD.sub(r"\1[REDACTED]", text)
    return _KEY.sub("[REDACTED]", _BEARER.sub("[REDACTED]", text))


class CredentialFilter(logging.Filter):
    def filter(self, record):
        try:
            message = redact(record.getMessage())
        except Exception:
            message = "[REDACTED]"
        # Exception objects and cached tracebacks can contain raw inputs and locals.
        if record.exc_info:
            message += " (exception details withheld)"
        record.msg, record.args = message, ()
        record.exc_info = record.exc_text = record.stack_info = None
        return True
