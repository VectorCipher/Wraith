"""
WRAITH Settings Module

Loads and validates ALL application settings from environment variables.
Uses pydantic-settings to automatically read from the .env file at the
project root, with type validation, default values, and clear error
messages when required values are missing or invalid.

This is the SINGLE SOURCE OF TRUTH for runtime configuration.
No module should ever call os.getenv() directly — use settings instead.
"""

from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from utils.logger import get_logger

logger = get_logger("config.settings")


class WraithSettings(BaseSettings):
    """
    Application-wide settings loaded from environment variables.

    Pydantic-settings automatically reads from .env file and
    maps UPPER_SNAKE_CASE env vars to lower_snake_case attributes.

    """

    # -------------------------------------------------------------------
    # Pydantic-settings configuration
    # -------------------------------------------------------------------
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",              # Ignore unknown env vars silently
    )

    # -------------------------------------------------------------------
    # Ollama / LLM Settings
    # -------------------------------------------------------------------
    ollama_host: str = Field(
        default="http://localhost:11434",
        description="URL of the Ollama inference server",
    )
    ollama_timeout: int = Field(
        default=600,
        description="Timeout in seconds for LLM requests",
        ge=10,
        le=600,
    )
    ollama_think: bool = Field(
        default=False,
        description="Enable thinking/reasoning output for Ollama thinking models",
    )

    # -------------------------------------------------------------------
    # Model Names
    # These are quick-access defaults. The full model config (temperature,
    # system prompts, etc.) lives in models.yaml and is accessed via
    # get_model_config(). These env vars let you override the model NAME
    # without editing YAML.
    # -------------------------------------------------------------------
    model: str = Field(
        default="qwen3.5:4b",
        description="Ollama model name used for all AI tasks (reasoning + coding)",
    )
    llm_provider: str = Field(
        default="ollama",
        description="LLM provider: 'ollama' or 'openrouter'",
    )
    openrouter_api_key: str = Field(
        default="",
        description="API key for OpenRouter",
    )

    # -------------------------------------------------------------------
    # Go Scanner (gRPC) Settings
    # -------------------------------------------------------------------
    scanner_grpc_host: str = Field(
        default="localhost",
        description="Hostname of the Go gRPC scanner service",
    )
    scanner_grpc_port: int = Field(
        default=9090,
        description="Port of the Go gRPC scanner service",
        ge=1,
        le=65535,
    )

    # -------------------------------------------------------------------
    # Scanning Behavior
    # -------------------------------------------------------------------
    max_concurrent_requests: int = Field(
        default=50,
        description="Maximum concurrent HTTP requests during scanning",
        ge=1,
        le=500,
    )
    request_timeout: int = Field(
        default=30,
        description="Timeout in seconds for individual HTTP requests to target",
        ge=1,
        le=300,
    )
    scan_rate_limit: int = Field(
        default=100,
        description="Maximum requests per second to the target",
        ge=1,
        le=1000,
    )

    # -------------------------------------------------------------------
    # Storage
    # -------------------------------------------------------------------
    db_path: str = Field(
        default_factory=lambda: str(Path.home() / ".wraith" / "wraith.db"),
        description="Path to the SQLite database file",
    )
    report_output_dir: str = Field(
        default_factory=lambda: str(Path.home() / ".wraith" / "reports"),
        description="Directory where generated reports are saved",
    )

    # -------------------------------------------------------------------
    # v2: Memory System
    # -------------------------------------------------------------------
    chroma_path: str = Field(
        default_factory=lambda: str(Path.home() / ".wraith" / "chroma"),
        description="Directory where ChromaDB persists vector data",
    )
    skills_path: str = Field(
        default_factory=lambda: str(Path.home() / ".wraith" / "skills"),
        description="Directory where skill Markdown files are stored",
    )
    max_skill_retrieval: int = Field(
        default=10,
        description="Maximum number of skills to retrieve from memory per scan",
        ge=1,
        le=50,
    )

    # -------------------------------------------------------------------
    # v2: CVE & Exploit Feed
    # -------------------------------------------------------------------
    feed_enabled: bool = Field(
        default=False,
        description="Enable automatic CVE/exploit feed ingestion",
    )
    feed_interval_hours: int = Field(
        default=24,
        description="Hours between automatic feed ingestion cycles",
        ge=1,
        le=168,
    )
    feed_sources: str = Field(
        default="nvd,exploitdb,nuclei",
        description="Comma-separated list of feed sources to query",
    )
    nvd_api_key: str = Field(
        default="",
        description="Optional NVD API key for higher rate limits",
    )

    # -------------------------------------------------------------------
    # Logging
    # -------------------------------------------------------------------
    log_level: str = Field(
        default="INFO",
        description="Logging verbosity level",
    )
    log_file: str | None = Field(
        default=None,
        description="Optional file path for logging output",
    )

    # -------------------------------------------------------------------
    # Application Metadata
    # -------------------------------------------------------------------
    wraith_version: str = Field(
        default="0.2.0",
        description="Current WRAITH version",
    )

    # ===================================================================
    # VALIDATORS
    # ===================================================================

    @field_validator("ollama_host")
    @classmethod
    def validate_ollama_host(cls, v: str) -> str:
        """Ensure Ollama host is a valid HTTP URL."""
        v = v.strip().rstrip("/")

        if not v.startswith(("http://", "https://")):
            raise ValueError(
                f"ollama_host must start with http:// or https://, got: '{v}'"
            )

        return v

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Ensure log level is a recognized Python logging level."""
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        v = v.upper().strip()

        if v not in valid_levels:
            raise ValueError(
                f"log_level must be one of {valid_levels}, got: '{v}'"
            )

        return v

    @field_validator("db_path")
    @classmethod
    def validate_db_path(cls, v: str) -> str:
        """Expand and validate the SQLite database path."""
        v = v.strip()

        if not v:
            raise ValueError("db_path cannot be empty")

        return str(Path(v).expanduser())

    @field_validator("report_output_dir")
    @classmethod
    def validate_report_output_dir(cls, v: str) -> str:
        """Expand and validate the report output directory."""
        v = v.strip()

        if not v:
            raise ValueError("report_output_dir cannot be empty")

        return str(Path(v).expanduser())

    @field_validator("chroma_path", "skills_path")
    @classmethod
    def validate_storage_path(cls, v: str) -> str:
        """Expand and validate a persistent storage path."""
        v = v.strip()

        if not v:
            raise ValueError("storage path cannot be empty")

        return str(Path(v).expanduser())

    # ===================================================================
    # COMPUTED PROPERTIES
    # ===================================================================

    @property
    def scanner_grpc_address(self) -> str:
        """
        Full gRPC address string for connecting to the Go scanner.

        Returns:
            Address in "host:port" format — e.g. "localhost:9090"
        """
        return f"{self.scanner_grpc_host}:{self.scanner_grpc_port}"

    @property
    def ollama_api_url(self) -> str:
        """
        Full URL for the Ollama API endpoint.

        Returns:
            URL string — e.g. "http://localhost:11434/api"
        """
        return f"{self.ollama_host}/api"

    def _storage_path(self, field: str, default_name: str) -> Path:
        if field in self.model_fields_set:
            return Path(getattr(self, field)).resolve()
        return (Path.home() / ".wraith" / default_name).resolve()

    @property
    def db_full_path(self) -> Path:
        """Resolved absolute path to the SQLite database file."""
        return self._storage_path("db_path", "wraith.db")

    @property
    def report_full_path(self) -> Path:
        """Resolved absolute path to the report output directory."""
        return self._storage_path("report_output_dir", "reports")

    @property
    def chroma_full_path(self) -> Path:
        """Resolved absolute path to the ChromaDB directory."""
        return self._storage_path("chroma_path", "chroma")

    @property
    def skills_full_path(self) -> Path:
        """Resolved absolute path to the skills directory."""
        return self._storage_path("skills_path", "skills")

    # ===================================================================
    # UTILITY METHODS
    # ===================================================================

    def ensure_directories(self) -> None:
        """
        Create required directories if they don't exist.
        Called once at application startup.

        Creates:
            - Database parent directory (default: ~/.wraith/)
            - Report output directory (default: ~/.wraith/reports/)
            - ChromaDB persistence directory (default: ~/.wraith/chroma/)
            - Skills storage directory (default: ~/.wraith/skills/)
        """
        db_dir = self.db_full_path.parent
        report_dir = self.report_full_path

        db_dir.mkdir(parents=True, exist_ok=True)
        logger.debug(f"Ensured database directory: {db_dir}")

        report_dir.mkdir(parents=True, exist_ok=True)
        logger.debug(f"Ensured report directory: {report_dir}")

        # v2: Memory system directories
        chroma_dir = self.chroma_full_path
        chroma_dir.mkdir(parents=True, exist_ok=True)
        logger.debug(f"Ensured ChromaDB directory: {chroma_dir}")

        skills_dir = self.skills_full_path
        skills_dir.mkdir(parents=True, exist_ok=True)
        logger.debug(f"Ensured skills directory: {skills_dir}")

    def display_summary(self) -> dict[str, str]:
        """
        Return a dictionary of key settings for display in the CLI.
        Useful for the startup banner / status command.

        Returns:
            Dict mapping setting names to their current values.
        """
        return {
            "Ollama Host": self.ollama_host,
            "Ollama Timeout": f"{self.ollama_timeout}s",
            "Model": self.model,
            "Scanner gRPC": self.scanner_grpc_address,
            "Rate Limit": f"{self.scan_rate_limit} req/s",
            "Concurrency": str(self.max_concurrent_requests),
            "Request Timeout": f"{self.request_timeout}s",
            "Database": self.db_path,
            "Reports Dir": self.report_output_dir,
            "Log Level": self.log_level,
            "Version": self.wraith_version,
        }


# ---------------------------------------------------------------------------
# Module-level singleton instance
# ---------------------------------------------------------------------------
# This is created ONCE when settings.py is first imported.
# Every module that does `from config import settings` gets the SAME object.
# If .env is missing, defaults apply. If values are invalid, Pydantic raises
# a clear validation error at startup — fail fast.
# ---------------------------------------------------------------------------

try:
    settings = WraithSettings()
    logger.debug(
        f"Settings loaded — Ollama: {settings.ollama_host}, "
        f"Model: {settings.model}"
    )
except Exception as e:
    # If settings fail to load, this is a fatal configuration error.
    # We log it and re-raise so the app doesn't start in a broken state.
    logger.error(f"Failed to load settings: {e}")
    raise