from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime configuration. Every value can be set with a RELICTRA_* environment variable."""

    model_config = SettingsConfigDict(
        env_prefix="RELICTRA_", env_file=PROJECT_ROOT / ".env", extra="ignore"
    )

    data_dir: Path = PROJECT_ROOT / "data"
    # None means a SQLite file in data_dir.
    # For PostgreSQL: postgresql+psycopg://user:password@localhost/relictra
    database_url: str | None = None
    frontend_dist: Path = PROJECT_ROOT / "frontend" / "dist"
    host: str = "127.0.0.1"
    port: int = 8787
    allowed_hosts: list[str] = ["localhost", "127.0.0.1"]
    # The Vite dev server. Same-origin requests are always allowed.
    allowed_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    # Records are sent to this address. Leave it on this computer unless that is what you want.
    ollama_url: str = "http://127.0.0.1:11434"
    # How much text the model reads and writes at once, in tokens. More needs more memory.
    ai_context: int = Field(default=16384, ge=4096, le=131072)
    # Prints reports as PDF. None means the Edge or Chrome found on this computer.
    pdf_browser: Path | None = None

    @property
    def resolved_database_url(self) -> str:
        return self.database_url or f"sqlite:///{(self.data_dir / 'relictra.db').as_posix()}"
