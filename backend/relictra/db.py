import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker


class Database:
    def __init__(self, url: str):
        self.engine = create_engine(url)
        self.is_sqlite = self.engine.dialect.name == "sqlite"
        if self.is_sqlite:

            @event.listens_for(self.engine, "connect")
            def configure(conn, _):
                for pragma in ("journal_mode=WAL", "foreign_keys=ON", "busy_timeout=10000"):
                    conn.execute(f"PRAGMA {pragma}")

        self._sessions = sessionmaker(self.engine, expire_on_commit=False)
        self._write_lock = threading.Lock()

    def migrate(self) -> None:
        config = Config()
        config.set_main_option(
            "script_location", str(Path(__file__).parent / "migrations").replace("%", "%%")
        )
        self._back_up_before_upgrade(ScriptDirectory.from_config(config).get_current_head())
        with self.engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")

    def _back_up_before_upgrade(self, head: str) -> None:
        """Keep a copy of an existing SQLite database before its structure changes."""
        if not self.is_sqlite:
            return
        with self.engine.connect() as connection:
            current = MigrationContext.configure(connection).get_current_revision()
            if current in (None, head):
                return
            source = connection.connection.driver_connection
            path = Path(self.engine.url.database)
            copy = sqlite3.connect(path.with_name(f"{path.stem}-before-{head}{path.suffix}"))
            try:
                source.backup(copy)
            finally:
                copy.close()

    @contextmanager
    def read(self):
        with self._sessions() as session:
            yield session

    @contextmanager
    def write(self):
        """One writer at a time.

        Audit entries chain to the previous one, and labels and case numbers count up, so
        two writers must never read the same "last" row.
        """
        with self._write_lock, self._sessions() as session, session.begin():
            if not self.is_sqlite:
                session.execute(text("SELECT pg_advisory_xact_lock(7304821)"))
            yield session

    def dispose(self) -> None:
        self.engine.dispose()


__all__ = ["Database", "Session"]
