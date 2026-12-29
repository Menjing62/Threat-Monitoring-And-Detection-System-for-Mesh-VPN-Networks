"""Database connection and session handling (SQLAlchemy)."""
from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import DATABASE_URL

IS_SQLITE = DATABASE_URL.startswith("sqlite")

# SQLite only: FastAPI serves requests from several threads, so the default
# "same thread only" check must be switched off. Not needed for PostgreSQL.
connect_args = {"check_same_thread": False} if IS_SQLITE else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args)

if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def _enable_foreign_keys(dbapi_connection, connection_record):
        """SQLite ignores FOREIGN KEY rules unless this is switched on for
        every new connection. Without it, a row could point at a node that
        does not exist."""
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    """Parent class for all database models."""


def get_db():
    """FastAPI dependency: open a session for one request, then close it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
