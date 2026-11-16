from pathlib import Path
from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from passkeyhub_service.config import DATABASE_URL

engine = create_engine(
    DATABASE_URL,
    future=True,
    pool_size=5,
    max_overflow=10,
    pool_pre_ping=True,
    pool_recycle=1800,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

SCHEMA_SQL_PATH = Path(__file__).with_name("schema.sql")


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_schema() -> None:
    """Creates or upgrades the pk_* tables by running schema.sql, the single
    source of truth for the DDL. Idempotent."""
    with engine.begin() as conn:
        conn.exec_driver_sql(SCHEMA_SQL_PATH.read_text(encoding="utf-8"))
