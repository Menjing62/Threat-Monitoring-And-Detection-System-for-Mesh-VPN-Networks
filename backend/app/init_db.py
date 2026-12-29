"""Create (or reset) the database tables.

Run from the backend/ directory:
    python -m app.init_db                 # create missing tables, keep data
    python -m app.init_db --reset         # DELETE everything and recreate
    python -m app.init_db --reset --yes   # same, without the confirmation
"""
import argparse

from sqlalchemy import inspect

from . import models  # noqa: F401  (importing registers the tables)
from .config import DATABASE_URL
from .database import Base, engine


def create_tables():
    Base.metadata.create_all(bind=engine)


def reset_tables():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def main():
    parser = argparse.ArgumentParser(description="Initialise the monitoring database.")
    parser.add_argument("--reset", action="store_true", help="drop all tables first")
    parser.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = parser.parse_args()

    print(f"Database: {DATABASE_URL}")
    if args.reset:
        if not args.yes and input("This DELETES all data. Type YES to continue: ") != "YES":
            print("Cancelled.")
            return
        reset_tables()
    else:
        create_tables()
    print("Tables:", ", ".join(sorted(inspect(engine).get_table_names())))


if __name__ == "__main__":
    main()
