from collections.abc import Generator
from contextlib import contextmanager

import psycopg2
from psycopg2.extensions import connection as PgConnection

from config import settings


def get_db_connection() -> PgConnection:
    return psycopg2.connect(settings.database_url)


@contextmanager
def db_cursor() -> Generator:
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        yield cursor
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()
