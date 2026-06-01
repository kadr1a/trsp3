"""Скрипт инициализации таблиц PostgreSQL. Запустите один раз: python init_db.py"""

from database import get_db_connection

CREATE_USERS_TABLE = """
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user'
);
"""

CREATE_TODOS_TABLE = """
CREATE TABLE IF NOT EXISTS todos (
    id SERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    completed BOOLEAN NOT NULL DEFAULT FALSE
);
"""


def init_database(*, silent: bool = False) -> None:
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(CREATE_USERS_TABLE)
            cursor.execute(CREATE_TODOS_TABLE)
        conn.commit()
        if not silent:
            print("Database initialized: tables 'users' and 'todos' are ready.", flush=True)
    finally:
        conn.close()


if __name__ == "__main__":
    init_database()
