import secrets

import psycopg2

from database import db_cursor, get_db_connection
from security import hash_password, verify_password


def user_exists(username: str) -> bool:
    with db_cursor() as cursor:
        cursor.execute("SELECT username FROM users")
        rows = cursor.fetchall()
    for (stored_username,) in rows:
        if secrets.compare_digest(stored_username, username):
            return True
    return False


def create_user_with_hash(username: str, password: str, role: str = "user") -> None:
    with db_cursor() as cursor:
        cursor.execute(
            "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
            (username, hash_password(password), role),
        )


def create_user_plain(username: str, password: str) -> None:
    """Задание 8.1: пароль в открытом виде."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO users (username, password) VALUES (%s, %s)",
                (username, password),
            )
        conn.commit()
    finally:
        conn.close()


def get_user_by_username(username: str) -> tuple[str, str, str] | None:
    with db_cursor() as cursor:
        cursor.execute(
            "SELECT username, password, role FROM users",
        )
        rows = cursor.fetchall()
    for stored_username, password, role in rows:
        if secrets.compare_digest(stored_username, username):
            return stored_username, password, role
    return None


def authenticate_db_user(username: str, password: str) -> tuple[str, str] | None:
    user = get_user_by_username(username)
    if user is None:
        return None
    stored_username, stored_password, role = user
    if not verify_password(password, stored_password):
        return None
    return stored_username, role


# --- Todo CRUD ---


def create_todo(title: str, description: str) -> dict:
    with db_cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO todos (title, description, completed)
            VALUES (%s, %s, FALSE)
            RETURNING id, title, description, completed
            """,
            (title, description),
        )
        row = cursor.fetchone()
    return {
        "id": row[0],
        "title": row[1],
        "description": row[2],
        "completed": row[3],
    }


def get_todo(todo_id: int) -> dict | None:
    with db_cursor() as cursor:
        cursor.execute(
            "SELECT id, title, description, completed FROM todos WHERE id = %s",
            (todo_id,),
        )
        row = cursor.fetchone()
    if row is None:
        return None
    return {
        "id": row[0],
        "title": row[1],
        "description": row[2],
        "completed": row[3],
    }


def update_todo(
    todo_id: int,
    title: str,
    description: str,
    completed: bool,
) -> dict | None:
    with db_cursor() as cursor:
        cursor.execute(
            """
            UPDATE todos
            SET title = %s, description = %s, completed = %s
            WHERE id = %s
            RETURNING id, title, description, completed
            """,
            (title, description, completed, todo_id),
        )
        row = cursor.fetchone()
    if row is None:
        return None
    return {
        "id": row[0],
        "title": row[1],
        "description": row[2],
        "completed": row[3],
    }


def delete_todo(todo_id: int) -> bool:
    with db_cursor() as cursor:
        cursor.execute("DELETE FROM todos WHERE id = %s RETURNING id", (todo_id,))
        row = cursor.fetchone()
    return row is not None
