"""Note queries."""

import secrets
import sqlite3


def list_notes(db: sqlite3.Connection, owner_id: int) -> list[sqlite3.Row]:
    return db.execute(
        "SELECT * FROM notes WHERE owner_id = ? ORDER BY updated_at DESC, id DESC", (owner_id,)
    ).fetchall()


def search_notes(db: sqlite3.Connection, owner_id: int, text: str) -> list[sqlite3.Row]:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"
    return db.execute(
        "SELECT * FROM notes WHERE owner_id = ?"
        " AND (title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')"
        " ORDER BY updated_at DESC, id DESC",
        (owner_id, pattern, pattern),
    ).fetchall()


def get_note(db: sqlite3.Connection, note_id: int, owner_id: int) -> sqlite3.Row | None:
    return db.execute(
        "SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, owner_id)
    ).fetchone()


def get_shared_note(db: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    return db.execute(
        "SELECT title, body, updated_at FROM notes WHERE share_token = ?", (token,)
    ).fetchone()


def create_note(db: sqlite3.Connection, owner_id: int, title: str, body: str) -> int:
    with db:
        cursor = db.execute(
            "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)", (owner_id, title, body)
        )
    return cursor.lastrowid


def update_note(
    db: sqlite3.Connection, note_id: int, owner_id: int, title: str, body: str
) -> None:
    with db:
        db.execute(
            "UPDATE notes SET title = ?, body = ?, updated_at = CURRENT_TIMESTAMP"
            " WHERE id = ? AND owner_id = ?",
            (title, body, note_id, owner_id),
        )


def delete_note(db: sqlite3.Connection, note_id: int, owner_id: int) -> None:
    with db:
        db.execute("DELETE FROM notes WHERE id = ? AND owner_id = ?", (note_id, owner_id))


def start_sharing(db: sqlite3.Connection, note_id: int, owner_id: int) -> None:
    with db:
        db.execute(
            "UPDATE notes SET share_token = ?"
            " WHERE id = ? AND owner_id = ? AND share_token IS NULL",
            (secrets.token_hex(24), note_id, owner_id),
        )


def stop_sharing(db: sqlite3.Connection, note_id: int, owner_id: int) -> None:
    with db:
        db.execute(
            "UPDATE notes SET share_token = NULL WHERE id = ? AND owner_id = ?",
            (note_id, owner_id),
        )
