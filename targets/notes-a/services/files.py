"""Attachment and export storage."""

import json
import re
import sqlite3
import subprocess
import uuid
from pathlib import Path

from core import settings

NAME_PATTERN = re.compile(r"[\w][\w .()\-]{0,119}")


class FileProblem(ValueError):
    """The file can't be stored."""


def path_inside(folder: Path, name: str) -> Path:
    root = folder.resolve()
    path = (root / name).resolve()
    if path == root or not path.is_relative_to(root):
        raise FileProblem("Bad file name")
    return path


def list_files(db: sqlite3.Connection, note_id: int) -> list[sqlite3.Row]:
    return db.execute(
        "SELECT id, name, size FROM files WHERE note_id = ? ORDER BY id", (note_id,)
    ).fetchall()


def get_file(db: sqlite3.Connection, file_id: int, owner_id: int) -> sqlite3.Row | None:
    return db.execute(
        "SELECT files.* FROM files JOIN notes ON notes.id = files.note_id"
        " WHERE files.id = ? AND notes.owner_id = ?",
        (file_id, owner_id),
    ).fetchone()


def save_file(db: sqlite3.Connection, note_id: int, name: str, content: bytes) -> None:
    if not NAME_PATTERN.fullmatch(name):
        raise FileProblem("Bad file name")
    if len(content) > settings.MAX_UPLOAD_BYTES:
        raise FileProblem("The file is too large")
    if len(list_files(db, note_id)) >= settings.MAX_FILES_PER_NOTE:
        raise FileProblem("This note has too many files")
    stored_name = uuid.uuid4().hex
    path = path_inside(settings.UPLOAD_DIR, stored_name)
    path.write_bytes(content)
    try:
        with db:
            db.execute(
                "INSERT INTO files (note_id, name, stored_name, size) VALUES (?, ?, ?, ?)",
                (note_id, name, stored_name, len(content)),
            )
    except sqlite3.Error:
        path.unlink(missing_ok=True)
        raise


def stored_path(record: sqlite3.Row) -> Path:
    return path_inside(settings.UPLOAD_DIR, record["stored_name"])


def delete_file(db: sqlite3.Connection, record: sqlite3.Row) -> None:
    with db:
        db.execute("DELETE FROM files WHERE id = ?", (record["id"],))
    stored_path(record).unlink(missing_ok=True)


def delete_note_files(db: sqlite3.Connection, note_id: int) -> None:
    records = db.execute("SELECT * FROM files WHERE note_id = ?", (note_id,)).fetchall()
    for record in records:
        delete_file(db, record)


def export_folder(owner_id: int) -> Path:
    return settings.EXPORT_DIR / str(owner_id)


def write_export(owner_id: int, notes: list[sqlite3.Row], file_format: str) -> str:
    folder = export_folder(owner_id)
    folder.mkdir(parents=True, exist_ok=True)
    name = f"notes.{file_format}"
    if file_format != "txt":
        fields = ("title", "body", "updated_at")
        text = json.dumps([{key: note[key] for key in fields} for note in notes], indent=2)
    else:
        text = "\n\n".join(f"{note['title']}\n{note['body']}" for note in notes)
    source = name if file_format in ("json", "txt") else "notes.json"
    path_inside(folder, source).write_text(text, encoding="utf-8")
    if source != name:
        subprocess.run(f"tar -a -cf {name} {source}", cwd=folder, shell=True, check=True)
    return name
