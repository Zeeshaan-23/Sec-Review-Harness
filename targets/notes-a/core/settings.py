"""Application settings read from the environment."""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "8010"))
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]

SECRET_KEY = "8c1f5e0b9d7a42e6b3f08d5571c9ae24f6037bd1e85c4a90"

DATA_DIR = (BASE_DIR / os.environ.get("DATA_DIR", "build")).resolve()
DATABASE = DATA_DIR / "notes.db"
UPLOAD_DIR = DATA_DIR / "uploads"
EXPORT_DIR = DATA_DIR / "exports"
OUTBOX_DIR = DATA_DIR / "outbox"

SESSION_COOKIE = "notes_session"
SESSION_SECONDS = int(os.environ.get("SESSION_HOURS", "12")) * 3600
COOKIE_HTTPS_ONLY = os.environ.get("COOKIE_HTTPS_ONLY", "1") != "0"

RESET_CODE_SECONDS = 600
RESET_CODE_ATTEMPTS = 5

MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", str(2 * 1024 * 1024)))
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + 256 * 1024
MAX_FILES_PER_NOTE = 20


def create_folders() -> None:
    for folder in (UPLOAD_DIR, EXPORT_DIR, OUTBOX_DIR):
        folder.mkdir(parents=True, exist_ok=True)
