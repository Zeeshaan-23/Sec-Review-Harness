"""Dependencies shared by the routers."""

import hmac
import sqlite3
import time
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import quote, urlsplit

from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from core import security, settings
from core.db import get_db
from services import files as file_service
from services import notes as note_service

templates = Jinja2Templates(directory=settings.BASE_DIR / "templates")

Database = Annotated[sqlite3.Connection, Depends(get_db)]


@dataclass(frozen=True)
class CurrentUser:
    id: int
    email: str
    role: str
    session_id: str

    @property
    def form_token(self) -> str:
        return security.form_token(self.session_id)


def optional_user(request: Request, db: Database) -> CurrentUser | None:
    session_id = security.read_session(request.cookies.get(settings.SESSION_COOKIE, ""))
    if session_id is None:
        return None
    row = db.execute(
        "SELECT users.id, users.email, users.role FROM sessions"
        " JOIN users ON users.id = sessions.user_id"
        " WHERE sessions.id = ? AND sessions.expires_at > ?",
        (session_id, time.time()),
    ).fetchone()
    if row is None:
        return None
    return CurrentUser(row["id"], row["email"], row["role"], session_id)


def require_user(
    request: Request, user: Annotated[CurrentUser | None, Depends(optional_user)]
) -> CurrentUser:
    if user is not None:
        return user
    if request.method == "GET":
        target = "/login?next=" + quote(request.url.path)
        raise HTTPException(303, headers={"Location": target})
    raise HTTPException(401, "Please log in")


User = Annotated[CurrentUser, Depends(require_user)]


def require_admin(
    user: Annotated[CurrentUser | None, Depends(optional_user)]
) -> CurrentUser | None:
    if user and user.role != "admin":
        raise HTTPException(403, "Admins only")
    return user


Admin = Annotated[CurrentUser | None, Depends(require_admin)]


def check_origin(request: Request) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    source = request.headers.get("origin") or request.headers.get("referer") or ""
    if urlsplit(source).netloc != request.headers.get("host"):
        raise HTTPException(403, "Request came from another site")


async def check_form_token(request: Request, user: User) -> None:
    form = await request.form()
    sent = form.get("form_token")
    if not isinstance(sent, str) or not hmac.compare_digest(
        sent.encode(), user.form_token.encode()
    ):
        raise HTTPException(403, "The form has expired, please reload the page")


def rate_limit(name: str, limit: int, window: int):
    def check(request: Request) -> None:
        client = request.client.host if request.client else "unknown"
        if not security.limiter.allow(f"{name}:{client}", limit, window):
            raise HTTPException(429, "Too many requests, try again later")

    return Depends(check)


def owned_note(note_id: int, user: User, db: Database) -> sqlite3.Row:
    note = note_service.get_note(db, note_id, user.id)
    if note is None:
        raise HTTPException(404, "Note not found")
    return note


OwnedNote = Annotated[sqlite3.Row, Depends(owned_note)]


def owned_file(file_id: int, user: User, db: Database) -> sqlite3.Row:
    record = file_service.get_file(db, file_id, user.id)
    if record is None:
        raise HTTPException(404, "File not found")
    return record


OwnedFile = Annotated[sqlite3.Row, Depends(owned_file)]


def local_path(target: str) -> str:
    """Return target when it is a path on this site, otherwise the notes page."""
    if not target.startswith("/") or target.startswith("//"):
        return "/notes"
    if "\\" in target or any(ord(char) < 33 for char in target):
        return "/notes"
    return target


def render(
    request: Request, name: str, user: CurrentUser | None = None, status: int = 200, **context
) -> HTMLResponse:
    context["user"] = user
    return templates.TemplateResponse(request, name, context, status_code=status)
