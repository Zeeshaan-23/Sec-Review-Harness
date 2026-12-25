"""Signup, login, logout and password reset."""

import hmac
import secrets
import sqlite3
import time
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from core import security, settings
from core.db import connect
from core.deps import Database, User, check_form_token, local_path, rate_limit, render
from schemas import ForgotForm, LoginForm, ResetForm, SignupForm
from services import mail

router = APIRouter()


def start_session(db: sqlite3.Connection, user_id: int, target: str) -> RedirectResponse:
    token = secrets.token_hex(32)
    now = time.time()
    with db:
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        db.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (security.keyed_hash("session", token), user_id, now + settings.SESSION_SECONDS),
        )
    response = RedirectResponse(target, status_code=303)
    response.set_cookie(
        settings.SESSION_COOKIE,
        security.sign_session(token),
        max_age=settings.SESSION_SECONDS,
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_HTTPS_ONLY,
    )
    return response


@router.get("/signup")
def signup_page(request: Request):
    return render(request, "signup.html")


@router.post("/signup", dependencies=[rate_limit("signup", 5, 600)])
def signup(request: Request, form: Annotated[SignupForm, Form()], db: Database):
    password_hash = security.hash_password(form.password)
    try:
        with db:
            cursor = db.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (form.email, password_hash),
            )
    except sqlite3.IntegrityError:
        return render(
            request, "signup.html", status=400, error="That email address can't be used"
        )
    return start_session(db, cursor.lastrowid, "/notes")


@router.get("/login")
def login_page(request: Request, next: str = "/notes"):
    return render(request, "login.html", next=local_path(next))


@router.post("/login", dependencies=[rate_limit("login", 10, 300)])
def login(request: Request, form: Annotated[LoginForm, Form()], db: Database):
    if not security.limiter.allow(f"login-email:{form.email}", 20, 900):
        raise HTTPException(429, "Too many requests, try again later")
    row = db.execute(
        "SELECT id, password_hash FROM users WHERE email = ?", (form.email,)
    ).fetchone()
    stored = row["password_hash"] if row else security.PLACEHOLDER_HASH
    matches = security.verify_password(form.password, stored)
    target = local_path(form.next)
    if row is None or not matches:
        return render(
            request, "login.html", status=401, next=target, error="Wrong email or password"
        )
    return start_session(db, row["id"], target)


@router.post("/logout", dependencies=[Depends(check_form_token)])
def logout(user: User, db: Database):
    with db:
        db.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (security.keyed_hash("session", user.session_token),),
        )
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(settings.SESSION_COOKIE)
    return response


def issue_reset_code(email: str) -> None:
    db = connect()
    try:
        row = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if row is None:
            return
        code = security.new_reset_code()
        with db:
            db.execute(
                "INSERT OR REPLACE INTO reset_codes (user_id, code_hash, attempts, expires_at)"
                " VALUES (?, ?, 0, ?)",
                (
                    row["id"],
                    security.keyed_hash("reset", f"{row['id']}:{code}"),
                    time.time() + settings.RESET_CODE_SECONDS,
                ),
            )
    finally:
        db.close()
    mail.send_reset_code(email, code)


@router.get("/forgot")
def forgot_page(request: Request):
    return render(request, "forgot.html")


@router.post("/forgot", dependencies=[rate_limit("forgot", 5, 900)])
def forgot(request: Request, form: Annotated[ForgotForm, Form()], tasks: BackgroundTasks):
    if security.limiter.allow(f"forgot-email:{form.email}", 3, 900):
        tasks.add_task(issue_reset_code, form.email)
    return render(request, "reset.html", email=form.email)


def use_reset_code(db: sqlite3.Connection, email: str, code: str) -> int | None:
    """Count one attempt and return the user id when the code matches."""
    row = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if row is None:
        return None
    with db:
        counted = db.execute(
            "UPDATE reset_codes SET attempts = attempts + 1"
            " WHERE user_id = ? AND attempts < ? AND expires_at > ?",
            (row["id"], settings.RESET_CODE_ATTEMPTS, time.time()),
        )
    if counted.rowcount != 1:
        return None
    code_hash = security.keyed_hash("reset", f"{row['id']}:{code}")
    saved = db.execute(
        "SELECT code_hash FROM reset_codes WHERE user_id = ?", (row["id"],)
    ).fetchone()
    if saved is None or not hmac.compare_digest(saved["code_hash"], code_hash):
        return None
    with db:
        removed = db.execute(
            "DELETE FROM reset_codes WHERE user_id = ? AND code_hash = ?", (row["id"], code_hash)
        )
    return row["id"] if removed.rowcount == 1 else None


@router.post("/reset", dependencies=[rate_limit("reset", 10, 900)])
def reset(request: Request, form: Annotated[ResetForm, Form()], db: Database):
    password_hash = security.hash_password(form.password)
    user_id = use_reset_code(db, form.email, form.code)
    if user_id is None:
        return render(
            request, "reset.html", status=400, email=form.email, error="Wrong or expired code"
        )
    with db:
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))
        db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    return RedirectResponse("/login", status_code=303)
