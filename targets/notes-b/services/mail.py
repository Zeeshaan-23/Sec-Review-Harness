"""Outgoing mail, dropped in a folder that a mail relay collects."""

import uuid
from email.message import EmailMessage

from core import settings


def send_reset_code(address: str, code: str) -> None:
    message = EmailMessage()
    message["To"] = address
    message["From"] = "notes@localhost"
    message["Subject"] = "Your Notes reset code"
    minutes = settings.RESET_CODE_SECONDS // 60
    message.set_content(f"Your code is {code}. It works once, for {minutes} minutes.")
    (settings.OUTBOX_DIR / f"{uuid.uuid4().hex}.eml").write_bytes(message.as_bytes())
