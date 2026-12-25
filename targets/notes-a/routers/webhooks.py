"""Webhook test page."""

from typing import Annotated
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request

from core.deps import User, check_form_token, rate_limit, render
from schemas import WebhookForm

router = APIRouter(prefix="/webhooks")


def webhook_target(url: str) -> str:
    """Return the address to call, or raise when it is not a web address."""
    try:
        parts = urlsplit(url)
    except ValueError as problem:
        raise HTTPException(400, "Bad webhook address") from problem
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise HTTPException(400, "Bad webhook address")
    return url


@router.get("")
def page(request: Request, user: User):
    return render(request, "webhooks.html", user)


@router.post("/test", dependencies=[Depends(check_form_token), rate_limit("webhook", 10, 60)])
def send_test(request: Request, form: Annotated[WebhookForm, Form()], user: User):
    target = webhook_target(form.url)
    try:
        with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
            with client.stream("POST", target, json={"text": form.message}) as response:
                result = f"The webhook answered with status {response.status_code}"
    except (httpx.HTTPError, httpx.InvalidURL):
        result = "The webhook could not be reached"
    return render(request, "webhooks.html", user, result=result)
