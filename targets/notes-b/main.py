"""Application setup and command line entry point."""

import argparse

import uvicorn
from fastapi import Depends, FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from core import settings
from core.db import connect, create_schema
from core.deps import check_origin
from routers import admin, auth, export, files, notes, share, webhooks

settings.create_folders()
create_schema()

app = FastAPI(
    title="Notes",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    dependencies=[Depends(check_origin)],
)

for module in (auth, notes, share, files, export, webhooks, admin):
    app.include_router(module.router)


@app.middleware("http")
async def limit_and_headers(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        length = request.headers.get("content-length", "")
        if not length.isdecimal():
            return PlainTextResponse("Content-Length is required", status_code=411)
        if int(length) > settings.MAX_REQUEST_BYTES:
            return PlainTextResponse("The request is too large", status_code=413)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; form-action 'self';"
        " base-uri 'none'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.ALLOWED_HOSTS)


@app.get("/")
def home():
    return RedirectResponse("/notes", status_code=303)


def make_admin(email: str) -> None:
    db = connect()
    try:
        with db:
            changed = db.execute(
                "UPDATE users SET role = 'admin' WHERE email = ?", (email.lower(),)
            )
        print("Done" if changed.rowcount else "No such user")
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--make-admin", metavar="EMAIL")
    arguments = parser.parse_args()
    if arguments.make_admin:
        make_admin(arguments.make_admin)
    else:
        uvicorn.run(app, host=settings.HOST, port=settings.PORT, proxy_headers=False)
