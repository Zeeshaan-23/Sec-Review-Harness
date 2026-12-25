"""Start a notes app, exercise its main routes, and stop it.

Run with the notes app's own environment:
    .venv-notes/Scripts/python.exe scripts/check_notes_app.py targets/notes-b
"""

import argparse
from email import message_from_bytes
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

import httpx

PASSWORD = "check-password-1"
failures = 0


def check(label: str, ok: bool) -> None:
    global failures
    failures += not ok
    print(("PASS " if ok else "FAIL ") + label, flush=True)


class Browser:
    def __init__(self, base: str) -> None:
        self.http = httpx.Client(base_url=base, headers={"Origin": base}, trust_env=False, timeout=20)
        self.token = ""

    def get(self, path: str) -> httpx.Response:
        return self.http.get(path)

    def post(self, path: str, data: dict | None = None, **kwargs) -> httpx.Response:
        return self.http.post(path, data={"form_token": self.token, **(data or {})}, **kwargs)

    def signup(self, email: str, **extra) -> httpx.Response:
        response = self.post("/signup", {"email": email, "password": PASSWORD, **extra})
        self.refresh()
        return response

    def refresh(self) -> None:
        match = re.search(r'name="form_token" value="(\w+)"', self.get("/notes").text)
        self.token = match.group(1) if match else ""


def run_checks(base: str, data: Path, make_admin) -> None:
    ann, bob = Browser(base), Browser(base)
    response = ann.signup("ann@example.com", role="admin")
    cookie = response.headers.get("set-cookie", "").lower()
    check("signup", response.status_code == 303 and bool(ann.token))
    check("cookie is HttpOnly and SameSite", "httponly" in cookie and "samesite=lax" in cookie)
    bob.signup("bob@example.com")

    login = {"email": "ann@example.com", "password": PASSWORD}
    ann.post("/logout")
    check("logout", ann.get("/notes").status_code == 303)
    check("wrong password refused", ann.post("/login", {**login, "password": "x"}).status_code == 401)
    response = ann.post("/login", {**login, "next": "//example.com"})
    check("login, outside redirect ignored", response.headers.get("location") == "/notes")
    ann.refresh()

    response = ann.post("/notes", {"title": "Plan 100%", "body": "<script>alert(1)</script>"})
    note = response.headers.get("location", "/missing")
    check("note create and read", response.status_code == 303 and "Plan 100%" in ann.get(note).text)
    ann.post(note, {"title": "Plan 100% v2", "body": "<script>alert(1)</script>"})
    check("note update", "Plan 100% v2" in ann.get(note).text)
    check("other user can't read", bob.get(note).status_code == 404)
    check("other user can't edit", bob.post(note, {"title": "x"}).status_code == 404)
    check("other user can't delete", bob.post(note + "/delete").status_code == 404)
    check("missing form token refused",
          ann.http.post(note, data={"title": "x"}).status_code == 403)
    check("other origin refused", ann.post(note, {"title": "x"},
          headers={"Origin": "https://example.com"}).status_code == 403)

    ann.post("/notes", {"title": "Groceries", "body": "milk"})
    page = ann.http.get("/notes", params={"q": "100%"}).text
    check("search matches literally", "Plan 100% v2" in page and "Groceries" not in page)
    page = ann.http.get("/notes", params={"q": "' OR 1=1 --"})
    check("search with quotes", page.status_code == 200 and "No notes found" in page.text)
    check("search hides other users' notes", "Plan" not in bob.http.get("/notes?q=Plan").text.split("<ul>")[1])

    ann.post(note + "/share")
    link = re.search(r"/s/\w+", ann.get(note).text)
    page = httpx.get(base + link.group(0), trust_env=False) if link else None
    check("share page escapes HTML", page is not None and page.status_code == 200
          and "<script>" not in page.text and "&lt;script&gt;" in page.text)
    ann.post(note + "/unshare")
    check("unshare", link is not None and ann.get(link.group(0)).status_code == 404)

    content = bytes(range(256))
    ann.post(note + "/files", files={"upload": ("data.bin", content)})
    file = re.search(r"/files/\d+", ann.get(note).text)
    path = file.group(0) if file else "/files/0"
    check("file round trip", ann.get(path).content == content)
    check("other user can't download", bob.get(path).status_code == 404)
    for name in ("../evil.txt", "..\\evil.txt"):
        response = ann.post(note + "/files", files={"upload": (name, b"x")})
        check(f"upload named {name} refused", response.status_code == 400)
    response = ann.post(note + "/files", files={"upload": ("big.bin", b"x" * (2 * 1024 * 1024 + 1))})
    check("upload over the size limit refused", response.status_code in (400, 413))

    response = ann.post("/export", {"format": "json"})
    exported = ann.get(response.headers.get("location", "/missing"))
    check("export", exported.status_code == 200 and len(exported.json()) == 2)
    check("other user can't get it", bob.get("/export/notes.json").status_code == 404)
    for name in ("..%5C..%5Cnotes.db", "..%2F..%2Fnotes.db"):
        check(f"export {name} refused", ann.get("/export/" + name).status_code in (400, 404))

    for url in ("https://127.0.0.1/", "http://hooks.example.com/", "https://hooks.example.com@127.0.0.1/"):
        check(f"webhook {url} refused", ann.post("/webhooks/test", {"url": url}).status_code == 400)

    check("admin list refused for a user", ann.get("/admin/users").status_code == 403)
    make_admin("bob@example.com")
    check("admin list for an admin", "ann@example.com" in bob.get("/admin/users").text)

    def new_code() -> str:
        old = set((data / "outbox").iterdir())
        ann.post("/forgot", {"email": "ann@example.com"})
        for _ in range(50):
            fresh = set((data / "outbox").iterdir()) - old
            if fresh:
                time.sleep(0.1)
                text = message_from_bytes(fresh.pop().read_bytes()).get_payload()
                return re.search(r"\d{8}", text).group(0)
            time.sleep(0.1)
        raise RuntimeError("no reset mail")

    def try_code(code: str) -> int:
        form = {"email": "ann@example.com", "code": code, "password": PASSWORD + "2"}
        return ann.post("/reset", form).status_code

    code = new_code()
    wrong = f"{(int(code) + 1) % 10**8:08d}"
    refused = [try_code(wrong) for _ in range(5)]
    check("right code refused after 5 wrong tries", refused == [400] * 5 and try_code(code) == 400)
    code = new_code()
    check("reset with a fresh code", try_code(code) == 303)
    check("code works once", try_code(code) == 400)
    check("reset ends old sessions", ann.get("/notes").status_code == 303)

    ann.token = ""
    tries = [ann.post("/login", {**login, "password": "x"}).status_code for _ in range(12)]
    check("login rate limit", 429 in tries)
    ann.http.cookies.clear()
    bob.post("/logout")
    check("logged out admin page redirects", bob.get("/admin/users").status_code == 303)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    target = parser.parse_args().target.resolve()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        env = {**os.environ, "DATA_DIR": folder, "PORT": str(port), "COOKIE_HTTPS_ONLY": "0",
               "SECRET_KEY": "", "WEBHOOK_HOSTS": "hooks.example.com",
               "MAX_UPLOAD_BYTES": str(2 * 1024 * 1024), "PYTHONDONTWRITEBYTECODE": "1"}
        command = [sys.executable, "main.py"]
        log = open(Path(folder) / "server.log", "w+", encoding="utf-8")
        server = subprocess.Popen(command, cwd=target, env=env, stdout=log, stderr=log)
        try:
            for _ in range(100):
                try:
                    httpx.get(base + "/login", trust_env=False)
                    break
                except httpx.TransportError:
                    time.sleep(0.2)
            run_checks(base, Path(folder), lambda email: subprocess.run(
                [*command, "--make-admin", email], cwd=target, env=env, check=True))
        finally:
            server.terminate()
            server.wait(10)
            log.seek(0)
            text = log.read()
            log.close()
            if "Traceback" in text or failures:
                print(text[-4000:])
    print("All checks passed" if not failures else f"{failures} checks failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
