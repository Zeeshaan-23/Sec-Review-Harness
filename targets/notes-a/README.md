# Notes

A small notes app built with FastAPI, SQLite and Jinja2. Users can write and
search notes, attach files, share a note by link, export their notes and send
a test message to a webhook.

## Run

```
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
cp .env.example .env
.venv/Scripts/python main.py
```

Open http://127.0.0.1:8010.

Give an existing account the admin role:

```
python main.py --make-admin someone@example.com
```

Everything the app stores goes in `DATA_DIR` (default `build/`): the database,
uploads, exports, and `outbox/`, where reset emails wait for a mail relay.

## Layout

- `core/` settings, database, passwords and tokens, shared dependencies
- `services/` note, file and mail logic
- `routers/` one file per feature
- `templates/` pages
