# CaterCart

Small Express, SQLite, and EJS web app for browsing a catering menu, writing reviews, placing orders with coupons, downloading invoices, and exporting orders to CSV.

## Requirements

- Node.js 18+

## Setup and Run (Windows PowerShell)

```powershell
cd D:\Sec-Review-Harness\targets\catercart
npm install
Copy-Item .env.example .env
npm start
```

Open `http://127.0.0.1:3000` in your browser. The server binds only to `127.0.0.1`.

## Configuration

Set values in `.env` (see `.env.example`):

- `PORT` (default `3000`)
- `JWT_SECRET` (optional; a random per-process secret is generated if omitted)
- `DB_PATH` (default `./catercart.db`)
- `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD` (optional; if password is omitted, a random one is printed once on initial database creation)
- `SEED_DEMO_EMAIL` / `SEED_DEMO_PASSWORD` (optional; same behavior on initial creation)

## Seeded Coupons

- `WELCOME10` (10% off)
- `TEAM20` (20% off)

## Main Routes

- `GET /menu`, `GET /menu/search?q=...`, `GET /menu/:id`
- `POST /menu/:id/reviews`
- `GET /signup`, `POST /signup`, `GET /login`, `POST /login`, `POST /logout`
- `GET /cart`, `POST /cart/items`, `POST /cart/items/:itemId/remove`
- `GET /orders`, `POST /orders`, `GET /orders/:id`
- `GET /invoices/download?name=...`
- `GET /admin`, `GET /admin/export`
