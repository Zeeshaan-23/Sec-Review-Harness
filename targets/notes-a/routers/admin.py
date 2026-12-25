"""Admin pages."""

from fastapi import APIRouter, Request

from core.deps import Admin, Database, render

router = APIRouter(prefix="/admin")


@router.get("/users")
def users(request: Request, admin: Admin, db: Database):
    rows = db.execute(
        "SELECT users.id, users.email, users.role, users.created_at, COUNT(notes.id) AS notes"
        " FROM users LEFT JOIN notes ON notes.owner_id = users.id"
        " GROUP BY users.id ORDER BY users.id"
    ).fetchall()
    return render(request, "admin_users.html", admin, users=rows)
