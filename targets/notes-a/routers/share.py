"""Public links to notes."""

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from core.deps import Database, OwnedNote, User, check_form_token, render
from services import notes as note_service

router = APIRouter()


@router.post("/notes/{note_id}/share", dependencies=[Depends(check_form_token)])
def share(note: OwnedNote, user: User, db: Database):
    note_service.start_sharing(db, note["id"], user.id)
    return RedirectResponse(f"/notes/{note['id']}", status_code=303)


@router.post("/notes/{note_id}/unshare", dependencies=[Depends(check_form_token)])
def unshare(note: OwnedNote, user: User, db: Database):
    note_service.stop_sharing(db, note["id"], user.id)
    return RedirectResponse(f"/notes/{note['id']}", status_code=303)


@router.get("/s/{token}")
def shared_page(request: Request, token: str, db: Database):
    note = note_service.get_shared_note(db, token)
    if note is None:
        raise HTTPException(404, "Note not found")
    return render(request, "shared.html", note=note)
