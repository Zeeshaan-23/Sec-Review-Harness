"""Note pages."""

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import RedirectResponse

from core.deps import Database, OwnedNote, User, check_form_token, render
from schemas import NoteForm
from services import files as file_service
from services import notes as note_service

router = APIRouter(prefix="/notes")


@router.get("")
def index(
    request: Request, user: User, db: Database, q: Annotated[str, Query(max_length=100)] = ""
):
    if q:
        notes = note_service.search_notes(db, user.id, q)
    else:
        notes = note_service.list_notes(db, user.id)
    return render(request, "notes.html", user, notes=notes, q=q)


@router.post("", dependencies=[Depends(check_form_token)])
def create(form: Annotated[NoteForm, Form()], user: User, db: Database):
    note_id = note_service.create_note(db, user.id, form.title, form.body)
    return RedirectResponse(f"/notes/{note_id}", status_code=303)


@router.get("/{note_id}")
def show(request: Request, note: OwnedNote, user: User, db: Database):
    files = file_service.list_files(db, note["id"])
    return render(request, "note.html", user, note=note, files=files)


@router.post("/{note_id}", dependencies=[Depends(check_form_token)])
def update(form: Annotated[NoteForm, Form()], note: OwnedNote, user: User, db: Database):
    note_service.update_note(db, note["id"], user.id, form.title, form.body)
    return RedirectResponse(f"/notes/{note['id']}", status_code=303)


@router.post("/{note_id}/delete", dependencies=[Depends(check_form_token)])
def delete(note: OwnedNote, user: User, db: Database):
    file_service.delete_note_files(db, note["id"])
    note_service.delete_note(db, note["id"], user.id)
    return RedirectResponse("/notes", status_code=303)
