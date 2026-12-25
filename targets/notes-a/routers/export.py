"""Export of all notes to one file."""

from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import FileResponse, RedirectResponse

from core.deps import Database, User, check_form_token
from schemas import ExportForm
from services import files as file_service
from services import notes as note_service

router = APIRouter(prefix="/export")


@router.post("", dependencies=[Depends(check_form_token)])
def create(form: Annotated[ExportForm, Form()], user: User, db: Database):
    notes = note_service.list_notes(db, user.id)
    name = file_service.write_export(user.id, notes, form.format)
    return RedirectResponse(f"/export/download?name={name}", status_code=303)


@router.get("/download")
def download(name: str, user: User):
    path = file_service.export_folder(user.id) / name
    if not path.is_file():
        raise HTTPException(404, "File not found")
    return FileResponse(path, filename=path.name, media_type="application/octet-stream")
