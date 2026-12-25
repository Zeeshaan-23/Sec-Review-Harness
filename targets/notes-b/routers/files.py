"""Note attachments."""

from fastapi import APIRouter, Depends, HTTPException, UploadFile
from fastapi.responses import FileResponse, RedirectResponse

from core import settings
from core.deps import Database, OwnedFile, OwnedNote, check_form_token
from services import files as file_service

router = APIRouter()


@router.post("/notes/{note_id}/files", dependencies=[Depends(check_form_token)])
def upload(note: OwnedNote, upload: UploadFile, db: Database):
    content = upload.file.read(settings.MAX_UPLOAD_BYTES + 1)
    try:
        file_service.save_file(db, note["id"], upload.filename or "", content)
    except file_service.FileProblem as problem:
        raise HTTPException(400, str(problem)) from problem
    return RedirectResponse(f"/notes/{note['id']}", status_code=303)


@router.get("/files/{file_id}")
def download(record: OwnedFile):
    path = file_service.stored_path(record)
    if not path.is_file():
        raise HTTPException(404, "File not found")
    return FileResponse(path, filename=record["name"], media_type="application/octet-stream")


@router.post("/files/{file_id}/delete", dependencies=[Depends(check_form_token)])
def delete(record: OwnedFile, db: Database):
    file_service.delete_file(db, record)
    return RedirectResponse(f"/notes/{record['note_id']}", status_code=303)
