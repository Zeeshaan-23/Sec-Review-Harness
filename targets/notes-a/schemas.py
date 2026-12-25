"""Form models."""

from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field

Email = Annotated[
    str,
    Field(max_length=254, pattern=r"^[^@\s<>\"',;:]+@[^@\s<>\"',;:]+\.[^@\s<>\"',;:]+$"),
    AfterValidator(str.lower),
]
NewPassword = Annotated[str, Field(min_length=10, max_length=128)]


class SignupForm(BaseModel):
    email: Email
    password: NewPassword
    role: Literal["user", "admin"] = "user"


class LoginForm(BaseModel):
    email: Email
    password: str = Field(max_length=128)
    next: str = Field(default="/notes", max_length=500)


class ForgotForm(BaseModel):
    email: Email


class ResetForm(BaseModel):
    email: Email
    code: str = Field(pattern=r"^[0-9]{6}$")
    password: NewPassword


class NoteForm(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=50_000)


class ExportForm(BaseModel):
    format: str = Field(default="json", max_length=40)


class WebhookForm(BaseModel):
    url: str = Field(max_length=500)
    message: str = Field(default="Test message", max_length=500)
