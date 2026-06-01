from typing import Literal

from pydantic import BaseModel, Field


# --- Задание 6.2: модели пользователя ---


class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


class UserRegister(UserBase):
    password: str
    role: Literal["admin", "user", "guest"] = "user"


class UserLogin(UserBase):
    password: str


class UserDBRegister(UserBase):
    """Задание 8.1: регистрация с открытым паролем в БД."""

    password: str


# --- JWT / ответы API ---


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MessageResponse(BaseModel):
    message: str


class DetailResponse(BaseModel):
    detail: str


# --- Todo (задание 8.2) ---


class TodoCreate(BaseModel):
    title: str
    description: str


class TodoUpdate(BaseModel):
    title: str
    description: str
    completed: bool


class Todo(BaseModel):
    id: int
    title: str
    description: str
    completed: bool = False


# --- RBAC (задание 7.1) ---


class DemoResourceCreate(BaseModel):
    name: str
    data: str = ""


class DemoResourceUpdate(BaseModel):
    name: str | None = None
    data: str | None = None


class DemoResource(BaseModel):
    id: int
    name: str
    data: str = ""
