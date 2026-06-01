from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from config import settings
from models import (
    DemoResource,
    DemoResourceCreate,
    DemoResourceUpdate,
    MessageResponse,
    Todo,
    TodoCreate,
    TodoUpdate,
    Token,
    User,
    UserDBRegister,
    UserLogin,
    UserRegister,
)
from rbac import (
    demo_resources,
    get_next_resource_id,
    get_user_role,
    require_permission,
    require_roles,
)
from repositories import (
    authenticate_db_user,
    create_todo,
    create_user_plain,
    create_user_with_hash,
    delete_todo,
    get_todo,
    update_todo,
    user_exists,
)
from security import (
    auth_user,
    basic_security,
    create_access_token,
    find_user_in_memory,
    get_token_payload,
    register_user_in_memory,
    verify_basic_credentials,
    verify_docs_credentials,
)
limiter = Limiter(key_func=get_remote_address)


def rate_limit_exceeded_handler(
    request: Request,
    exc: RateLimitExceeded,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content={"detail": "Too many requests"},
    )


app = FastAPI(
    title="Контрольная работа №3 — FastAPI",
    description="Серверное приложение: аутентификация, JWT, RBAC, PostgreSQL, Todo CRUD",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)


# ---------------------------------------------------------------------------
# Задание 6.3: управление документацией (DEV / PROD)
# ---------------------------------------------------------------------------


def _register_docs_routes(application: FastAPI) -> None:
    if settings.is_dev:

        @application.get("/docs", include_in_schema=False)
        async def custom_docs(_: None = Depends(verify_docs_credentials)) -> Any:
            return get_swagger_ui_html(
                openapi_url="/openapi.json",
                title=f"{application.title} — Swagger UI",
            )

        @application.get("/openapi.json", include_in_schema=False)
        async def custom_openapi(_: None = Depends(verify_docs_credentials)) -> JSONResponse:
            return JSONResponse(application.openapi())

        @application.get("/redoc", include_in_schema=False)
        async def hidden_redoc() -> None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)

    else:

        @application.get("/docs", include_in_schema=False)
        @application.get("/openapi.json", include_in_schema=False)
        @application.get("/redoc", include_in_schema=False)
        async def docs_not_found() -> None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)


_register_docs_routes(app)


@app.on_event("startup")
def startup_init_db() -> None:
    """Создаёт таблицы при первом запуске, если их ещё нет."""
    try:
        from init_db import init_database

        init_database(silent=True)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Задание 6.1: GET /task61/login — базовая аутентификация
# ---------------------------------------------------------------------------


def verify_task61_credentials(
    credentials: HTTPBasicCredentials = Depends(basic_security),
) -> str:
    verify_basic_credentials(credentials)
    return credentials.username


@app.get(
    "/task61/login",
    tags=["Задание 6.1"],
    summary="Базовая аутентификация (секретное сообщение)",
)
def task61_login(_: str = Depends(verify_task61_credentials)) -> PlainTextResponse:
    return PlainTextResponse("You got my secret, welcome")


# ---------------------------------------------------------------------------
# Задание 6.2: in-memory register + GET login
# ---------------------------------------------------------------------------


@app.post("/task62/register", tags=["Задание 6.2"])
def task62_register(user: User) -> MessageResponse:
    if find_user_in_memory(user.username) is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User already registered",
        )
    register_user_in_memory(user.username, user.password)
    return MessageResponse(message=f"User '{user.username}' successfully registered")


@app.get("/task62/login", tags=["Задание 6.2"])
def task62_login(current_user=Depends(auth_user)) -> MessageResponse:
    return MessageResponse(message=f"Welcome, {current_user.username}!")


# ---------------------------------------------------------------------------
# Задание 6.5 + 7.1: регистрация и JWT-логин (PostgreSQL)
# ---------------------------------------------------------------------------


@app.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    tags=["Аутентификация"],
)
@limiter.limit("1/minute")
def register_user(request: Request, user: UserRegister) -> MessageResponse:
    if user_exists(user.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists",
        )
    create_user_with_hash(user.username, user.password, user.role)
    return MessageResponse(message="New user created")


@app.post("/login", response_model=Token, tags=["Аутентификация"])
@limiter.limit("5/minute")
def login_user(request: Request, credentials: UserLogin) -> Token:
    if not user_exists(credentials.username):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    user = authenticate_db_user(credentials.username, credentials.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed",
        )
    username, role = user
    token = create_access_token(username, extra_claims={"role": role})
    return Token(access_token=token)


@app.get("/protected_resource", tags=["Аутентификация"])
def protected_resource(
    _: dict = Depends(get_token_payload),
    __: str = Depends(require_roles("admin", "user")),
) -> MessageResponse:
    return MessageResponse(message="Access granted")


# ---------------------------------------------------------------------------
# Задание 8.1: регистрация в PostgreSQL (пароль в открытом виде)
# ---------------------------------------------------------------------------


@app.post("/register/db", tags=["Задание 8.1"])
def register_user_db(user: UserDBRegister) -> MessageResponse:
    if user_exists(user.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists",
        )
    try:
        create_user_plain(user.username, user.password)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error",
        ) from exc
    return MessageResponse(message="User registered successfully!")


# ---------------------------------------------------------------------------
# Задание 7.1: RBAC — эндпоинты по ролям
# ---------------------------------------------------------------------------


@app.post(
    "/admin/resources",
    response_model=DemoResource,
    tags=["RBAC"],
)
def admin_create_resource(
    resource: DemoResourceCreate,
    _: str = Depends(require_permission("create")),
) -> DemoResource:
    resource_id = get_next_resource_id()
    demo_resources[resource_id] = {
        "id": resource_id,
        "name": resource.name,
        "data": resource.data,
    }
    return DemoResource(**demo_resources[resource_id])


@app.get(
    "/resources/{resource_id}",
    response_model=DemoResource,
    tags=["RBAC"],
)
def read_resource(
    resource_id: int,
    _: str = Depends(require_permission("read")),
) -> DemoResource:
    if resource_id not in demo_resources:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
    return DemoResource(**demo_resources[resource_id])


@app.put(
    "/resources/{resource_id}",
    response_model=DemoResource,
    tags=["RBAC"],
)
def update_resource(
    resource_id: int,
    resource: DemoResourceUpdate,
    _: str = Depends(require_permission("update")),
) -> DemoResource:
    if resource_id not in demo_resources:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
    stored = demo_resources[resource_id]
    if resource.name is not None:
        stored["name"] = resource.name
    if resource.data is not None:
        stored["data"] = resource.data
    return DemoResource(**stored)


@app.delete("/resources/{resource_id}", tags=["RBAC"])
def delete_resource(
    resource_id: int,
    _: str = Depends(require_permission("delete")),
) -> MessageResponse:
    if resource_id not in demo_resources:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
    del demo_resources[resource_id]
    return MessageResponse(message="Resource deleted successfully")


@app.get("/guest/resources", tags=["RBAC"])
def guest_list_resources(
    role: str = Depends(require_roles("admin", "user", "guest")),
) -> dict[str, list[DemoResource]]:
    return {
        "role": role,
        "resources": [DemoResource(**item) for item in demo_resources.values()],
    }


# ---------------------------------------------------------------------------
# Задание 8.2: Todo CRUD
# ---------------------------------------------------------------------------


@app.post("/todos", response_model=Todo, status_code=status.HTTP_201_CREATED, tags=["Todos"])
def create_todo_item(todo: TodoCreate) -> Todo:
    created = create_todo(todo.title, todo.description)
    return Todo(**created)


@app.get("/todos/{todo_id}", response_model=Todo, tags=["Todos"])
def read_todo_item(todo_id: int) -> Todo:
    item = get_todo(todo_id)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Todo not found")
    return Todo(**item)


@app.put("/todos/{todo_id}", response_model=Todo, tags=["Todos"])
def update_todo_item(todo_id: int, todo: TodoUpdate) -> Todo:
    updated = update_todo(todo_id, todo.title, todo.description, todo.completed)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Todo not found")
    return Todo(**updated)


@app.delete("/todos/{todo_id}", tags=["Todos"])
def delete_todo_item(todo_id: int) -> MessageResponse:
    if not delete_todo(todo_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Todo not found")
    return MessageResponse(message="Todo deleted successfully")


@app.get("/health", tags=["Служебные"])
def health_check() -> dict[str, str]:
    return {"status": "ok", "mode": settings.mode}
