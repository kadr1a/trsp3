from collections.abc import Callable
from typing import Any

from fastapi import Depends, HTTPException, status

from security import get_token_payload

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"create", "read", "update", "delete"},
    "user": {"read", "update"},
    "guest": {"read"},
}

# Демо-ресурсы для RBAC (in-memory)
demo_resources: dict[int, dict[str, Any]] = {}
_next_resource_id = 1


def get_next_resource_id() -> int:
    global _next_resource_id
    resource_id = _next_resource_id
    _next_resource_id += 1
    return resource_id


def get_user_role(payload: dict[str, Any] = Depends(get_token_payload)) -> str:
    role = payload.get("role")
    if not role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Role not found in token",
        )
    return str(role)


def require_roles(*allowed_roles: str) -> Callable:
    def dependency(role: str = Depends(get_user_role)) -> str:
        if role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied for role '{role}'",
            )
        return role

    return dependency


def require_permission(permission: str) -> Callable:
    def dependency(role: str = Depends(get_user_role)) -> str:
        if permission not in ROLE_PERMISSIONS.get(role, set()):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission}' denied for role '{role}'",
            )
        return role

    return dependency
