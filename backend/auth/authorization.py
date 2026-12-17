"""FastAPI authorization dependencies enforcing JWT auth, RBAC, and tenant isolation."""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.auth.permissions import has_permission
from backend.auth.rbac import Role
from backend.auth.tokens import decode_access_token
from backend.database.database import get_db
from backend.database.models import User

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing authentication token")
    try:
        payload = decode_access_token(credentials.credentials)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    user_id = payload.get("sub")
    user = db.query(User).filter(User.id == int(user_id)).first() if user_id else None
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or inactive user")
    return user


def require_roles(*allowed_roles: Role):
    """Dependency factory verifying the current user holds one of allowed_roles."""
    allowed_values = {r.value for r in allowed_roles}

    def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_values:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' is not authorized for this resource",
            )
        return user

    return _checker


def require_permission(permission: str):
    """Dependency factory verifying fine-grained RBAC permission."""
    def _checker(user: User = Depends(get_current_user)) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission}",
            )
        return user

    return _checker


def enforce_tenant_access(user: User, organization_id: int | None) -> int | None:
    """Ensure non-SUPER_ADMIN users can only access their own organization tenant."""
    if user.role == Role.SUPER_ADMIN.value:
        return organization_id
    if organization_id is not None and user.organization_id != organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    return user.organization_id
