"""Authentication API endpoints (login, register, current user)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import get_current_user
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.schemas import LoginRequest, RegisterRequest, TokenResponse, UserOut
from backend.services.user_service import authenticate_user, register_user

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    # Self-registration is restricted to INDIVIDUAL_USER or EMPLOYEE unless privileged
    role = payload.role if payload.role in {Role.INDIVIDUAL_USER.value, Role.EMPLOYEE.value} else Role.INDIVIDUAL_USER.value
    try:
        user = register_user(
            db=db,
            email=payload.email,
            full_name=payload.full_name,
            password=payload.password,
            role=role,
            organization_id=payload.organization_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    auth = authenticate_user(db, payload.email, payload.password)
    assert auth is not None
    _, token = auth
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    auth = authenticate_user(db, payload.email, payload.password)
    if auth is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    user, token = auth
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return UserOut.model_validate(current_user)
