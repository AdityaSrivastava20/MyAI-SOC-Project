"""User management and authentication service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.auth.authentication import hash_password, verify_password
from backend.auth.tokens import create_access_token
from backend.database.models import User
from backend.database.repositories.user_repo import UserRepository


def register_user(
    db: Session,
    email: str,
    full_name: str,
    password: str,
    role: str = "INDIVIDUAL_USER",
    organization_id: int | None = None,
) -> User:
    repo = UserRepository(db)
    existing = repo.get_by_email(email)
    if existing is not None:
        raise ValueError("Email already registered")
    return repo.create(
        email=email.lower().strip(),
        full_name=full_name.strip(),
        password_hash=hash_password(password),
        role=role,
        organization_id=organization_id,
    )


def authenticate_user(db: Session, email: str, password: str) -> tuple[User, str] | None:
    repo = UserRepository(db)
    user = repo.get_by_email(email)
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        return None
    token = create_access_token(
        subject=str(user.id),
        extra_claims={"role": user.role, "org_id": user.organization_id, "email": user.email},
    )
    return user, token
