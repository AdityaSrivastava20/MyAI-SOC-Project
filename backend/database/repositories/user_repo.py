"""User repository."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.database.models import User


class UserRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, user_id: int) -> User | None:
        return self.db.query(User).filter(User.id == user_id).first()

    def get_by_email(self, email: str) -> User | None:
        return self.db.query(User).filter(User.email == email.lower().strip()).first()

    def list_by_org(self, organization_id: int | None = None) -> list[User]:
        q = self.db.query(User)
        if organization_id is not None:
            q = q.filter(User.organization_id == organization_id)
        return q.order_by(User.id.asc()).all()

    def create(self, **kwargs) -> User:
        user = User(**kwargs)
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        return user
