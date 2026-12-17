"""Granular permission matrix mapped to AI-SOC roles."""

from __future__ import annotations

from backend.auth.rbac import Role

ROLE_PERMISSIONS: dict[Role, set[str]] = {
    Role.SUPER_ADMIN: {
        "platform:configure",
        "org:create",
        "org:read",
        "org:manage",
        "users:read",
        "users:manage",
        "devices:read",
        "devices:manage",
        "alerts:read",
        "alerts:write",
        "incidents:read",
        "incidents:manage",
        "investigation:run",
        "scanners:run",
        "reports:read",
        "reports:generate",
        "notifications:read",
    },
    Role.ORGANIZATION_ADMIN: {
        "org:read",
        "org:manage",
        "users:read",
        "users:manage",
        "devices:read",
        "devices:manage",
        "alerts:read",
        "alerts:write",
        "incidents:read",
        "incidents:manage",
        "investigation:run",
        "scanners:run",
        "reports:read",
        "reports:generate",
        "notifications:read",
    },
    Role.SECURITY_ANALYST: {
        "org:read",
        "devices:read",
        "alerts:read",
        "alerts:write",
        "incidents:read",
        "incidents:manage",
        "investigation:run",
        "scanners:run",
        "reports:read",
        "reports:generate",
        "notifications:read",
    },
    Role.EMPLOYEE: {
        "alerts:read_personal",
        "scanners:run",
        "notifications:read",
    },
    Role.INDIVIDUAL_USER: {
        "alerts:read_personal",
        "scanners:run",
        "notifications:read",
    },
}


def has_permission(role: str | Role, permission: str) -> bool:
    try:
        role_enum = role if isinstance(role, Role) else Role(role)
    except ValueError:
        return False
    return permission in ROLE_PERMISSIONS.get(role_enum, set())
