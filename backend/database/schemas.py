"""Pydantic v2 request and response schemas for AI-SOC."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: "UserOut"


class LoginRequest(BaseModel):
    email: str
    password: str


class RegisterRequest(BaseModel):
    email: str
    full_name: str
    password: str = Field(min_length=6)
    role: str = "INDIVIDUAL_USER"
    organization_id: int | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    organization_id: int | None = None
    is_active: bool
    created_at: datetime


class UserCreate(BaseModel):
    email: str
    full_name: str
    password: str = Field(min_length=6)
    role: str = "EMPLOYEE"
    organization_id: int | None = None


class OrganizationCreate(BaseModel):
    name: str
    slug: str
    plan_tier: str = "enterprise"
    security_policy: dict[str, Any] = Field(default_factory=dict)


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: str
    plan_tier: str
    security_policy: dict[str, Any]
    created_at: datetime


class DeviceCreate(BaseModel):
    organization_id: int | None = None
    hostname: str
    ip_address: str
    os_type: str = "Linux"
    status: str = "protected"
    risk_score: int = 5


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    hostname: str
    ip_address: str
    os_type: str
    status: str
    risk_score: int
    last_seen: datetime


class URLScanRequest(BaseModel):
    url: str


class PhishingScanRequest(BaseModel):
    subject: str = ""
    body: str
    sender: str = ""


class IngestEventRequest(BaseModel):
    source_type: str = "application"
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    username: str | None = None
    hostname: str | None = None
    event_type: str = "security_event"
    failed_attempts: int = 0
    distinct_ips_24h: int = 1
    bytes_transferred: int = 0
    command: str = ""
    message: str = ""
    timestamp: str | None = None
    organization_id: int | None = None


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int | None
    user_id: int | None
    incident_id: int | None
    title: str
    source_type: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    hostname: str | None
    event_type: str
    category: str
    severity: str
    risk_score: float
    risk_score_100: int
    confidence: float
    status: str
    message: str
    reasons: list[Any]
    mitre_attck: dict[str, Any]
    threat_intel: dict[str, Any]
    created_at: datetime


class AlertStatusUpdate(BaseModel):
    status: str


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int | None
    incident_code: str
    title: str
    severity: str
    status: str
    risk_score_100: int
    assigned_to: str | None
    source_ips: list[Any]
    affected_users: list[Any]
    categories: list[Any]
    timeline: list[Any]
    investigation_summary: str
    markdown_report: str
    created_at: datetime


class IncidentStatusUpdate(BaseModel):
    status: str
    assigned_to: str | None = None


class InvestigationRequest(BaseModel):
    incident_id: int
    question: str = ""


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None
    organization_id: int | None
    title: str
    message: str
    severity: str
    is_read: bool
    created_at: datetime
