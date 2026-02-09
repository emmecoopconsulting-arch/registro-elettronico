from datetime import datetime
from enum import Enum

from sqlalchemy import String, DateTime, ForeignKey, Integer, UniqueConstraint, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db import Base

class EventType(str, Enum):
    IN = "IN"
    OUT = "OUT"

class Site(Base):
    __tablename__ = "sites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    city: Mapped[str | None] = mapped_column(String(120), nullable=True)

    people: Mapped[list["Person"]] = relationship(back_populates="site")

class Person(Base):
    __tablename__ = "people"
    __table_args__ = (
        UniqueConstraint("site_id", "badge_code", name="uq_site_badge"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), index=True)

    full_name: Mapped[str] = mapped_column(String(160), index=True)
    badge_code: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    site: Mapped["Site"] = relationship(back_populates="people")
    events: Mapped[list["PresenceEvent"]] = relationship(back_populates="person")

class PresenceEvent(Base):
    __tablename__ = "presence_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), index=True)
    person_id: Mapped[int] = mapped_column(ForeignKey("people.id"), index=True)

    event_type: Mapped[str] = mapped_column(String(3), index=True)  # "IN"/"OUT"
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow, index=True)

    person: Mapped["Person"] = relationship(back_populates="events")

class AppUser(Base):
    __tablename__ = "app_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    permissions: Mapped[str] = mapped_column(String(255), default="presenze")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow, index=True)
    is_active: Mapped[bool] = mapped_column(default=True, index=True)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow, index=True)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(120), index=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)

class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), index=True)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    permissions: Mapped[str] = mapped_column(String(255), default="presenze")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=datetime.utcnow, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
