from datetime import datetime
from enum import Enum

from sqlalchemy import String, DateTime, ForeignKey, Integer, UniqueConstraint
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