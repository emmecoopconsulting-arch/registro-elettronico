import os
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from pathlib import Path
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import select, desc

from db import Base, engine, get_db
from models import Site, Person, PresenceEvent, EventType

app = FastAPI(title="Presenze", version="0.1.0")
app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", "dev-session-secret"),
    https_only=False,
    same_site="lax",
)
BASE_DIR = Path(__file__).resolve().parent
UI_PATH = BASE_DIR / "ui" / "index.html"
LOGIN_PATH = BASE_DIR / "ui" / "login.html"
ADMIN_USER = os.getenv("APP_ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("APP_ADMIN_PASS", "admin")

INIT_DB = os.getenv("APP_INIT_DB", "true").lower() == "true"

@app.on_event("startup")
def startup():
    if INIT_DB:
        Base.metadata.create_all(bind=engine)

class SiteCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    city: Optional[str] = Field(default=None, max_length=120)

class PersonCreate(BaseModel):
    site_id: int
    full_name: str = Field(min_length=2, max_length=160)
    badge_code: Optional[str] = Field(default=None, max_length=64)

class Punch(BaseModel):
    site_id: int
    person_id: Optional[int] = None
    badge_code: Optional[str] = None

def now_utc():
    return datetime.now(timezone.utc)

@app.get("/health")
def health():
    return {"ok": True}

def require_auth(request: Request):
    if not request.session.get("user"):
        raise HTTPException(status_code=401, detail="Authentication required")

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if request.session.get("user"):
        return RedirectResponse("/", status_code=302)
    error = request.query_params.get("error")
    html = LOGIN_PATH.read_text(encoding="utf-8")
    return HTMLResponse(html.replace("{{error}}", "Credenziali non valide." if error else ""))

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if username != ADMIN_USER or password != ADMIN_PASS:
        return RedirectResponse("/login?error=1", status_code=302)
    request.session["user"] = username
    return RedirectResponse("/", status_code=302)

@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=302)

@app.get("/", response_class=HTMLResponse)
def ui(request: Request):
    if not request.session.get("user"):
        return RedirectResponse("/login", status_code=302)
    return HTMLResponse(UI_PATH.read_text(encoding="utf-8"))

@app.post("/sites")
def create_site(
    payload: SiteCreate,
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    existing = db.scalar(select(Site).where(Site.name == payload.name))
    if existing:
        raise HTTPException(status_code=409, detail="Site already exists")
    s = Site(name=payload.name, city=payload.city)
    db.add(s)
    db.commit()
    db.refresh(s)
    return s

@app.get("/sites")
def list_sites(
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    return db.scalars(select(Site).order_by(Site.name)).all()

@app.post("/people")
def create_person(
    payload: PersonCreate,
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    # site exists?
    site = db.get(Site, payload.site_id)
    if not site:
        raise HTTPException(status_code=404, detail="Site not found")

    p = Person(site_id=payload.site_id, full_name=payload.full_name, badge_code=payload.badge_code)
    db.add(p)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(status_code=400, detail="Invalid data (badge may be duplicate in same site)")
    db.refresh(p)
    return p

@app.get("/people")
def list_people(
    site_id: int,
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    return db.scalars(
        select(Person).where(Person.site_id == site_id).order_by(Person.full_name)
    ).all()

def resolve_person(db: Session, site_id: int, person_id: Optional[int], badge_code: Optional[str]) -> Person:
    if person_id is not None:
        p = db.get(Person, person_id)
        if not p or p.site_id != site_id:
            raise HTTPException(status_code=404, detail="Person not found in this site")
        return p
    if badge_code:
        p = db.scalar(select(Person).where(Person.site_id == site_id, Person.badge_code == badge_code))
        if not p:
            raise HTTPException(status_code=404, detail="Badge not found in this site")
        return p
    raise HTTPException(status_code=400, detail="Provide person_id or badge_code")

def last_event(db: Session, site_id: int, person_id: int) -> Optional[PresenceEvent]:
    return db.scalar(
        select(PresenceEvent)
        .where(PresenceEvent.site_id == site_id, PresenceEvent.person_id == person_id)
        .order_by(desc(PresenceEvent.ts))
        .limit(1)
    )

@app.post("/enter")
def enter(
    payload: Punch,
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    p = resolve_person(db, payload.site_id, payload.person_id, payload.badge_code)
    le = last_event(db, payload.site_id, p.id)
    if le and le.event_type == EventType.IN.value:
        raise HTTPException(status_code=409, detail="Already IN (missing OUT?)")

    ev = PresenceEvent(site_id=payload.site_id, person_id=p.id, event_type=EventType.IN.value, ts=now_utc())
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return {"event_id": ev.id, "person_id": p.id, "site_id": payload.site_id, "event_type": ev.event_type, "ts": ev.ts}

@app.post("/exit")
def exit_(
    payload: Punch,
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    p = resolve_person(db, payload.site_id, payload.person_id, payload.badge_code)
    le = last_event(db, payload.site_id, p.id)
    if not le or le.event_type != EventType.IN.value:
        raise HTTPException(status_code=409, detail="Not IN (missing IN?)")

    ev = PresenceEvent(site_id=payload.site_id, person_id=p.id, event_type=EventType.OUT.value, ts=now_utc())
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return {"event_id": ev.id, "person_id": p.id, "site_id": payload.site_id, "event_type": ev.event_type, "ts": ev.ts}

@app.get("/status/site/{site_id}")
def status_site(
    site_id: int,
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    # elenco persone + stato (IN/OUT) basato sull'ultimo evento
    people = db.scalars(select(Person).where(Person.site_id == site_id).order_by(Person.full_name)).all()
    out = []
    for p in people:
        le = last_event(db, site_id, p.id)
        state = le.event_type if le else "NONE"
        out.append({
            "person_id": p.id,
            "full_name": p.full_name,
            "badge_code": p.badge_code,
            "state": state,
            "last_ts": le.ts if le else None
        })
    return {"site_id": site_id, "people": out}
