import os
import hashlib
import secrets
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Request, Form, Query
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from pathlib import Path
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import select, desc

from db import Base, engine, get_db
from models import Site, Person, PresenceEvent, EventType, AppUser, AuditLog, ApiKey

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
PASSWORD_SALT = os.getenv("APP_PASSWORD_SALT", "dev-password-salt")

INIT_DB = os.getenv("APP_INIT_DB", "true").lower() == "true"

@app.on_event("startup")
def startup():
    if INIT_DB:
        Base.metadata.create_all(bind=engine)
        ensure_user_permissions_column()

def ensure_user_permissions_column():
    with engine.begin() as conn:
        dialect = conn.dialect.name
        if dialect == "postgresql":
            conn.exec_driver_sql(
                "ALTER TABLE app_users ADD COLUMN IF NOT EXISTS permissions VARCHAR(255) DEFAULT 'presenze'"
            )
            conn.exec_driver_sql(
                "UPDATE app_users SET permissions = 'presenze' WHERE permissions IS NULL"
            )
        elif dialect == "sqlite":
            result = conn.exec_driver_sql("PRAGMA table_info(app_users)").fetchall()
            columns = {row[1] for row in result}
            if "permissions" not in columns:
                conn.exec_driver_sql(
                    "ALTER TABLE app_users ADD COLUMN permissions VARCHAR(255) DEFAULT 'presenze'"
                )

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

class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=4, max_length=120)
    permissions: list[str] = Field(default_factory=lambda: ["presenze"])

class UserUpdate(BaseModel):
    is_active: Optional[bool] = None
    permissions: Optional[list[str]] = None

class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    permissions: list[str] = Field(default_factory=lambda: ["presenze"])

class AttendanceSummary(BaseModel):
    person_id: int
    full_name: str
    total_events: int
    in_count: int
    out_count: int
    first_event: Optional[datetime]
    last_event: Optional[datetime]

def now_utc():
    return datetime.now(timezone.utc)

def hash_password(password: str) -> str:
    salted = f"{PASSWORD_SALT}:{password}".encode("utf-8")
    return hashlib.sha256(salted).hexdigest()

def hash_api_key(token: str) -> str:
    salted = f"{PASSWORD_SALT}:{token}".encode("utf-8")
    return hashlib.sha256(salted).hexdigest()

def parse_permissions(raw: Optional[str]) -> set[str]:
    if not raw:
        return set()
    return {p.strip() for p in raw.split(",") if p.strip()}

def serialize_permissions(perms: list[str]) -> str:
    normalized = [p.strip() for p in perms if p and p.strip()]
    return ",".join(sorted(set(normalized)))

def log_action(
    db: Session,
    request: Request,
    action: str,
    details: Optional[str] = None,
    username: Optional[str] = None,
):
    user = username or request.session.get("user")
    entry = AuditLog(
        username=user,
        action=action,
        details=details,
        ip_address=request.client.host if request.client else None,
    )
    db.add(entry)
    db.commit()

@app.get("/health")
def health():
    return {"ok": True}

def require_auth(request: Request):
    if not request.session.get("user"):
        raise HTTPException(status_code=401, detail="Authentication required")

def require_permission(permission: str):
    def checker(
        request: Request,
        db: Session = Depends(get_db),
    ):
        user = request.session.get("user")
        if user:
            if user == ADMIN_USER:
                return
            record = db.scalar(select(AppUser).where(AppUser.username == user, AppUser.is_active == True))
            if not record:
                raise HTTPException(status_code=403, detail="User inactive")
            if permission not in parse_permissions(record.permissions):
                raise HTTPException(status_code=403, detail="Permission denied")
            return
        api_key = request.headers.get("X-API-Key")
        if not api_key:
            raise HTTPException(status_code=401, detail="Authentication required")
        key_hash = hash_api_key(api_key)
        key = db.scalar(
            select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.revoked_at == None)
        )
        if not key:
            raise HTTPException(status_code=403, detail="Invalid API key")
        if permission not in parse_permissions(key.permissions):
            raise HTTPException(status_code=403, detail="Permission denied")
    return checker

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if request.session.get("user"):
        return RedirectResponse("/", status_code=302)
    error = request.query_params.get("error")
    html = LOGIN_PATH.read_text(encoding="utf-8")
    return HTMLResponse(html.replace("{{error}}", "Credenziali non valide." if error else ""))

@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    if username != ADMIN_USER or password != ADMIN_PASS:
        user = db.scalar(select(AppUser).where(AppUser.username == username, AppUser.is_active == True))
        if not user or user.password_hash != hash_password(password):
            log_action(db, request, "login_failed", f"username={username}", username=username)
            return RedirectResponse("/login?error=1", status_code=302)
    request.session["user"] = username
    log_action(db, request, "login_success", f"username={username}", username=username)
    return RedirectResponse("/", status_code=302)

@app.post("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    log_action(db, request, "logout")
    request.session.clear()
    return RedirectResponse("/login", status_code=302)

@app.get("/", response_class=HTMLResponse)
def ui(request: Request):
    if not request.session.get("user"):
        return RedirectResponse("/login", status_code=302)
    return HTMLResponse(UI_PATH.read_text(encoding="utf-8"))

@app.get("/me")
def me(
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_auth),
):
    username = request.session.get("user")
    if username == ADMIN_USER:
        return {"username": username, "permissions": ["presenze", "utenti", "audit", "storico"]}
    user = db.scalar(select(AppUser).where(AppUser.username == username))
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {"username": username, "permissions": sorted(parse_permissions(user.permissions))}

@app.post("/sites")
def create_site(
    payload: SiteCreate,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("presenze")),
):
    existing = db.scalar(select(Site).where(Site.name == payload.name))
    if existing:
        raise HTTPException(status_code=409, detail="Site already exists")
    s = Site(name=payload.name, city=payload.city)
    db.add(s)
    db.commit()
    db.refresh(s)
    log_action(db, request, "site_created", f"id={s.id} name={s.name}")
    return s

@app.get("/sites")
def list_sites(
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("presenze")),
):
    return db.scalars(select(Site).order_by(Site.name)).all()

@app.post("/people")
def create_person(
    payload: PersonCreate,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("presenze")),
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
    log_action(db, request, "person_created", f"id={p.id} full_name={p.full_name}")
    return p

@app.get("/people")
def list_people(
    site_id: int,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("presenze")),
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
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("presenze")),
):
    p = resolve_person(db, payload.site_id, payload.person_id, payload.badge_code)
    le = last_event(db, payload.site_id, p.id)
    if le and le.event_type == EventType.IN.value:
        raise HTTPException(status_code=409, detail="Already IN (missing OUT?)")

    ev = PresenceEvent(site_id=payload.site_id, person_id=p.id, event_type=EventType.IN.value, ts=now_utc())
    db.add(ev)
    db.commit()
    db.refresh(ev)
    log_action(db, request, "presence_in", f"person_id={p.id} site_id={payload.site_id}")
    return {"event_id": ev.id, "person_id": p.id, "site_id": payload.site_id, "event_type": ev.event_type, "ts": ev.ts}

@app.post("/exit")
def exit_(
    payload: Punch,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("presenze")),
):
    p = resolve_person(db, payload.site_id, payload.person_id, payload.badge_code)
    le = last_event(db, payload.site_id, p.id)
    if not le or le.event_type != EventType.IN.value:
        raise HTTPException(status_code=409, detail="Not IN (missing IN?)")

    ev = PresenceEvent(site_id=payload.site_id, person_id=p.id, event_type=EventType.OUT.value, ts=now_utc())
    db.add(ev)
    db.commit()
    db.refresh(ev)
    log_action(db, request, "presence_out", f"person_id={p.id} site_id={payload.site_id}")
    return {"event_id": ev.id, "person_id": p.id, "site_id": payload.site_id, "event_type": ev.event_type, "ts": ev.ts}

@app.get("/users")
def list_users(
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("utenti")),
):
    users = db.scalars(select(AppUser).order_by(AppUser.username)).all()
    return [
        {
            "id": user.id,
            "username": user.username,
            "is_active": user.is_active,
            "permissions": sorted(parse_permissions(user.permissions)),
            "created_at": user.created_at,
        }
        for user in users
    ]

@app.post("/users")
def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("utenti")),
):
    existing = db.scalar(select(AppUser).where(AppUser.username == payload.username))
    if existing:
        raise HTTPException(status_code=409, detail="User already exists")
    user = AppUser(
        username=payload.username,
        password_hash=hash_password(payload.password),
        permissions=serialize_permissions(payload.permissions),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    log_action(db, request, "user_created", f"id={user.id} username={user.username}")
    return {
        "id": user.id,
        "username": user.username,
        "is_active": user.is_active,
        "permissions": sorted(parse_permissions(user.permissions)),
        "created_at": user.created_at,
    }

@app.patch("/users/{user_id}")
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("utenti")),
):
    user = db.get(AppUser, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    updates = []
    if payload.is_active is not None:
        user.is_active = payload.is_active
        updates.append(f"is_active={payload.is_active}")
    if payload.permissions is not None:
        user.permissions = serialize_permissions(payload.permissions)
        updates.append(f"permissions={user.permissions}")
    db.commit()
    db.refresh(user)
    log_action(db, request, "user_updated", f"id={user.id} {' '.join(updates)}")
    return {
        "id": user.id,
        "username": user.username,
        "is_active": user.is_active,
        "permissions": sorted(parse_permissions(user.permissions)),
        "created_at": user.created_at,
    }
@app.get("/audit-logs")
def list_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("audit")),
):
    safe_limit = max(1, min(limit, 500))
    logs = db.scalars(select(AuditLog).order_by(desc(AuditLog.ts)).limit(safe_limit)).all()
    return [
        {
            "id": entry.id,
            "ts": entry.ts,
            "username": entry.username,
            "action": entry.action,
            "details": entry.details,
            "ip_address": entry.ip_address,
        }
        for entry in logs
    ]

@app.get("/attendance-events")
def list_attendance_events(
    from_: Optional[str] = Query(default=None, alias="from"),
    to: Optional[str] = None,
    person_id: Optional[int] = None,
    site_id: Optional[int] = None,
    page: int = 1,
    page_size: int = 50,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("storico")),
):
    filters = []
    if person_id:
        filters.append(PresenceEvent.person_id == person_id)
    if site_id:
        filters.append(PresenceEvent.site_id == site_id)
    if from_:
        try:
            from_dt = datetime.fromisoformat(from_)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid from date")
        filters.append(PresenceEvent.ts >= from_dt)
    if to:
        try:
            to_dt = datetime.fromisoformat(to)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid to date")
        filters.append(PresenceEvent.ts <= to_dt)

    safe_page = max(1, page)
    safe_size = max(1, min(page_size, 200))
    query = (
        select(PresenceEvent)
        .where(*filters)
        .order_by(desc(PresenceEvent.ts))
        .offset((safe_page - 1) * safe_size)
        .limit(safe_size)
    )
    events = db.scalars(query).all()
    return [
        {
            "id": ev.id,
            "site_id": ev.site_id,
            "person_id": ev.person_id,
            "event_type": ev.event_type,
            "ts": ev.ts,
        }
        for ev in events
    ]

@app.get("/attendance-summary")
def attendance_summary(
    date: Optional[str] = None,
    person_id: Optional[int] = None,
    site_id: Optional[int] = None,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("storico")),
):
    if date:
        try:
            day = datetime.fromisoformat(date).date()
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date")
    else:
        day = datetime.now(timezone.utc).date()
    start = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
    end = datetime.combine(day, datetime.max.time(), tzinfo=timezone.utc)

    filters = [PresenceEvent.ts >= start, PresenceEvent.ts <= end]
    if person_id:
        filters.append(PresenceEvent.person_id == person_id)
    if site_id:
        filters.append(PresenceEvent.site_id == site_id)

    events = db.scalars(select(PresenceEvent).where(*filters).order_by(PresenceEvent.ts)).all()
    people = {p.id: p for p in db.scalars(select(Person)).all()}
    summaries: dict[int, AttendanceSummary] = {}
    for ev in events:
        person = people.get(ev.person_id)
        if not person:
            continue
        summary = summaries.get(ev.person_id)
        if not summary:
            summary = AttendanceSummary(
                person_id=ev.person_id,
                full_name=person.full_name,
                total_events=0,
                in_count=0,
                out_count=0,
                first_event=None,
                last_event=None,
            )
            summaries[ev.person_id] = summary
        summary.total_events += 1
        if ev.event_type == EventType.IN.value:
            summary.in_count += 1
        if ev.event_type == EventType.OUT.value:
            summary.out_count += 1
        summary.first_event = summary.first_event or ev.ts
        summary.last_event = ev.ts
    return [summary.model_dump() for summary in summaries.values()]

@app.get("/api-keys")
def list_api_keys(
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("utenti")),
):
    keys = db.scalars(select(ApiKey).order_by(desc(ApiKey.created_at))).all()
    return [
        {
            "id": key.id,
            "name": key.name,
            "permissions": sorted(parse_permissions(key.permissions)),
            "created_at": key.created_at,
            "revoked_at": key.revoked_at,
        }
        for key in keys
    ]

@app.post("/api-keys")
def create_api_key(
    payload: ApiKeyCreate,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("utenti")),
):
    token = secrets.token_urlsafe(32)
    key = ApiKey(
        name=payload.name,
        key_hash=hash_api_key(token),
        permissions=serialize_permissions(payload.permissions),
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    log_action(db, request, "api_key_created", f"id={key.id} name={key.name}")
    return {
        "id": key.id,
        "name": key.name,
        "permissions": sorted(parse_permissions(key.permissions)),
        "created_at": key.created_at,
        "token": token,
    }

@app.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: int,
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("utenti")),
):
    key = db.get(ApiKey, key_id)
    if not key:
        raise HTTPException(status_code=404, detail="API key not found")
    if key.revoked_at is None:
        key.revoked_at = datetime.now(timezone.utc)
        db.commit()
        log_action(db, request, "api_key_revoked", f"id={key.id} name={key.name}")
    return {"ok": True}

@app.get("/status/site/{site_id}")
def status_site(
    site_id: int,
    db: Session = Depends(get_db),
    _: None = Depends(require_permission("presenze")),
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
