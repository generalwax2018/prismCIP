"""Read-only auditor links.

An admin issues an expiring link for the Regional Entity's audit team. Through it the team sees the requirement
statuses and the current (not superseded) evidence, and can download evidence files, without an account. Only a
SHA-256 of the token is stored, links expire after at most 30 days and can be revoked, every view and download is
written to the activity log, and a downloaded file is locked so it can only be superseded afterwards.
"""
import hashlib
import hmac
import secrets
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ..auth import admin, audit, csrf_protect
from ..compliance import requirement_statuses
from ..db import get_db
from ..models import AuditLog, AuditorLink, Evidence, Organization, User, utcnow
from ..web import redirect, render, s
from .evidence import evidence_path, lock_evidence

router = APIRouter()
MAX_DAYS = 30


def _hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def _link_for(db: Session, token: str) -> AuditorLink | None:
    if not token or len(token) > 100:
        return None
    link = db.query(AuditorLink).filter_by(token_hash=_hash(token)).first()
    if not link or not hmac.compare_digest(link.token_hash, _hash(token)):
        return None
    if link.revoked_at or link.expires_on < date.today():
        return None
    return link


def _log(db: Session, link: AuditorLink, action: str, detail: str) -> None:
    db.add(AuditLog(org_id=link.org_id, actor=f"auditor link: {link.label}"[:200], action=action, detail=detail))


def _private(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


@router.get("/auditor-links")
def links(request: Request, user: User = Depends(admin), db: Session = Depends(get_db)):
    rows = db.query(AuditorLink).filter_by(org_id=user.org_id).order_by(AuditorLink.id.desc()).all()
    return render(request, "auditor_links.html", user, links=rows, today=date.today(), max_days=MAX_DAYS)


@router.post("/auditor-links", dependencies=[Depends(csrf_protect)])
async def create(request: Request, user: User = Depends(admin), db: Session = Depends(get_db)):
    f = await request.form()
    label = s(f, "label")
    if not label:
        return redirect("/auditor-links", "Give the link a label, such as the audit team's name.", request)
    try:
        days = int(f.get("days") or 14)
    except ValueError:
        days = 14
    days = max(1, min(MAX_DAYS, days))
    tok = secrets.token_urlsafe(32)
    link = AuditorLink(org_id=user.org_id, label=label[:200], token_hash=_hash(tok),
                       expires_on=date.today() + timedelta(days=days), created_by=user.email)
    db.add(link)
    audit(db, user, "auditor_link_issued", f"{link.label}, expires {link.expires_on}")
    db.commit()
    url = f"{str(request.base_url).rstrip('/')}/auditor/{tok}"
    return redirect("/auditor-links", f"Auditor link for {link.label} (shown once; send it over a secure channel): "
                                      f"{url}", request)


@router.post("/auditor-links/{lid}/revoke", dependencies=[Depends(csrf_protect)])
def revoke(lid: int, request: Request, user: User = Depends(admin), db: Session = Depends(get_db)):
    link = db.get(AuditorLink, lid)
    if not link or link.org_id != user.org_id:
        raise HTTPException(404)
    if not link.revoked_at:
        link.revoked_at, link.revoked_by = utcnow(), user.email
        audit(db, user, "auditor_link_revoked", link.label)
        db.commit()
    return redirect("/auditor-links", f"Revoked the link for {link.label}.", request)


@router.get("/auditor/{token}")
def view(token: str, request: Request, db: Session = Depends(get_db)):
    link = _link_for(db, token)
    if not link:
        raise HTTPException(404, "This link isn't valid or has expired. Ask the utility for a new one.")
    org = db.get(Organization, link.org_id)
    statuses = requirement_statuses(db, org)
    ev = (db.query(Evidence).filter_by(org_id=org.id, superseded_by_id=None)
          .order_by(Evidence.performed_on.desc()).all())
    by_req: dict[int, list[Evidence]] = {}
    for e in ev:
        by_req.setdefault(e.requirement_id, []).append(e)
    link.uses, link.last_used_at = (link.uses or 0) + 1, utcnow()
    _log(db, link, "auditor_link_viewed", f"{len(ev)} current evidence item(s) listed")
    db.commit()
    return _private(render(request, "auditor_view.html", None, org=org, link=link, statuses=statuses,
                           by_req=by_req, token=token))


@router.get("/auditor/{token}/evidence/{eid}")
def download(token: str, eid: int, db: Session = Depends(get_db)):
    link = _link_for(db, token)
    if not link:
        raise HTTPException(404, "This link isn't valid or has expired.")
    ev = db.get(Evidence, eid)
    if not ev or ev.org_id != link.org_id or ev.superseded_by_id or not ev.stored_name \
            or not evidence_path(ev).exists():
        raise HTTPException(404)
    lock_evidence([ev], f"Downloaded through auditor link '{link.label}'")
    link.last_used_at = utcnow()
    _log(db, link, "auditor_evidence_downloaded", f"{ev.title} ({ev.file_name}, sha256 {(ev.sha256 or '')[:16]}…)")
    db.commit()
    return _private(FileResponse(evidence_path(ev), filename=ev.file_name, media_type="application/octet-stream"))
