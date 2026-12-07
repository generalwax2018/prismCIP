"""CIP-002 impact categorization screener: answers are kept per utility; a run can be filed as R1 evidence."""
import hashlib
import json
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from .. import categorize as cz
from ..auth import audit, csrf_protect, current_user, editor
from ..db import UPLOAD_DIR, get_db
from ..models import Asset, Evidence, Narrative, Requirement, User, utcnow
from ..web import redirect, render, templates

router = APIRouter()
KEY = "cip002:screen"


def _load(db, org_id) -> dict:
    row = db.query(Narrative).filter_by(org_id=org_id, key=KEY).first()
    if not row:
        return {}
    try:
        data = json.loads(row.body)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _ctx(db, user, saved):
    functions = saved.get("functions") or [f.strip() for f in (user.org.registered_functions or "").split(",")
                                           if f.strip()]
    answers = saved.get("answers") or {}
    return dict(functions=functions, answers=answers, saved_at=saved.get("at"), saved_by=saved.get("by"),
                result=cz.evaluate(functions, answers) if saved else None, all_functions=cz.FUNCTIONS,
                high=cz.HIGH, medium=cz.MEDIUM, low=cz.LOW,
                assets=db.query(Asset).filter_by(org_id=user.org_id).order_by(Asset.name).all())


@router.get("/categorize")
def page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return render(request, "categorize.html", user, **_ctx(db, user, _load(db, user.org_id)))


@router.post("/categorize", dependencies=[Depends(csrf_protect)])
async def save(request: Request, user: User = Depends(editor), db: Session = Depends(get_db)):
    f = await request.form()
    functions = [k for k, _ in cz.FUNCTIONS if f.get(f"fn_{k}")]
    answers = {k: f.get(k) for k in cz.ALL_KEYS if f.get(k) in cz.ANSWERS}
    at = utcnow()
    saved = dict(functions=functions, answers=answers, at=at.isoformat(timespec="minutes"), by=user.email)
    row = db.query(Narrative).filter_by(org_id=user.org_id, key=KEY).first()
    if not row:
        row = Narrative(org_id=user.org_id, key=KEY, body="", updated_by=user.email)
        db.add(row)
    row.body, row.updated_by, row.updated_at = json.dumps(saved), user.email, at
    result = cz.evaluate(functions, answers)
    audit(db, user, "categorization_screened", f"{result['headline']} ({len(result['unsure'])} not sure)")
    msg = f"Saved. Result: {result['headline']}."
    if f.get("file") == "1":
        ctx = _ctx(db, user, saved)
        report = templates.get_template("categorize_report.html").render(org=user.org, at=at, by=user.email, **ctx)
        org_dir = UPLOAD_DIR / str(user.org_id)
        org_dir.mkdir(parents=True, exist_ok=True)
        stored = f"{uuid.uuid4().hex}.html"
        (org_dir / stored).write_bytes(report.encode())
        req = db.query(Requirement).filter_by(code="CIP-002 R1.3").first()
        db.add(Evidence(org_id=user.org_id, requirement_id=req.id, title="CIP-002 impact categorization screening",
                        description=f"{result['headline']}. {len(result['hits'])} high/medium criteria met, "
                                    f"{len(result['unsure'])} answer(s) to confirm. Screening aid, reviewed by "
                                    f"{user.email}.",
                        performed_on=at.date(), file_name=f"cip002_screening_{at:%Y%m%d}.html",
                        stored_name=stored, sha256=hashlib.sha256(report.encode()).hexdigest(),
                        uploaded_by=user.email))
        audit(db, user, "evidence_filed", "CIP-002 impact categorization screening")
        msg += " Filed as CIP-002 R1.3 evidence."
    db.commit()
    return redirect("/categorize#result", msg, request)
