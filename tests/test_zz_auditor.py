"""Read-only auditor links: issue, view, download (logged and locked), expire and revoke."""
import io
import re
from datetime import date, timedelta

from fastapi.testclient import TestClient

from tests.test_app import CSRF  # noqa: F401  (sets up the test data directory)
from app.db import SessionLocal
from app.main import app
from app.models import AuditLog, AuditorLink, Evidence, Requirement

LINK = re.compile(r"/auditor/([A-Za-z0-9_\-]{30,})")


def _login(c):
    r = c.post("/login", data=dict(csrf=CSRF.search(c.get("/login").text).group(1), email="admin@coop.test",
                                   password="correct-horse-battery"), follow_redirects=False)
    assert r.status_code == 303


def test_auditor_link_lifecycle():
    with TestClient(app) as c:
        _login(c)
        with SessionLocal() as db:
            rid = db.query(Requirement).filter_by(code="CIP-003 Att1 S1").first().id
        page = c.get(f"/requirements/{rid}").text
        r = c.post(f"/requirements/{rid}/evidence",
                   data=dict(csrf=CSRF.search(page).group(1), title="Awareness memo Q1", performed_on="2026-02-01"),
                   files={"file": ("memo.pdf", io.BytesIO(b"%PDF-1.4 awareness"), "application/pdf")},
                   follow_redirects=False)
        assert r.status_code == 303
        page = c.get("/auditor-links")
        assert page.status_code == 200
        r = c.post("/auditor-links", data=dict(csrf=CSRF.search(page.text).group(1), label="WECC team", days="90"),
                   follow_redirects=True)
        tok = LINK.search(r.text).group(1)
        with SessionLocal() as db:
            link = db.query(AuditorLink).filter_by(label="WECC team").one()
            assert link.expires_on == date.today() + timedelta(days=30)      # capped
            assert tok not in link.token_hash
            ev = db.query(Evidence).filter_by(title="Awareness memo Q1").one()
            eid, lid = ev.id, link.id

    with TestClient(app) as guest:  # no session
        v = guest.get(f"/auditor/{tok}")
        assert v.status_code == 200 and "Awareness memo Q1" in v.text and v.headers["cache-control"] == "no-store"
        d = guest.get(f"/auditor/{tok}/evidence/{eid}")
        assert d.status_code == 200 and d.content.startswith(b"%PDF")
        assert guest.get("/auditor/not-a-real-token").status_code == 404
        assert guest.get("/requirements").status_code in (200, 303) and "Awareness memo" not in \
            guest.get("/requirements", follow_redirects=False).text
    with SessionLocal() as db:
        assert db.get(Evidence, eid).locked_at is not None
        acts = {a.action for a in db.query(AuditLog).filter(AuditLog.actor.like("auditor link:%")).all()}
        assert {"auditor_link_viewed", "auditor_evidence_downloaded"} <= acts

    with TestClient(app) as c:
        _login(c)
        page = c.get("/auditor-links").text
        c.post(f"/auditor-links/{lid}/revoke", data=dict(csrf=CSRF.search(page).group(1)))
    with TestClient(app) as guest:
        assert guest.get(f"/auditor/{tok}").status_code == 404
        assert guest.get(f"/auditor/{tok}/evidence/{eid}").status_code == 404


def test_expired_link_refused():
    from app.routes.auditor import _hash
    with SessionLocal() as db:
        org_id = db.query(Requirement).first() and db.query(AuditorLink).first().org_id
        db.add(AuditorLink(org_id=org_id, label="old", token_hash=_hash("expired-token-xyz"),
                           expires_on=date.today() - timedelta(days=1), created_by="t"))
        db.commit()
    with TestClient(app) as guest:
        assert guest.get("/auditor/expired-token-xyz").status_code == 404
