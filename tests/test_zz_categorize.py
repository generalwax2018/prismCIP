"""CIP-002 categorization screener: logic and the page."""
from tests.test_app import CSRF  # noqa: F401  (sets up the test data directory)
from fastapi.testclient import TestClient

from app import categorize as cz
from app.db import SessionLocal
from app.main import app
from app.models import Evidence


def test_logic_levels():
    no = {k: "no" for k in cz.ALL_KEYS}
    assert cz.evaluate([], no)["level"] == "none"
    assert cz.evaluate(["DP"], no)["level"] == "none"            # DP without 4.1.2 systems
    assert cz.evaluate(["TO"], dict(no, l_sub="yes"))["level"] == "low"
    assert cz.evaluate(["TO"], dict(no, l_sub="yes", m_500kv="yes"))["level"] == "medium"
    assert cz.evaluate(["RC"], dict(no, h_rc="yes", m_500kv="yes"))["level"] == "high"
    r = cz.evaluate(["GO"], dict(no, l_gen="yes", m_pc_gen="unsure"))
    assert r["level"] == "low" and len(r["unsure"]) == 1 and "not sure" in r["detail"]
    assert cz.evaluate(["GO"], {})["level"] == "none"              # nothing answered: all unsure
    assert len(cz.evaluate(["GO"], {})["unsure"]) == len(cz.ALL_KEYS)


def test_page_saves_and_files_evidence():
    with TestClient(app) as c:
        r = c.post("/login", data=dict(csrf=CSRF.search(c.get("/login").text).group(1), email="admin@coop.test",
                                       password="correct-horse-battery"), follow_redirects=False)
        assert r.status_code == 303
        page = c.get("/categorize")
        assert page.status_code == 200 and "High impact criteria" in page.text
        data = {k: "no" for k in cz.ALL_KEYS}
        data.update(fn_TO="on", fn_DP="on", l_sub="yes", m_ufls="unsure", file="1",
                    csrf=CSRF.search(page.text).group(1))
        r = c.post("/categorize", data=data, follow_redirects=False)
        assert r.status_code == 303
        again = c.get("/categorize").text
        assert "Low impact" in again and "Att1 2.10" in again
        with SessionLocal() as db:
            ev = db.query(Evidence).filter_by(title="CIP-002 impact categorization screening").one()
            assert ev.requirement.code == "CIP-002 R1.3" and ev.sha256
