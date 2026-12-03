"""End-to-end tests: registration -> pending -> admin approval -> login -> core features -> history,
plus authorization / security checks. Run from webapp/:  python -m pytest -q tests"""
import io
import os
import re
import sqlite3
import sys

import pandas as pd
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app import create_app  # noqa: E402

RAW_CSV = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "data", "raw",
                                       "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"))


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("webapp")
    return create_app({"DATABASE": str(tmp / "test.db"), "RESULTS_STORE": str(tmp / "results"), "TESTING": True})


def token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def register(client, name, email, pw="Secret123"):
    return client.post("/register", data={"csrf_token": token(client, "/register"), "name": name, "email": email,
                                          "password": pw, "confirm": pw, "role": "admin"})


def login(client, email, pw="Secret123"):
    return client.post("/login", data={"csrf_token": token(client), "email": email, "password": pw})


def admin_login(client, pw="Admin@123"):
    return client.post("/admin/login", data={"csrf_token": token(client, "/admin/login"), "username": "admin", "password": pw})


def user_row(app, email):
    con = sqlite3.connect(app.config["DATABASE"]); con.row_factory = sqlite3.Row
    r = con.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone(); con.close()
    return r


def test_default_admin_created_with_hashed_password(app):
    con = sqlite3.connect(app.config["DATABASE"])
    role, status, pw_hash = con.execute("SELECT role, status, password_hash FROM users WHERE username='admin'").fetchone()
    con.close()
    assert (role, status) == ("admin", "APPROVED")
    assert pw_hash != "Admin@123" and pw_hash.startswith(("scrypt:", "pbkdf2:"))


def test_full_user_flow(app):
    u, adm = app.test_client(), app.test_client()
    # 1. register -> PENDING (role field injection ignored)
    r = register(u, "Alice Analyst", "alice@example.com")
    assert r.status_code == 200 and b"PENDING" in r.data
    row = user_row(app, "alice@example.com")
    assert row["status"] == "PENDING" and row["role"] == "user"
    # 2. pending user cannot log in or reach protected pages
    r = login(u, "alice@example.com")
    assert r.status_code == 403 and b"Approval pending" in r.data
    assert u.get("/dashboard").status_code == 302
    # 3. admin login + approval
    assert admin_login(adm, "wrong").status_code == 401
    r = admin_login(adm)
    assert r.status_code == 302 and r.headers["Location"].endswith("/admin")
    assert b"alice@example.com" in adm.get("/admin").data
    r = adm.post(f"/admin/users/{row['id']}/approve", data={"csrf_token": token(adm, "/admin/users")})
    assert r.status_code == 302 and user_row(app, "alice@example.com")["status"] == "APPROVED"
    # 4. user login -> dashboard
    r = login(u, "alice@example.com")
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    assert b"Welcome, Alice Analyst" in u.get("/dashboard").data
    # 5. single-flow analysis with a real held-out PortScan flow
    sample = pd.read_csv(os.path.join(os.path.dirname(RAW_CSV), "..", "processed", "sample_input.csv"))
    feats = app.extensions["predictor"].features
    flow = sample[sample["Actual_Category"] == "PortScan"].iloc[0]
    data = {f: str(flow[f]) for f in feats}
    data.update(csrf_token=token(u, "/analyze"), preset="")
    r = u.post("/analyze", data=data)
    assert r.status_code == 200 and b"Attack detected" in r.data and b"PortScan" in r.data
    # invalid numeric input rejected
    bad = dict(data); bad[feats[0]] = "abc"
    assert u.post("/analyze", data=bad).status_code == 400
    # 6. batch scan of the 24 sample test flows -> 100% accuracy against their labels
    r = u.post("/batch", data={"csrf_token": token(u, "/batch"), "use_sample": "1"})
    assert r.status_code == 302
    detail = u.get(r.headers["Location"])
    assert detail.status_code == 200 and b"Accuracy vs labels" in detail.data
    # 7. upload a real raw CIC-IDS2017 CSV slice (leading-space headers, original Label column)
    raw = pd.read_csv(RAW_CSV, nrows=3000)
    buf = io.BytesIO(raw.to_csv(index=False).encode())
    r = u.post("/batch", data={"csrf_token": token(u, "/batch"), "file": (buf, "portscan_slice.csv")},
               content_type="multipart/form-data")
    assert r.status_code == 302
    # bad uploads
    r = u.post("/batch", data={"csrf_token": token(u, "/batch"), "file": (io.BytesIO(b"a,b\n1,2\n"), "x.txt")},
               content_type="multipart/form-data")
    assert r.status_code == 400
    r = u.post("/batch", data={"csrf_token": token(u, "/batch"), "file": (io.BytesIO(b"a,b\n1,2\n"), "x.csv")},
               content_type="multipart/form-data")
    assert r.status_code == 400 and b"Missing required feature" in r.data
    # 8. history: own records, detail and download
    hist = u.get("/api/history").get_json()
    assert len(hist) == 3 and {h["mode"] for h in hist} == {"single", "batch"}
    upload = next(h for h in hist if h["source"] == "portscan_slice.csv")
    assert upload["n_flows"] == 3000 and upload["accuracy"] is not None and upload["accuracy"] > 0.95
    assert u.get("/history").status_code == 200
    dl = u.get(f"/history/{upload['id']}/download")
    assert dl.status_code == 200 and dl.data.startswith(b"Row,Actual_Category,Predicted_Category")
    # 9. JSON API (needs CSRF header)
    payload = {"flows": [{f: float(flow[f]) for f in feats}]}
    assert u.post("/api/predict", json=payload).status_code == 400
    r = u.post("/api/predict", json=payload, headers={"X-CSRFToken": token(u, "/dashboard")})
    assert r.status_code == 200 and r.get_json()["predictions"][0]["Predicted_Category"] == "PortScan"
    # 10. profile update + password change
    t = token(u, "/profile")
    u.post("/profile", data={"csrf_token": t, "action": "update_name", "name": "Alice A"})
    assert user_row(app, "alice@example.com")["name"] == "Alice A"
    u.post("/profile", data={"csrf_token": t, "action": "change_password", "current": "Secret123", "new": "NewPass456", "confirm": "NewPass456"})
    # 11. admin sees all records and activity
    assert b"portscan_slice.csv" in adm.get("/admin/records").data
    act = adm.get("/admin/activity").get_data(as_text=True)
    for ev in ("register", "login_blocked", "admin_approve", "analysis_batch", "analysis_single", "download", "password_change"):
        assert ev in act
    assert adm.get(f"/admin/records/{upload['id']}").status_code == 200
    # logout
    u.post("/logout", data={"csrf_token": token(u, "/dashboard")})
    assert u.get("/dashboard").status_code == 302
    assert login(u, "alice@example.com", "NewPass456").status_code == 302


def test_isolation_between_users_and_roles(app):
    adm, b = app.test_client(), app.test_client()
    admin_login(adm)
    register(b, "Bob Builder", "bob@example.com")
    bob = user_row(app, "bob@example.com")
    adm.post(f"/admin/users/{bob['id']}/approve", data={"csrf_token": token(adm, "/admin/users")})
    login(b, "bob@example.com")
    con = sqlite3.connect(app.config["DATABASE"])
    alice_record = con.execute("SELECT a.id FROM analyses a JOIN users u ON u.id=a.user_id WHERE u.email='alice@example.com'").fetchone()[0]
    con.close()
    assert b.get(f"/history/{alice_record}").status_code == 404
    assert b.get(f"/history/{alice_record}/download").status_code == 404
    assert b.get("/api/history").get_json() == []
    # user cannot use admin pages / actions; admin cannot use user pages
    for path in ("/admin", "/admin/users", "/admin/records", "/admin/activity", f"/admin/records/{alice_record}"):
        assert b.get(path).status_code == 403, path
    assert b.post(f"/admin/users/{bob['id']}/approve", data={"csrf_token": token(b, "/dashboard")}).status_code == 403
    assert adm.get("/dashboard").status_code == 403
    # rejecting an active user ends their access immediately and blocks login
    adm.post(f"/admin/users/{bob['id']}/reject", data={"csrf_token": token(adm, "/admin/users")})
    assert b.get("/dashboard").status_code == 302
    r = login(b, "bob@example.com")
    assert r.status_code == 403 and b"rejected" in r.data


def test_unauthenticated_access_blocked(app):
    c = app.test_client()
    for path in ("/dashboard", "/analyze", "/batch", "/model", "/history", "/history/1", "/history/1/download", "/profile"):
        r = c.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path
    for path in ("/admin", "/admin/users", "/admin/records", "/admin/activity"):
        r = c.get(path)
        assert r.status_code == 302 and "/admin/login" in r.headers["Location"], path
    assert c.get("/api/history").status_code == 401
    assert c.post("/api/predict", json={"flows": [{}]}, headers={"X-CSRFToken": token(c)}).status_code == 401
    assert c.get("/evaluation/confusion").status_code == 401


def test_csrf_and_registration_validation(app):
    c = app.test_client()
    assert c.post("/login", data={"email": "x@example.com", "password": "x"}).status_code == 400
    r = c.post("/register", data={"csrf_token": token(c, "/register"), "name": "A", "email": "bad",
                                  "password": "short", "confirm": "other"})
    assert r.status_code == 400 and b"valid email" in r.data
    assert register(c, "Dup User", "alice@example.com").status_code == 400  # duplicate email


def test_open_redirect_and_bruteforce(app):
    c = app.test_client()
    r = c.post("/login?next=//evil.com", data={"csrf_token": token(c), "email": "alice@example.com", "password": "NewPass456"})
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    c2 = app.test_client()
    for _ in range(5):
        assert login(c2, "victim@example.com", "nope").status_code == 401
    assert login(c2, "victim@example.com", "nope").status_code == 429
