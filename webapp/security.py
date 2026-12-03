"""Authentication, authorization, CSRF protection and input validation helpers."""
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import abort, flash, g, jsonify, redirect, request, session, url_for

from db import get_db

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,79}$")
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15


# ---------------------------------------------------------------- CSRF
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def verify_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
        if not sent or not secrets.compare_digest(sent, session.get("_csrf", "")):
            abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")


# ---------------------------------------------------------------- session / current user
def load_current_user():
    g.user = None
    uid = session.get("uid")
    if uid is not None:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if g.user is None:
            session.clear()


def start_session(user):
    session.clear()                     # prevent session fixation
    session.permanent = True
    session["uid"] = user["id"]
    session["role"] = user["role"]
    csrf_token()


def _deny(status, message, login_endpoint):
    if request.path.startswith("/api/"):
        return jsonify({"error": message}), status
    if status == 401:
        flash(message, "warning")
        return redirect(url_for(login_endpoint, next=request.path))
    abort(status, description=message)


def login_required(role):
    """Backend-enforced check: logged in + correct role + APPROVED status (re-read from DB every request)."""
    login_endpoint = "admin_login" if role == "admin" else "login"

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = g.get("user")
            if user is None:
                return _deny(401, "Please log in to continue.", login_endpoint)
            if user["role"] != role:
                return _deny(403, "You do not have permission to access this page.", login_endpoint)
            if user["status"] != "APPROVED":
                session.clear()
                msg = ("Your account is awaiting administrator approval." if user["status"] == "PENDING"
                       else "Your account has been rejected by the administrator.")
                return _deny(403 if request.path.startswith("/api/") else 401, msg, login_endpoint)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---------------------------------------------------------------- brute-force protection
def too_many_failures(identifier):
    since = (datetime.now(timezone.utc) - timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
    n = get_db().execute(
        "SELECT COUNT(*) FROM activity_log WHERE action = 'login_failed' AND actor = ? AND created_at >= ?",
        (identifier, since)).fetchone()[0]
    return n >= MAX_FAILED_LOGINS


# ---------------------------------------------------------------- validation
def validate_registration(name, email, password, confirm):
    errors = []
    if not NAME_RE.match(name or ""):
        errors.append("Name must be 2-80 characters (letters, spaces, . ' -).")
    if not EMAIL_RE.match(email or "") or len(email) > 120:
        errors.append("Enter a valid email address.")
    errors += validate_password(password)
    if password != confirm:
        errors.append("Passwords do not match.")
    return errors


def validate_password(password):
    errors = []
    p = password or ""
    if len(p) < 8 or len(p) > 128:
        errors.append("Password must be 8-128 characters.")
    if not (re.search(r"[A-Za-z]", p) and re.search(r"\d", p)):
        errors.append("Password must contain at least one letter and one digit.")
    return errors


def safe_next(target, default):
    """Only allow local redirects after login."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return default
