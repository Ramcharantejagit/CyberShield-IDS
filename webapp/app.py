"""CyberShield IDS - Flask web application for the CIC-IDS2017 intrusion-detection project.

Run:  python app.py            (initialises the database and default admin automatically)
"""
import io
import json
import math
import os
import secrets
import uuid
from collections import Counter
from datetime import timedelta

import pandas as pd
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

import db as database
from db import get_db, log_activity, now
from predictor import RESULTS_DIR, Predictor, load_model_comparison, load_sample_flows
from security import (NAME_RE, csrf_token, load_current_user, login_required, safe_next, start_session,
                      too_many_failures, validate_password, validate_registration, verify_csrf)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
MAX_BATCH_ROWS = 500_000
TABLE_PREVIEW_ROWS = 200
EVAL_IMAGES = {"confusion": None, "roc": "roc_curves_best_model.png",
               "importance": "feature_importance_top20.png", "categories": "eda_category_distribution.png"}


def _secret_key():
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(INSTANCE_DIR, "secret_key")
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(path, 0o600)
    return open(path).read().strip()


def create_app(test_config=None):
    app = Flask(__name__, instance_path=INSTANCE_DIR)
    app.config.update(
        SECRET_KEY=_secret_key(),
        DATABASE=os.path.join(INSTANCE_DIR, "cybershield.db"),
        RESULTS_STORE=os.path.join(INSTANCE_DIR, "results"),
        MAX_CONTENT_LENGTH=100 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    )
    if test_config:
        app.config.update(test_config)
    os.makedirs(app.config["RESULTS_STORE"], exist_ok=True)
    database.init_db(app.config["DATABASE"])
    app.teardown_appcontext(database.close_db)

    predictor = Predictor()
    sample_flows = load_sample_flows()
    comparison_df, per_class_df = load_model_comparison()
    app.extensions["predictor"] = predictor
    slug = predictor.meta["model_name"].lower().replace(" ", "_").replace("-", "_")
    EVAL_IMAGES["confusion"] = f"confusion_matrix_{slug}.png"

    @app.cli.command("init-db")
    def init_db_command():
        database.init_db(app.config["DATABASE"])
        print("Database initialised at", app.config["DATABASE"])

    # ------------------------------------------------------------------ request hooks
    @app.before_request
    def before():
        load_current_user()
        verify_csrf()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                                   "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                                   "font-src 'self'; frame-ancestors 'none'; form-action 'self'")
        if g.get("user"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def inject():
        return {"csrf_token": csrf_token, "current_user": g.get("user"),
                "model_meta": predictor.meta, "classes": predictor.classes,
                "model_features": predictor.features}

    @app.errorhandler(HTTPException)
    def handle_http(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": e.description}), e.code
        return render_template("error.html", code=e.code, name=e.name, description=e.description), e.code

    # ------------------------------------------------------------------ helpers
    def save_analysis(mode, source, preds, truth=None):
        counts = preds["Predicted_Category"].value_counts().to_dict()
        n_attacks = int(preds["Is_Attack"].sum())
        accuracy = None
        summary = {"counts": {k: int(v) for k, v in counts.items()},
                   "mean_confidence": float(preds["Confidence"].mean())}
        if truth is not None:
            valid = truth.notna()
            if valid.any():
                accuracy = float((truth[valid].values == preds.loc[valid, "Predicted_Category"].values).mean())
                summary["truth_counts"] = {k: int(v) for k, v in truth[valid].value_counts().items()}
        if mode == "single":
            row = preds.iloc[0]
            summary["probabilities"] = {c: float(row[f"P({c})"]) for c in predictor.classes}
        result_file = f"{uuid.uuid4().hex}.csv"
        out = preds.copy()
        if truth is not None:
            out.insert(0, "Actual_Category", truth.values)
        out.to_csv(os.path.join(app.config["RESULTS_STORE"], result_file), index_label="Row")
        top = max(counts, key=counts.get)
        cur = get_db().execute(
            "INSERT INTO analyses (user_id, created_at, mode, source, n_flows, n_attacks, top_category, confidence,"
            " accuracy, summary_json, result_file) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (g.user["id"], now(), mode, source[:200], len(preds), n_attacks, top,
             float(preds["Confidence"].iloc[0]) if mode == "single" else summary["mean_confidence"],
             accuracy, json.dumps(summary), result_file))
        get_db().commit()
        log_activity(f"analysis_{mode}", f"#{cur.lastrowid}: {len(preds)} flow(s), {n_attacks} attack(s), source={source[:80]}",
                     user=g.user)
        return cur.lastrowid

    def get_analysis_or_404(analysis_id):
        row = get_db().execute(
            "SELECT a.*, u.name AS user_name, u.email AS user_email FROM analyses a JOIN users u ON u.id = a.user_id "
            "WHERE a.id = ?", (analysis_id,)).fetchone()
        if row is None:
            abort(404, description="Record not found.")
        # users may only access their own records; admins may access all
        if g.user["role"] != "admin" and row["user_id"] != g.user["id"]:
            abort(404, description="Record not found.")
        return row

    def aggregate(rows):
        cat = Counter()
        per_day = Counter()
        for r in rows:
            for k, v in json.loads(r["summary_json"])["counts"].items():
                cat[k] += v
            per_day[r["created_at"][:10]] += 1
        days = sorted(per_day)
        return ({c: cat.get(c, 0) for c in predictor.classes},
                {"labels": days, "values": [per_day[d] for d in days]})

    def parse_flow_form(form):
        values, errors = {}, []
        for f in predictor.features:
            raw = (form.get(f) or "").strip()
            try:
                v = float(raw)
                if not math.isfinite(v) or abs(v) > 1e13:
                    raise ValueError
                values[f] = v
            except ValueError:
                errors.append(f)
        return values, errors

    # ------------------------------------------------------------------ public pages
    @app.route("/")
    def home():
        best = comparison_df.iloc[0]
        return render_template("home.html", best=best.to_dict(), n_models=len(comparison_df))

    @app.route("/about")
    def about():
        return render_template("about.html", comparison=comparison_df.to_dict("records"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            errors = validate_registration(name, email, password, request.form.get("confirm", ""))
            db = get_db()
            if not errors and db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
                errors.append("An account with this email already exists.")
            if errors:
                for e in errors:
                    flash(e, "danger")
                return render_template("register.html", name=name, email=email), 400
            # public registration can only ever create role='user' with PENDING status
            db.execute("INSERT INTO users (name, email, password_hash, role, status, created_at) "
                       "VALUES (?, ?, ?, 'user', 'PENDING', ?)",
                       (name, email, generate_password_hash(password), now()))
            db.commit()
            log_activity("register", f"New registration: {email}", actor=email)
            return render_template("pending.html", name=name, just_registered=True)
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if too_many_failures(email):
                flash("Too many failed attempts. Try again in 15 minutes.", "danger")
                return render_template("login.html", email=email), 429
            user = get_db().execute("SELECT * FROM users WHERE email = ? AND role = 'user'", (email,)).fetchone()
            if user is None or not check_password_hash(user["password_hash"], password):
                log_activity("login_failed", "Invalid credentials (user portal)", actor=email)
                flash("Invalid email or password.", "danger")
                return render_template("login.html", email=email), 401
            if user["status"] == "PENDING":
                log_activity("login_blocked", "Pending approval", user=user)
                return render_template("pending.html", name=user["name"]), 403
            if user["status"] == "REJECTED":
                log_activity("login_blocked", "Rejected account", user=user)
                flash("Your registration was rejected by the administrator. You cannot log in.", "danger")
                return render_template("login.html", email=email), 403
            start_session(user)
            get_db().execute("UPDATE users SET last_login = ? WHERE id = ?", (now(), user["id"]))
            get_db().commit()
            log_activity("login", "User login", user=user)
            return redirect(safe_next(request.args.get("next"), url_for("dashboard")))
        return render_template("login.html")

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if too_many_failures(username):
                flash("Too many failed attempts. Try again in 15 minutes.", "danger")
                return render_template("admin_login.html", username=username), 429
            user = get_db().execute("SELECT * FROM users WHERE username = ? AND role = 'admin'",
                                    (username,)).fetchone()
            if user is None or not check_password_hash(user["password_hash"], password):
                log_activity("login_failed", "Invalid credentials (admin portal)", actor=username)
                flash("Invalid admin credentials.", "danger")
                return render_template("admin_login.html", username=username), 401
            start_session(user)
            get_db().execute("UPDATE users SET last_login = ? WHERE id = ?", (now(), user["id"]))
            get_db().commit()
            log_activity("login", "Admin login", user=user)
            return redirect(safe_next(request.args.get("next"), url_for("admin_dashboard")))
        return render_template("admin_login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        if g.user:
            log_activity("logout", "", user=g.user)
        session.clear()
        flash("You have been logged out.", "info")
        return redirect(url_for("home"))

    # ------------------------------------------------------------------ user pages
    @app.route("/dashboard")
    @login_required("user")
    def dashboard():
        rows = get_db().execute("SELECT * FROM analyses WHERE user_id = ? ORDER BY created_at DESC",
                                (g.user["id"],)).fetchall()
        cats, timeline = aggregate(rows)
        stats = {"analyses": len(rows), "flows": sum(r["n_flows"] for r in rows),
                 "attacks": sum(r["n_attacks"] for r in rows)}
        stats["attack_share"] = stats["attacks"] / stats["flows"] if stats["flows"] else 0
        return render_template("dashboard.html", stats=stats, cats=cats, timeline=timeline, recent=rows[:5],
                               best=comparison_df.iloc[0].to_dict())

    @app.route("/analyze", methods=["GET", "POST"])
    @login_required("user")
    def analyze():
        presets = [{"id": i, "label": f"Sample flow #{i + 1} — actual: {r['Actual_Category']}",
                    "values": {f: float(r[f]) for f in predictor.features}}
                   for i, r in sample_flows.iterrows()]
        if request.method == "POST":
            values, errors = parse_flow_form(request.form)
            if errors:
                flash(f"Invalid numeric value for: {', '.join(errors[:6])}{' ...' if len(errors) > 6 else ''}", "danger")
                return render_template("analyze.html", presets=presets, values=request.form, result=None), 400
            preset = request.form.get("preset", "")
            source = "Manual flow input"
            if preset.isdigit() and int(preset) < len(presets):
                source += f" (started from sample #{int(preset) + 1}, actual {presets[int(preset)]['label'].split(': ')[-1]})"
            preds = predictor.predict(pd.DataFrame([values]))
            aid = save_analysis("single", source, preds)
            row = preds.iloc[0]
            result = {"id": aid, "category": row["Predicted_Category"], "is_attack": bool(row["Is_Attack"]),
                      "confidence": float(row["Confidence"]),
                      "probabilities": {c: float(row[f"P({c})"]) for c in predictor.classes}}
            return render_template("analyze.html", presets=presets, values=values, result=result)
        return render_template("analyze.html", presets=presets, values=presets[0]["values"], result=None)

    @app.route("/batch", methods=["GET", "POST"])
    @login_required("user")
    def batch():
        if request.method == "POST":
            if request.form.get("use_sample") == "1":
                raw, source = load_sample_flows(), "Project sample: held-out CIC-IDS2017 test flows"
            else:
                f = request.files.get("file")
                if not f or not f.filename:
                    flash("Choose a CSV file to upload.", "danger")
                    return render_template("batch.html"), 400
                if not f.filename.lower().endswith(".csv"):
                    flash("Only .csv files are accepted.", "danger")
                    return render_template("batch.html"), 400
                try:
                    raw = pd.read_csv(io.BytesIO(f.read()), low_memory=False, encoding_errors="replace")
                except Exception:
                    flash("The file could not be parsed as CSV.", "danger")
                    return render_template("batch.html"), 400
                source = os.path.basename(f.filename)[:120]
            if raw.empty:
                flash("The CSV contains no rows.", "danger")
                return render_template("batch.html"), 400
            if len(raw) > MAX_BATCH_ROWS:
                flash(f"The CSV has {len(raw):,} rows; the limit is {MAX_BATCH_ROWS:,}.", "danger")
                return render_template("batch.html"), 400
            try:
                preds = predictor.predict(raw)
            except ValueError as e:
                flash(str(e), "danger")
                return render_template("batch.html"), 400
            truth = predictor.ground_truth(raw)
            aid = save_analysis("batch", source, preds, truth)
            flash(f"Analysed {len(preds):,} flows.", "success")
            return redirect(url_for("history_detail", analysis_id=aid))
        return render_template("batch.html")

    @app.route("/model")
    @login_required("user")
    def model_performance():
        best_name = comparison_df.iloc[0]["Model"]
        return render_template("model.html", comparison=comparison_df.to_dict("records"),
                               per_class={c: float(per_class_df.loc[best_name, c]) for c in per_class_df.columns},
                               best_name=best_name)

    @app.route("/evaluation/<key>")
    def evaluation_image(key):
        if not g.user or g.user["status"] != "APPROVED":
            abort(401, description="Login required.")
        if key not in EVAL_IMAGES:
            abort(404)
        return send_file(os.path.join(RESULTS_DIR, EVAL_IMAGES[key]), mimetype="image/png")

    @app.route("/history")
    @login_required("user")
    def history():
        rows = get_db().execute("SELECT * FROM analyses WHERE user_id = ? ORDER BY created_at DESC",
                                (g.user["id"],)).fetchall()
        return render_template("history.html", rows=rows, admin_view=False)

    def render_detail(analysis_id):
        row = get_analysis_or_404(analysis_id)
        summary = json.loads(row["summary_json"])
        preview = pd.read_csv(os.path.join(app.config["RESULTS_STORE"], row["result_file"]),
                              nrows=TABLE_PREVIEW_ROWS)
        return render_template("history_detail.html", a=row, summary=summary,
                               preview=preview.to_dict("records"), columns=list(preview.columns))

    @app.route("/history/<int:analysis_id>")
    @login_required("user")
    def history_detail(analysis_id):
        return render_detail(analysis_id)

    def send_result(analysis_id):
        row = get_analysis_or_404(analysis_id)
        log_activity("download", f"Result of analysis #{analysis_id}", user=g.user)
        return send_file(os.path.join(app.config["RESULTS_STORE"], row["result_file"]), mimetype="text/csv",
                         as_attachment=True, download_name=f"cybershield_analysis_{analysis_id}.csv")

    @app.route("/history/<int:analysis_id>/download")
    @login_required("user")
    def history_download(analysis_id):
        return send_result(analysis_id)

    @app.route("/profile", methods=["GET", "POST"])
    @login_required("user")
    def profile():
        db = get_db()
        if request.method == "POST":
            action = request.form.get("action")
            if action == "update_name":
                name = request.form.get("name", "").strip()
                if not NAME_RE.match(name):
                    flash("Name must be 2-80 characters (letters, spaces, . ' -).", "danger")
                else:
                    db.execute("UPDATE users SET name = ? WHERE id = ?", (name, g.user["id"]))
                    db.commit()
                    log_activity("profile_update", "Name changed", user=g.user)
                    flash("Profile updated.", "success")
            elif action == "change_password":
                if not check_password_hash(g.user["password_hash"], request.form.get("current", "")):
                    flash("Current password is incorrect.", "danger")
                else:
                    new = request.form.get("new", "")
                    errs = validate_password(new) + (["Passwords do not match."] if new != request.form.get("confirm") else [])
                    if errs:
                        for e in errs:
                            flash(e, "danger")
                    else:
                        db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                                   (generate_password_hash(new), g.user["id"]))
                        db.commit()
                        log_activity("password_change", "", user=g.user)
                        flash("Password changed.", "success")
            return redirect(url_for("profile"))
        n = db.execute("SELECT COUNT(*), COALESCE(SUM(n_flows),0) FROM analyses WHERE user_id = ?",
                       (g.user["id"],)).fetchone()
        return render_template("profile.html", n_analyses=n[0], n_flows=n[1])

    # ------------------------------------------------------------------ JSON API (session-authenticated)
    @app.route("/api/predict", methods=["POST"])
    @login_required("user")
    def api_predict():
        payload = request.get_json(silent=True) or {}
        flows = payload.get("flows")
        if not isinstance(flows, list) or not flows or len(flows) > 1000:
            return jsonify({"error": "Body must be {\"flows\": [ {feature: value, ...}, ... ]} with 1-1000 flows."}), 400
        if not all(isinstance(f, dict) for f in flows):
            return jsonify({"error": "Each flow must be an object of feature values."}), 400
        try:
            preds = predictor.predict(pd.DataFrame(flows))
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        aid = save_analysis("single" if len(flows) == 1 else "batch", "API request", preds)
        return jsonify({"analysis_id": aid, "model": predictor.meta["model_name"],
                        "predictions": preds[["Predicted_Category", "Is_Attack", "Confidence"]].to_dict("records")})

    @app.route("/api/history")
    @login_required("user")
    def api_history():
        rows = get_db().execute("SELECT id, created_at, mode, source, n_flows, n_attacks, top_category, confidence, "
                                "accuracy FROM analyses WHERE user_id = ? ORDER BY created_at DESC",
                                (g.user["id"],)).fetchall()
        return jsonify([dict(r) for r in rows])

    # ------------------------------------------------------------------ admin pages
    @app.route("/admin")
    @login_required("admin")
    def admin_dashboard():
        db = get_db()
        status = dict(db.execute("SELECT status, COUNT(*) FROM users WHERE role='user' GROUP BY status").fetchall())
        rows = db.execute("SELECT * FROM analyses").fetchall()
        cats, timeline = aggregate(rows)
        stats = {"users": sum(status.values()), "pending": status.get("PENDING", 0),
                 "approved": status.get("APPROVED", 0), "rejected": status.get("REJECTED", 0),
                 "analyses": len(rows), "flows": sum(r["n_flows"] for r in rows),
                 "attacks": sum(r["n_attacks"] for r in rows)}
        pending = db.execute("SELECT * FROM users WHERE role='user' AND status='PENDING' ORDER BY created_at").fetchall()
        activity = db.execute("SELECT * FROM activity_log ORDER BY id DESC LIMIT 10").fetchall()
        return render_template("admin_dashboard.html", stats=stats, cats=cats, timeline=timeline,
                               pending=pending, activity=activity)

    @app.route("/admin/users")
    @login_required("admin")
    def admin_users():
        status = request.args.get("status", "")
        q = ("SELECT u.*, (SELECT COUNT(*) FROM analyses a WHERE a.user_id = u.id) AS n_analyses "
             "FROM users u WHERE u.role = 'user'")
        params = []
        if status in ("PENDING", "APPROVED", "REJECTED"):
            q += " AND u.status = ?"
            params.append(status)
        users = get_db().execute(q + " ORDER BY u.created_at DESC", params).fetchall()
        return render_template("admin_users.html", users=users, status=status)

    @app.route("/admin/users/<int:user_id>/<action>", methods=["POST"])
    @login_required("admin")
    def admin_user_action(user_id, action):
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE id = ? AND role = 'user'", (user_id,)).fetchone()
        if target is None:
            abort(404, description="User not found.")
        if action in ("approve", "reject"):
            new_status = "APPROVED" if action == "approve" else "REJECTED"
            db.execute("UPDATE users SET status = ?, reviewed_at = ? WHERE id = ?", (new_status, now(), user_id))
            flash(f"{target['email']} is now {new_status}.", "success")
        elif action == "delete":
            for (fname,) in db.execute("SELECT result_file FROM analyses WHERE user_id = ?", (user_id,)).fetchall():
                path = os.path.join(app.config["RESULTS_STORE"], fname)
                if os.path.exists(path):
                    os.remove(path)
            db.execute("DELETE FROM users WHERE id = ?", (user_id,))
            flash(f"{target['email']} and their records were deleted.", "success")
        else:
            abort(400, description="Unknown action.")
        db.commit()
        log_activity(f"admin_{action}", f"user {target['email']} (id {user_id})", user=g.user)
        return redirect(request.referrer if request.referrer and request.referrer.startswith(request.host_url)
                        else url_for("admin_users"))

    @app.route("/admin/records")
    @login_required("admin")
    def admin_records():
        user_id = request.args.get("user", type=int)
        q = ("SELECT a.*, u.name AS user_name, u.email AS user_email FROM analyses a "
             "JOIN users u ON u.id = a.user_id")
        params = []
        if user_id:
            q += " WHERE a.user_id = ?"
            params.append(user_id)
        rows = get_db().execute(q + " ORDER BY a.created_at DESC", params).fetchall()
        users = get_db().execute("SELECT id, email FROM users WHERE role='user' ORDER BY email").fetchall()
        return render_template("history.html", rows=rows, admin_view=True, users=users, selected_user=user_id)

    @app.route("/admin/records/<int:analysis_id>")
    @login_required("admin")
    def admin_record_detail(analysis_id):
        return render_detail(analysis_id)

    @app.route("/admin/records/<int:analysis_id>/download")
    @login_required("admin")
    def admin_record_download(analysis_id):
        return send_result(analysis_id)

    @app.route("/admin/activity")
    @login_required("admin")
    def admin_activity():
        action = request.args.get("action", "")
        q, params = "SELECT * FROM activity_log", []
        if action:
            q += " WHERE action = ?"
            params.append(action)
        rows = get_db().execute(q + " ORDER BY id DESC LIMIT 1000", params).fetchall()
        actions = [r[0] for r in get_db().execute("SELECT DISTINCT action FROM activity_log ORDER BY action")]
        return render_template("admin_activity.html", rows=rows, actions=actions, selected=action)

    return app


if __name__ == "__main__":
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)),
                     debug=False)
