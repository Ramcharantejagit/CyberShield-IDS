# CyberShield IDS — Web Application

This is a Flask web app built on the project's trained intrusion-detection model. It loads **only** `../models/best_model/` (LightGBM) and applies exactly the same preprocessing as `code/02_Best_Model_Prediction.ipynb`.

## Setup and run
```bash
cd PROJECT_MAIN/webapp
python -m venv venv && source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py                                            # http://127.0.0.1:5000
```
- The SQLite database `instance/cybershield.db` and the default admin account are created automatically on first start.
- To create them without starting the server, run `flask --app app init-db`.

**Default admin:** username `admin`, password `Admin@123` (log in through **Admin Login**). Change this password before any real deployment.

Run the end-to-end tests with:
```bash
python -m pytest -q tests
```
The CSV-upload test reads `../data/raw/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`.

## Features
| Area | What it does |
|---|---|
| Public | Home (real test metrics), About (pipeline and all 9 model results), User Login, Admin Login, Register |
| Registration | Collects name, email and password. New accounts get `PENDING` status. Pending users see an approval-pending message; rejected users cannot log in. |
| User dashboard | Personal statistics (analyses, flows, attacks detected), a detected-category chart, analyses per day, recent records and the model card |
| Analyze Flow | Enter the 48 CICFlowMeter features, or load one of the 24 real held-out test flows, and get the category, attack flag, confidence and class probabilities |
| Batch Scan | Upload a CICFlowMeter / CIC-IDS2017 CSV (≤100 MB, ≤500k rows), or scan the project sample. Files with a `Label` or `Actual_Category` column also get accuracy against those labels. |
| Model | Real comparison of all 9 models, per-class F1, confusion matrix and feature importance |
| History | Every analysis is saved with a UTC timestamp, a detail page and a results-CSV download. Users see only their own records. |
| Profile | Update your name and change your password |
| Admin | Overview, approve/reject/delete users, all records (filter by user), full activity log (logins, failed logins, analyses, downloads, admin actions) |
| JSON API | `POST /api/predict` with `{"flows":[{feature: value}]}` and header `X-CSRFToken`; `GET /api/history`. Both require a logged-in, approved user. |

## Security
- **Passwords:** hashed with Werkzeug scrypt.
- **Sessions:** server-signed, HttpOnly, SameSite=Lax cookies with a 2-hour lifetime. The session is regenerated at login to prevent fixation. Set `SESSION_COOKIE_SECURE=1` when serving over HTTPS.
- **Every protected page and API is checked on the server**, and the user record is re-read on each request:
  - the user must be logged in;
  - the role must match (`user` vs `admin`);
  - the status must be `APPROVED`.
- **Rejecting a user ends their session on their next request.**
- **Registration** can only create `role='user'` with `PENDING` status. The admin account is created only by `init_db`.
- **CSRF:** every POST needs a token, sent as a form field or the `X-CSRFToken` header.
- **Data access:** users can see only their own records; other users' records return 404.
- **Brute-force lockout:** 5 failed logins within 15 minutes per account blocks further attempts.
- **Input validation:** name, email and password rules; numeric, finite feature values; `.csv` uploads only, with size and row limits.
- **Other protections:** local-only redirects after login; CSP, X-Frame-Options and nosniff headers.
- **Secret key:** read from the `SECRET_KEY` environment variable, otherwise generated once into `instance/secret_key`.

## Structure
```
webapp/
├── app.py          # app factory + all routes
├── db.py           # SQLite schema, default admin, activity logging
├── security.py     # auth decorators, CSRF, validation, lockout
├── predictor.py    # loads models/best_model and runs preprocessing + inference
├── templates/      # Bootstrap 5 pages
├── static/         # CSS, Chart.js helpers, vendored Bootstrap / Icons / Chart.js (works offline)
├── tests/          # end-to-end pytest suite
└── instance/       # created at runtime: database, secret key, saved result CSVs
```

Times are stored and shown in UTC. The app uses Flask's built-in server; for production, run it behind a WSGI server such as gunicorn (`gunicorn "app:create_app()"`) with HTTPS (production deployment was not tested as part of this project).
