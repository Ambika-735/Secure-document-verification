"""Flask application: routes for home, login, dashboard, registration, verification."""
import hmac
import os
import re
import secrets
import time
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash

import config
import crypto_utils
import database as db
import registry
from registry import RegistryError

app = Flask(__name__)
app.config["SECRET_KEY"] = config.get_secret_key()
app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_BYTES + 100 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# One-time setup (safe to run every start)
db.init_db()
crypto_utils.generate_keys_if_missing()
os.makedirs(config.UPLOAD_DIR, exist_ok=True)

LOGIN_ATTEMPTS = {}  # ip -> list of timestamps (simple brute-force protection)


# ---------------------------------------------------------------- security helpers
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        if not hmac.compare_digest(sent, session.get("_csrf", "x")):
            abort(400, "Invalid or missing CSRF token. Go back and reload the page.")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            flash("Please log in as an administrator first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_globals():
    return {"institution": config.INSTITUTION_NAME, "is_admin": bool(session.get("admin"))}


# ---------------------------------------------------------------- public pages
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/public-key")
def public_key():
    """Anyone may download the PUBLIC key. The private key is never served."""
    return send_file(config.PUBLIC_KEY_PATH, as_attachment=True,
                     download_name="institution_public_key.pem")


@app.route("/verify", methods=["GET", "POST"])
def verify():
    if request.method == "GET":
        return render_template("verify.html", prefill=request.args.get("id", ""))
    try:
        cert_id = registry.validate_cert_id(request.form.get("cert_id"))
        pdf = registry.validate_pdf(request.files.get("document"))
    except RegistryError as e:
        flash(str(e), "danger")
        return render_template("verify.html", prefill=request.form.get("cert_id", "")), 400
    outcome = registry.verify_certificate(cert_id, pdf, request.remote_addr)
    return render_template("result.html", r=outcome)


# ---------------------------------------------------------------- auth
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr
        recent = [t for t in LOGIN_ATTEMPTS.get(ip, []) if time.time() - t < 300]
        LOGIN_ATTEMPTS[ip] = recent
        if len(recent) >= 5:
            flash("Too many failed attempts. Try again in 5 minutes.", "danger")
            return render_template("login.html"), 429
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = db.get_conn()
        user = conn.execute("SELECT * FROM admins WHERE username=?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["admin"] = user["username"]
            LOGIN_ATTEMPTS.pop(ip, None)
            flash("Welcome back, " + user["username"] + "!", "success")
            return redirect(url_for("dashboard"))
        LOGIN_ATTEMPTS[ip].append(time.time())
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------- admin pages
@app.route("/admin/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", s=registry.get_stats())


@app.route("/admin/register", methods=["GET", "POST"])
@login_required
def register():
    if request.method == "POST":
        try:
            pdf = registry.validate_pdf(request.files.get("document"))
            info = registry.register_certificate(
                request.form.get("cert_id"), request.form.get("student_name"),
                request.form.get("course"), request.form.get("passing_year"), pdf)
            flash(f"Certificate {info['cert_id']} registered and digitally signed.", "success")
            return render_template("register.html", info=info, form={})
        except RegistryError as e:
            flash(str(e), "danger")
            return render_template("register.html", info=None, form=request.form), 400
    return render_template("register.html", info=None, form={})


@app.route("/admin/certificates")
@login_required
def certificates():
    q = request.args.get("q", "").strip()
    conn = db.get_conn()
    if q:
        like = f"%{q}%"
        rows = conn.execute("SELECT * FROM certificates WHERE cert_id LIKE ? OR student_name LIKE ? "
                            "OR course LIKE ? ORDER BY id DESC", (like, like, like)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM certificates ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("certificates.html", rows=rows, q=q,
                           chain=registry.check_chain())


@app.route("/admin/revoke/<cert_id>", methods=["POST"])
@login_required
def revoke(cert_id):
    try:
        registry.revoke_certificate(registry.validate_cert_id(cert_id), request.form.get("reason"))
        flash(f"Certificate {cert_id} has been revoked.", "warning")
    except RegistryError as e:
        flash(str(e), "danger")
    return redirect(url_for("certificates"))


@app.route("/admin/download/<cert_id>")
@login_required
def download(cert_id):
    try:
        cert_id = registry.validate_cert_id(cert_id)
    except RegistryError:
        abort(404)
    path = os.path.join(config.UPLOAD_DIR, cert_id + ".pdf")
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, as_attachment=True, download_name=cert_id + ".pdf")


# ---------------------------------------------------------------- errors
@app.errorhandler(413)
def too_large(e):
    flash("File is too large (maximum 5 MB).", "danger")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, msg="Page not found."), 404


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, msg=getattr(e, "description", "Bad request.")), 400


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
