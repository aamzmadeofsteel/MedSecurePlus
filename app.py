from __future__ import annotations

import json
import time
import uuid
from datetime import timedelta
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

import auth
import config
import crypto_utils
import database
import fhir_lab
import key_manager
import rbac
import tls_utils

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config["MAX_CONTENT_LENGTH"] = config.MAX_FILE_SIZE
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

_request_log: dict[str, list[float]] = {}


def _ensure_secret_key() -> str:
    if config.SECRET_KEY:
        return config.SECRET_KEY
    path = config.KEYS_DIR / "flask.secret"
    key_manager.ensure_dirs()
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    value = uuid.uuid4().hex + uuid.uuid4().hex
    path.write_text(value, encoding="utf-8")
    return value


app.config["SECRET_KEY"] = _ensure_secret_key()
app.config["SESSION_COOKIE_SECURE"] = config.USE_TLS


def allowed_file(filename: str) -> bool:
    return Path(filename).suffix.lower() in config.ALLOWED_EXTENSIONS


def file_category(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext in {".png", ".jpg", ".jpeg"}:
        return "images"
    if ext in {".json", ".xml"}:
        return "others"
    return "documents"


def audit(action: str, details: str, status: str = "success") -> None:
    user = auth.current_user()
    database.add_audit_log(
        user_id=user["id"] if user else None,
        username=user["username"] if user else session.get("username"),
        action=action,
        details=details,
        ip_address=auth.client_ip(),
        status=status,
    )


def rate_limited() -> bool:
    ip = auth.client_ip()
    now = time.time()
    window = _request_log.setdefault(ip, [])
    window[:] = [t for t in window if now - t < 60]
    if len(window) >= config.MAX_REQUESTS_PER_MINUTE:
        return True
    window.append(now)
    return False


@app.before_request
def enforce_rate_limit():
    if request.endpoint in {"static", None, "healthz"}:
        return None
    if rate_limited():
        audit("rate_limit", f"Blocked request to {request.path}", "blocked")
        if request.path.startswith("/api/"):
            return jsonify({"error": "rate_limited"}), 429
        flash("Too many requests. Please wait and try again.", "danger")
        return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; font-src 'self'; base-uri 'self'; form-action 'self'"
    )
    if config.USE_TLS:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.context_processor
def inject_globals():
    user = auth.current_user()
    return {
        "current_user": user,
        "can": rbac.has_permission,
        "tls_enabled": config.USE_TLS,
    }


@app.errorhandler(403)
def forbidden(_error):
    return render_template("forbidden.html"), 403


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok", "service": "MedSecurePlus"})


@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        full_name = request.form.get("full_name", "").strip()
        department = request.form.get("department", "").strip()
        role = request.form.get("role", "nurse")
        if role not in {"physician", "nurse", "lab_tech", "auditor"}:
            role = "nurse"

        if not all([username, password, full_name, department]):
            flash("All fields are required.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
        elif database.get_user_by_username(username):
            flash("Username already exists.", "danger")
        else:
            user_id = database.create_user(
                username,
                auth.hash_password(password),
                full_name,
                department,
                role,
            )
            public_pem = key_manager.generate_user_keypair(user_id)
            database.set_user_keys(user_id, public_pem, key_manager.fingerprint(public_pem))
            auth.login_user(user_id, username, role)
            audit("register", f"New user registered: {username} role={role}")
            flash("Registration successful. A personal RSA key pair was issued.", "success")
            return redirect(url_for("dashboard"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = database.get_user_by_username(username)
        if user and auth.verify_password(user["password_hash"], password):
            auth.login_user(user["id"], user["username"], user["role"])
            audit("login", f"User {username} logged in as {user['role']}")
            flash("Login successful.", "success")
            return redirect(url_for("dashboard"))
        audit("login_failed", f"Failed login attempt for {username}", "failure")
        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
@auth.login_required
def logout():
    username = session.get("username", "unknown")
    audit("logout", f"User {username} logged out")
    auth.logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@rbac.role_required("dashboard")
def dashboard():
    user = auth.current_user()
    inbox = database.get_inbox(user["id"])
    sent = database.get_sent_transfers(user["id"])
    docs = database.get_documents(user["id"])
    pending = sum(1 for t in inbox if t["transfer_status"] in {"pending", "delivered"})
    chain = database.verify_audit_chain() if rbac.has_permission("audit") else None
    return render_template(
        "dashboard.html",
        inbox_count=len(inbox),
        sent_count=len(sent),
        pending_count=pending,
        doc_count=len(docs),
        storage_kb=database.storage_bytes(user["id"]) / 1024,
        chain=chain,
        recent_inbox=inbox[:4],
    )


@app.route("/documents")
@rbac.role_required("documents")
def documents():
    user = auth.current_user()
    category = request.args.get("category", "all")
    search = request.args.get("q", "").strip()
    view = request.args.get("view", "grid")
    items = database.get_documents(user["id"], None if category == "all" else category, search or None)
    total = database.storage_bytes(user["id"])
    return render_template(
        "documents.html",
        items=items,
        category=category,
        search=search,
        view=view,
        total_label=_human_size(total),
        sort="name",
    )


@app.route("/transfer", methods=["GET", "POST"])
@rbac.role_required("transfer")
def transfer():
    user = auth.current_user()
    recipients = [r for r in database.list_users_except(user["id"]) if r["role"] != "auditor"]

    if request.method == "POST":
        receiver_id = request.form.get("receiver_id")
        document_name = request.form.get("document_name", "").strip()
        transfer_mode = request.form.get("transfer_mode", "secure")
        uploaded = request.files.get("document")

        if not receiver_id or not document_name or not uploaded or not uploaded.filename:
            flash("Recipient, document name, and file are required.", "danger")
            return redirect(url_for("transfer"))
        if not allowed_file(uploaded.filename):
            flash("File type not allowed.", "danger")
            return redirect(url_for("transfer"))

        receiver = database.get_user_by_id(int(receiver_id))
        if not receiver:
            flash("Invalid recipient.", "danger")
            return redirect(url_for("transfer"))

        start = time.perf_counter()
        file_data = uploaded.read()
        if len(file_data) > config.MAX_FILE_SIZE:
            flash("File exceeds maximum allowed size (10 MB).", "danger")
            return redirect(url_for("transfer"))

        file_hash = crypto_utils.sha256_hash(file_data)
        original_filename = secure_filename(uploaded.filename)
        stored_name = f"{uuid.uuid4().hex}_{original_filename}"
        stored_path = config.UPLOAD_DIR / stored_name
        signature = crypto_utils.sign_hash(file_hash, user["id"])

        if transfer_mode == "secure":
            if not receiver["public_key_pem"]:
                flash("Recipient has no public key issued.", "danger")
                return redirect(url_for("transfer"))
            packet = crypto_utils.encrypt_for_recipient(file_data, receiver["public_key_pem"].encode())
            stored_path.write_bytes(packet["ciphertext"])
            nonce = packet["nonce"]
            wrapped_key = packet["wrapped_key"]
            payload_size = len(packet["ciphertext"])
        else:
            stored_path.write_bytes(file_data)
            nonce = None
            wrapped_key = None
            payload_size = len(file_data)

        elapsed_ms = (time.perf_counter() - start) * 1000
        transfer_id = database.create_transfer(
            sender_id=user["id"],
            receiver_id=int(receiver_id),
            document_name=document_name,
            original_filename=original_filename,
            file_hash=file_hash,
            transfer_mode=transfer_mode,
            file_size=payload_size,
            transfer_time_ms=elapsed_ms,
            category=file_category(original_filename),
        )
        database.save_transfer_file(transfer_id, str(stored_path), nonce, wrapped_key, signature)
        fhir_id = None
        if transfer_mode == "secure":
            patient_id = fhir_lab.infer_patient_id(document_name, original_filename)
            fhir_resource = fhir_lab.create_document_reference(
                transfer_id,
                document_name,
                original_filename,
                file_hash,
                user["full_name"],
                patient_id,
            )
            fhir_id = fhir_resource["id"]
        database.update_transfer_status(transfer_id, "delivered", fhir_resource_id=fhir_id)
        audit(
            "transfer",
            (
                f"Sent '{document_name}' to {receiver['username']} "
                f"mode={transfer_mode} hash={file_hash[:16]}... signed=yes "
                f"time={elapsed_ms:.2f}ms size={payload_size}B"
            ),
        )
        flash(f"Document transferred to {receiver['full_name']} ({elapsed_ms:.2f} ms).", "success")
        return redirect(url_for("sent"))

    return render_template("transfer.html", recipients=recipients)


@app.route("/inbox")
@rbac.role_required("inbox")
def inbox():
    user = auth.current_user()
    return render_template("inbox.html", transfers=database.get_inbox(user["id"]))


@app.route("/inbox/<int:transfer_id>/receive", methods=["POST"])
@rbac.role_required("inbox")
def receive_transfer(transfer_id: int):
    user = auth.current_user()
    transfer_row = database.get_transfer(transfer_id)
    if not transfer_row or transfer_row["receiver_id"] != user["id"]:
        flash("Transfer not found.", "danger")
        return redirect(url_for("inbox"))
    if transfer_row["transfer_status"] == "received":
        flash("Document already received.", "info")
        return redirect(url_for("inbox"))

    start = time.perf_counter()
    stored_path = Path(transfer_row["stored_path"])
    if not stored_path.exists():
        database.update_transfer_status(transfer_id, "failed", False, "Stored file missing")
        audit("receive_failed", f"Missing file for transfer {transfer_id}", "failure")
        flash("Transfer file not found on server.", "danger")
        return redirect(url_for("inbox"))

    try:
        raw_data = stored_path.read_bytes()
        if transfer_row["transfer_mode"] == "secure":
            plaintext = crypto_utils.decrypt_for_recipient(
                raw_data,
                transfer_row["nonce"],
                transfer_row["wrapped_key"],
                user["id"],
            )
        else:
            plaintext = raw_data

        verified = crypto_utils.verify_integrity(plaintext, transfer_row["file_hash"])
        signature_ok = crypto_utils.verify_signature(
            transfer_row["file_hash"],
            transfer_row["signature"],
            transfer_row["sender_public_key"].encode(),
        )
        elapsed_ms = (time.perf_counter() - start) * 1000

        if verified and signature_ok:
            out_name = f"{transfer_id}_{transfer_row['original_filename']}"
            (config.RECEIVED_DIR / out_name).write_bytes(plaintext)
            database.update_transfer_status(
                transfer_id, "received", True, signature_valid=True
            )
            audit(
                "receive",
                (
                    f"Received '{transfer_row['document_name']}' from "
                    f"{transfer_row['sender_username']} integrity=verified signature=valid "
                    f"time={elapsed_ms:.2f}ms"
                ),
            )
            flash(f"Integrity and digital signature verified ({elapsed_ms:.2f} ms).", "success")
        else:
            reason = []
            if not verified:
                reason.append("hash mismatch")
            if not signature_ok:
                reason.append("invalid signature")
            database.update_transfer_status(
                transfer_id,
                "rejected",
                verified,
                ", ".join(reason),
                signature_valid=signature_ok,
            )
            audit("integrity_failed", f"Transfer {transfer_id}: {', '.join(reason)}", "failure")
            flash("Verification failed. The document was rejected.", "danger")
    except Exception as exc:
        database.update_transfer_status(transfer_id, "failed", False, str(exc))
        audit("receive_failed", f"Transfer {transfer_id}: {exc}", "failure")
        flash(f"Failed to process document: {exc}", "danger")

    return redirect(url_for("inbox"))


@app.route("/inbox/<int:transfer_id>/download")
@rbac.role_required("download")
def download_received(transfer_id: int):
    user = auth.current_user()
    transfer_row = database.get_transfer(transfer_id)
    if (
        not transfer_row
        or transfer_row["receiver_id"] != user["id"]
        or transfer_row["transfer_status"] != "received"
    ):
        flash("Download not available.", "danger")
        return redirect(url_for("inbox"))
    out_name = f"{transfer_id}_{transfer_row['original_filename']}"
    out_path = config.RECEIVED_DIR / out_name
    if not out_path.exists():
        flash("File not found.", "danger")
        return redirect(url_for("inbox"))
    audit("download", f"Downloaded transfer {transfer_id}")
    return send_file(out_path, as_attachment=True, download_name=transfer_row["original_filename"])


@app.route("/sent")
@rbac.role_required("sent")
def sent():
    user = auth.current_user()
    return render_template("sent.html", transfers=database.get_sent_transfers(user["id"]))


@app.route("/audit-logs")
@rbac.role_required("audit")
def audit_logs():
    logs = database.get_audit_logs()
    chain = database.verify_audit_chain()
    return render_template("audit_logs.html", logs=logs, chain=chain)


@app.route("/analysis")
@rbac.role_required("analysis")
def analysis():
    stats = database.get_transfer_stats()
    secure_rows = [r for r in stats if r["transfer_mode"] == "secure"]
    insecure_rows = [r for r in stats if r["transfer_mode"] == "insecure"]

    def summarize(rows):
        if not rows:
            return {"count": 0, "avg_time_ms": 0, "avg_size_kb": 0, "signed": 0}
        return {
            "count": len(rows),
            "avg_time_ms": sum(r["transfer_time_ms"] for r in rows) / len(rows),
            "avg_size_kb": sum(r["file_size"] for r in rows) / len(rows) / 1024,
            "signed": sum(1 for r in rows if r["signature_valid"] == 1),
        }

    return render_template(
        "analysis.html",
        secure=summarize(secure_rows),
        insecure=summarize(insecure_rows),
        recent=stats[:20],
        chain=database.verify_audit_chain(),
    )


@app.route("/keys")
@rbac.role_required("keys")
def keys_page():
    user = auth.current_user()
    public_pem = user["public_key_pem"] or ""
    return render_template("keys.html", public_pem=public_pem)


@app.route("/fhir")
@rbac.role_required("fhir")
def fhir_page():
    resources = database.list_fhir_resources()
    grouped = {"Patient": [], "Practitioner": [], "DocumentReference": []}
    for row in resources:
        grouped.setdefault(row["resource_type"], []).append(row)
    return render_template("fhir.html", grouped=grouped, capability=fhir_lab.CAPABILITY)


@app.route("/api/fhir/metadata")
@rbac.role_required("fhir")
def fhir_metadata():
    return jsonify(fhir_lab.CAPABILITY)


@app.route("/api/fhir/<resource_type>")
@rbac.role_required("fhir")
def fhir_search(resource_type: str):
    rows = database.list_fhir_resources(resource_type)
    bundle = {
        "resourceType": "Bundle",
        "type": "searchset",
        "total": len(rows),
        "entry": [{"resource": json.loads(r["body"])} for r in rows],
    }
    return jsonify(bundle)


@app.route("/api/fhir/<resource_type>/<resource_id>")
@rbac.role_required("fhir")
def fhir_read(resource_type: str, resource_id: str):
    row = database.get_fhir_resource(resource_type, resource_id)
    if not row:
        abort(404)
    return jsonify(json.loads(row["body"]))


@app.route("/users", methods=["GET", "POST"])
@rbac.role_required("users")
def users_admin():
    if request.method == "POST":
        user_id = int(request.form["user_id"])
        role = request.form.get("role", "nurse")
        if role not in config.ROLES:
            flash("Invalid role.", "danger")
        else:
            database.update_user_role(user_id, role)
            audit("role_change", f"Set user {user_id} role to {role}")
            flash("Role updated.", "success")
        return redirect(url_for("users_admin"))
    return render_template("users.html", users=database.list_users(), roles=config.ROLES)


@app.route("/demo/tamper/<int:transfer_id>", methods=["POST"])
@rbac.role_required("tamper_demo")
def demo_tamper(transfer_id: int):
    transfer_row = database.get_transfer(transfer_id)
    user = auth.current_user()
    if not transfer_row or transfer_row["sender_id"] != user["id"]:
        flash("Transfer not found.", "danger")
        return redirect(url_for("sent"))
    stored_path = Path(transfer_row["stored_path"])
    if stored_path.exists():
        data = bytearray(stored_path.read_bytes())
        if data:
            data[0] ^= 0xFF
            stored_path.write_bytes(bytes(data))
        database.update_transfer_status(transfer_id, "delivered", None)
        audit("demo_tamper", f"Simulated tampering on transfer {transfer_id}")
    flash("Document tampered for integrity testing.", "warning")
    return redirect(url_for("sent"))


def _human_size(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KB"
    return f"{num / (1024 * 1024):.2f} MB"


def seed_demo_users():
    demos = [
        ("admin", "password123", "System Administrator", "IT Security", "admin"),
        ("dr.smith", "password123", "Dr. Alice Smith", "Radiology", "physician"),
        ("nurse.jones", "password123", "Nurse Bob Jones", "Emergency", "nurse"),
        ("auditor.lee", "password123", "Casey Lee", "Compliance", "auditor"),
        ("lab.chen", "password123", "Priya Chen", "Pathology", "lab_tech"),
    ]
    for username, password, full_name, department, role in demos:
        if database.get_user_by_username(username):
            continue
        user_id = database.create_user(username, auth.hash_password(password), full_name, department, role)
        public_pem = key_manager.generate_user_keypair(user_id)
        database.set_user_keys(user_id, public_pem, key_manager.fingerprint(public_pem))


def bootstrap():
    database.init_db()
    seed_demo_users()
    fhir_lab.seed_fhir()
    if config.USE_TLS:
        tls_utils.ensure_tls_certificate()


if __name__ == "__main__":
    bootstrap()
    scheme = "https" if config.USE_TLS else "http"
    print(f"MedSecurePlus running at {scheme}://{config.HOST}:{config.PORT}")
    print("Demo users: admin, dr.smith, nurse.jones, auditor.lee, lab.chen / password123")
    ssl_context = None
    if config.USE_TLS:
        ssl_context = tls_utils.ensure_tls_certificate()
        app.config["SESSION_COOKIE_SECURE"] = True
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG, ssl_context=ssl_context)
