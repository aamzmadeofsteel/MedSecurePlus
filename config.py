import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

SECRET_KEY = os.environ.get("MEDSECURE_SECRET_KEY")
DATABASE_PATH = Path(os.environ.get("MEDSECURE_DB", BASE_DIR / "medsecureplus.db"))

UPLOAD_DIR = BASE_DIR / "uploads"
RECEIVED_DIR = BASE_DIR / "received"
SAMPLE_DIR = BASE_DIR / "sample_documents"
KEYS_DIR = BASE_DIR / "keys"
CERTS_DIR = BASE_DIR / "certs"
TLS_CERT = CERTS_DIR / "server.crt"
TLS_KEY = CERTS_DIR / "server.key"
MASTER_KEY_PATH = KEYS_DIR / "master.key"
AUDIT_KEY_PATH = KEYS_DIR / "audit.hmac"

MAX_FILE_SIZE = 10 * 1024 * 1024
MAX_REQUESTS_PER_MINUTE = 40
ALLOWED_EXTENSIONS = {
    ".pdf",
    ".txt",
    ".doc",
    ".docx",
    ".png",
    ".jpg",
    ".jpeg",
    ".json",
    ".xml",
}

HOST = os.environ.get("MEDSECURE_HOST", "0.0.0.0")
PORT = int(os.environ.get("MEDSECURE_PORT", "5443"))
USE_TLS = os.environ.get("MEDSECURE_TLS", "1") != "0"
DEBUG = os.environ.get("MEDSECURE_DEBUG", "1") == "1"

ROLES = ("admin", "physician", "nurse", "auditor", "lab_tech")

PERMISSIONS = {
    "dashboard": {"admin", "physician", "nurse", "auditor", "lab_tech"},
    "transfer": {"admin", "physician", "nurse", "lab_tech"},
    "inbox": {"admin", "physician", "nurse", "lab_tech"},
    "download": {"admin", "physician", "nurse", "lab_tech"},
    "sent": {"admin", "physician", "nurse", "lab_tech"},
    "documents": {"admin", "physician", "nurse", "lab_tech"},
    "audit": {"admin", "auditor"},
    "analysis": {"admin", "physician", "auditor"},
    "fhir": {"admin", "physician", "lab_tech"},
    "users": {"admin"},
    "keys": {"admin", "physician", "nurse", "auditor", "lab_tech"},
    "tamper_demo": {"admin", "physician"},
}
