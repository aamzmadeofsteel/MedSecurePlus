# MedSecurePlus

**An academic prototype for secure medical document transfer and interoperability demonstrations.**

MedSecurePlus is a Flask application that models how clinical documents can be transferred between role-based users. It demonstrates encryption, integrity checks, digital signatures, audit logging, and a small HL7 FHIR R4 sandbox using simulated data.

> **Academic prototype only.** This project is not a clinical system and is not HIPAA-certified or approved for real patient information. Use synthetic data only.

## What it demonstrates

- **User accounts and role-based access:** Admin, physician, nurse, lab technician, and auditor roles have different permissions.
- **Protected document transfer:** In secure mode, a random AES-256-GCM session key encrypts each file; RSA-OAEP wraps that key for the recipient.
- **Integrity and sender verification:** SHA-256 hashes detect file changes, and RSA-PSS signatures can be verified when a recipient receives a document.
- **Audit trail:** Application events are recorded in an HMAC-linked audit chain, with a page to inspect chain health.
- **FHIR interoperability lab:** A local R4-style sandbox stores simulated Patient, Practitioner, and DocumentReference resources and exposes `/api/fhir/*` routes.
- **Learning and deployment examples:** Automated tests, a Bandit security scan, Docker Compose, nginx TLS termination, and a Kubernetes deployment manifest are included.

The application also includes an **insecure transfer comparison mode** for classroom network-analysis demonstrations. It sends the file without encryption and must only be used with synthetic sample files in a controlled local lab.

## How a secure transfer works

1. A signed-in user selects a recipient and a document.
2. The application hashes and signs the document, then encrypts it with a fresh AES-GCM session key.
3. The recipient's public key encrypts (wraps) the session key.
4. The recipient uses their private key to unwrap the session key, decrypts the file, and the application checks integrity and signature status.
5. Transfer and security events are recorded in the audit log; secure transfers can create a FHIR DocumentReference in the local sandbox.

## Technology

- Python and Flask
- SQLite
- `cryptography` for AES-GCM and RSA operations
- Pytest for automated tests; Bandit for static security checks
- Gunicorn, Docker Compose, nginx, and example Kubernetes YAML for deployment demonstrations

## Requirements

- Python 3.10 or newer (the Docker image uses Python 3.12)
- Git
- Optional: Docker Desktop for the containerized demonstration

## Run locally on Windows

Open PowerShell in the cloned project folder:

```powershell
git clone https://github.com/aamzmadeofsteel/MedSecurePlus.git
cd MedSecurePlus
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

By default, the app uses HTTPS at **https://127.0.0.1:5443** with a self-signed certificate. Your browser will show a certificate warning because this certificate is for local academic use.

For HTTP-only local testing, stop the app and run:

```powershell
$env:MEDSECURE_TLS="0"
$env:MEDSECURE_PORT="5000"
python app.py
```

Then visit **http://127.0.0.1:5000**. Do not expose this mode to a public network.

## Configuration

The application reads these optional environment variables:

| Variable | Purpose | Default |
| --- | --- | --- |
| `MEDSECURE_SECRET_KEY` | Flask session secret | Generated locally under `keys/` if unset |
| `MEDSECURE_DB` | SQLite database path | `medsecureplus.db` in the project folder |
| `MEDSECURE_TLS` | Enable Flask HTTPS (`0` disables it) | Enabled |
| `MEDSECURE_PORT` | Application port | `5443` |
| `MEDSECURE_HOST` | Bind address | `0.0.0.0` |
| `MEDSECURE_DEBUG` | Flask debug setting (`0` disables it) | Enabled in local configuration |

Keep secret values in your local environment, never in source control. Before any deployment, configure secrets explicitly and turn debug mode off.

## Tests and security scan

```powershell
pytest -q
bandit -r . -x .\venv,.\tests
```

## Docker demonstration

The Compose setup runs the Flask app behind nginx and maps HTTPS to port 5443:

```powershell
docker compose up --build
```

Open **https://127.0.0.1:5443**. The supplied certificate is self-signed and intended for local demonstration. The `k8s/deployment.yaml` file is an example manifest, not a production-ready deployment configuration.

## Project layout

```text
MedSecurePlus/
├── app.py                 # Flask routes and application behavior
├── auth.py, rbac.py       # Login helpers and role permissions
├── crypto_utils.py        # Encryption, hashing, signatures, verification
├── key_manager.py         # User and application key handling
├── database.py            # SQLite schema and persistence
├── fhir_lab.py            # Simulated FHIR R4 resources and routes support
├── templates/             # HTML pages
├── static/                # CSS and JavaScript
├── sample_documents/      # Synthetic demonstration documents
├── tests/                 # Automated tests
├── nginx/                 # nginx configuration
├── k8s/                   # Example Kubernetes manifest
├── Dockerfile             # Container image definition
└── docker-compose.yml     # Local multi-container demonstration
```

## Data and security notes

- Use only synthetic or de-identified documents. Do not upload real patient records, personal documents, or confidential information.
- The insecure transfer mode intentionally bypasses encryption for comparison exercises; never use it for sensitive data.
- Local keys, certificates, databases, uploads, and received files are runtime data and should not be committed to Git.
- The demo setup, self-signed certificate, sample accounts, and deployment examples are for education. They do not establish production security or regulatory compliance.

## License

No license is currently specified. Unless a license is added, standard copyright applies and reuse is not automatically permitted.

