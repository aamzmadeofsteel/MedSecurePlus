# MedSecurePlus

**An academic prototype for secure medical document transfer and interoperability demonstrations.**

MedSecurePlus is a Flask application that demonstrates how clinical documents can be transferred between role-based users. It combines file encryption, integrity checks, digital signatures, audit logging, and a simulated HL7 FHIR R4 sandbox.

> **Academic prototype only.** This is not a clinical system, is not HIPAA-certified, and is not approved for real patient information. Use synthetic data only.

## Screenshots

### Dashboard

![MedSecurePlus dashboard](images/dashboard1.png)

### Document inbox

![MedSecurePlus inbox](images/inbox.png)

### Audit chain

![MedSecurePlus audit chain](images/auditchain.png)

### Security analysis

![MedSecurePlus analysis page](images/analysis.png)

### Network traffic comparison

![Wireshark traffic comparison for the academic lab](images/wireshark.png)

## Features

- **Role-based access:** Admin, physician, nurse, lab technician, and auditor roles have different permissions.
- **Encrypted transfers:** AES-256-GCM encrypts each file with a fresh session key; RSA-OAEP wraps the key for the recipient.
- **Integrity and signatures:** SHA-256 hashes help detect file changes, while RSA-PSS signatures support sender verification.
- **Tamper-evident audit trail:** Events are linked with an HMAC hash chain, with chain health available in the application.
- **FHIR sandbox:** A local R4-style lab stores simulated Patient, Practitioner, and DocumentReference resources and provides `/api/fhir/*` routes.
- **Learning and deployment examples:** Pytest tests, a Bandit scan, Docker Compose, nginx TLS configuration, and a Kubernetes example manifest.
- **Transfer comparison mode:** An intentionally insecure mode supports classroom network-analysis comparisons. Use synthetic files in a controlled local lab only.

## How secure transfer works

1. A signed-in user selects a recipient and document.
2. The app hashes and signs the document, then encrypts it with a random AES-GCM session key.
3. The recipient's public key wraps the session key using RSA-OAEP.
4. The recipient's private key unwraps the session key. The app decrypts the file and checks integrity and signature status.
5. Transfer and security events are recorded in the audit log. A secure transfer can also create a FHIR DocumentReference in the local sandbox.

## Technology

Python · Flask · SQLite · `cryptography` · Pytest · Bandit · Gunicorn · Docker Compose · nginx

## Requirements

- Python 3.10 or newer (the included Docker image uses Python 3.12)
- Git
- Optional: Docker Desktop for the container demonstration

## Run locally on Windows

In PowerShell:

```powershell
git clone https://github.com/aamzmadeofsteel/MedSecurePlus.git
cd MedSecurePlus
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

By default, the app starts at **https://127.0.0.1:5443** with a self-signed certificate for local use. Your browser may show a certificate warning.

For HTTP-only local testing, stop the app and run:

```powershell
$env:MEDSECURE_TLS="0"
$env:MEDSECURE_PORT="5000"
python app.py
```

Then visit **http://127.0.0.1:5000**. Do not expose this mode to a public network.

## Configuration

| Variable | Purpose | Default |
| --- | --- | --- |
| `MEDSECURE_SECRET_KEY` | Flask session secret | Generated locally under `keys/` if unset |
| `MEDSECURE_DB` | SQLite database path | `medsecureplus.db` in the project folder |
| `MEDSECURE_TLS` | Disable Flask HTTPS when set to `0` | Enabled |
| `MEDSECURE_PORT` | Application port | `5443` |
| `MEDSECURE_HOST` | Bind address | `0.0.0.0` |
| `MEDSECURE_DEBUG` | Flask debug setting | Enabled in local configuration |

Keep secret values out of source control. Before deployment, configure secrets explicitly and disable debug mode.

## Tests and security scan

```powershell
pytest -q
bandit -r . -x .\venv,.\tests
```

## Docker demonstration

Docker Compose runs the Flask app behind nginx and maps HTTPS to port 5443:

```powershell
docker compose up --build
```

Open **https://127.0.0.1:5443**. The certificate is self-signed and intended for local demonstration. `k8s/deployment.yaml` is an example, not a production-ready deployment configuration.

## Project structure

```text
MedSecurePlus/
├── app.py                 # Flask routes and application behavior
├── auth.py, rbac.py       # Login helpers and role permissions
├── crypto_utils.py        # Encryption, hashing, signatures, verification
├── key_manager.py         # User and application key handling
├── database.py            # SQLite schema and persistence
├── fhir_lab.py            # Simulated FHIR resources and lab support
├── images/                # README screenshots
├── templates/             # HTML pages
├── static/                # CSS and JavaScript
├── sample_documents/      # Synthetic demonstration documents
├── tests/                 # Automated tests
├── nginx/                 # nginx configuration
├── k8s/                   # Example Kubernetes manifest
├── Dockerfile             # Container image definition
└── docker-compose.yml     # Local multi-container demonstration
```

## Safety and scope

- Use only synthetic or de-identified documents. Do not upload real patient records, personal documents, or confidential information.
- The insecure transfer mode intentionally bypasses encryption and is only for controlled comparison exercises.
- Keep runtime data such as keys, certificates, databases, uploads, and received files out of Git.
- Demo configuration and deployment examples are educational; they do not establish production security or regulatory compliance.

## Author

**Mohammed Aamir Siraj**  
B.Tech Information Technology (SCE), Manipal Institute of Technology

- GitHub: [aamzmadeofsteel](https://github.com/aamzmadeofsteel)
- LinkedIn: [Mohammed Aamir S.](https://www.linkedin.com/in/mohammed-aamir-s-452373275/)
## License

No license is currently specified. Unless a license is added, standard copyright applies and reuse is not automatically permitted.

