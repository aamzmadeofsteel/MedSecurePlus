# MedSecurePlus — Advanced Secure Medical Document Transfer

A **separate** academic continuation of the original MedSecure prototype. The original `MedSecure` folder is unchanged.

MedSecurePlus keeps the classroom transfer lab (AES-GCM, SHA-256, audit trail, Wireshark comparison) and adds staged improvements a supervisor can mark as future-scope work that is already prototyped.

## What is new versus MedSecure

| Stage | Improvement | How it is implemented |
| ----- | ----------- | --------------------- |
| 1 | Secure key management | Per-user RSA-2048 keys; private keys AES-wrapped with a generated master key under `keys/`; **no hardcoded AES demo key** |
| 1 | HTTPS/TLS | Self-signed academic certificate; Flask SSL or nginx termination |
| 1 | Role-based access control | `admin`, `physician`, `nurse`, `lab_tech`, `auditor` with route permissions |
| 2 | Digital signatures | RSA-PSS over SHA-256 of the original file; verified on receive |
| 2 | Stronger audit-log protection | HMAC hash chain (`prev_hash` + `entry_hash`); chain health on the audit page |
| 2 | Automated security testing | `pytest` round-trips, RBAC, tamper detection, chain integrity; `bandit` static scan |
| 3 | HL7 FHIR integration | R4 sandbox: Patient, Practitioner, DocumentReference + `/api/fhir/*` |
| 3 | Cloud deployment and scaling | Dockerfile, gunicorn, docker-compose + nginx TLS, Kubernetes deployment |

Envelope encryption: a random AES-256-GCM session key encrypts the file; that key is wrapped with the **recipient** RSA public key (OAEP). Only the recipient private key can open it.

## Run locally (HTTPS)

```powershell
cd C:\Users\aamir\Desktop\Projects\MedSecurePlus
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open **https://127.0.0.1:5443** (accept the academic self-signed certificate).

HTTP-only lab mode:

```powershell
$env:MEDSECURE_TLS="0"
$env:MEDSECURE_PORT="5000"
python app.py
```

### Demo accounts (password `password123`)

| Username | Role | Typical demo |
| -------- | ---- | ------------ |
| `admin` | admin | Users, audit chain, all pages |
| `dr.smith` | physician | Send, FHIR, analysis |
| `nurse.jones` | nurse | Receive and vault |
| `auditor.lee` | auditor | Audit logs only (transfer is forbidden) |
| `lab.chen` | lab_tech | Send + FHIR |

## Tests

```powershell
pytest -q
bandit -r . -x ./venv,./tests
```

## Docker / scale sketch

```powershell
python -c "import tls_utils; tls_utils.ensure_tls_certificate()"
docker compose up --build
```

Kubernetes manifests live in `k8s/deployment.yaml` (two replicas, `/healthz` probe).

## Teaching notes

- Simulated documents only (`sample_documents/`). Never use real PHI.
- Insecure transfer mode exists **only** so Wireshark can contrast ciphertext vs plaintext.
- This is an academic prototype, not a HIPAA-certified product. The UI and FHIR lab illustrate controls (confidentiality, integrity, non-repudiation, least privilege, auditability, interoperability).

## UI

The authenticated shell follows a clinical storage layout: lavender stage, white rounded workspace, sidebar, search, upload action, document cards, and an in-progress dock during encrypt/sign.
