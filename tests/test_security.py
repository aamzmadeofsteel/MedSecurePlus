from pathlib import Path

import database

SAMPLE = Path(__file__).resolve().parents[1] / "sample_documents" / "lab_report_sim1042.txt"


def login(client, username="dr.smith", password="password123"):
    return client.post("/login", data={"username": username, "password": password}, follow_redirects=True)


def user_id(username: str) -> int:
    return database.get_user_by_username(username)["id"]


def test_unauthenticated_dashboard_redirects(client):
    response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code in {302, 303}


def test_failed_login_is_rejected(client):
    response = client.post("/login", data={"username": "dr.smith", "password": "wrong"}, follow_redirects=True)
    assert b"Invalid username or password" in response.data


def test_auditor_cannot_transfer(client):
    login(client, "auditor.lee")
    response = client.get("/transfer")
    assert response.status_code == 403


def test_secure_transfer_roundtrip_and_signature(client):
    login(client, "dr.smith")
    receiver = user_id("nurse.jones")
    with SAMPLE.open("rb") as handle:
        sent = client.post(
            "/transfer",
            data={
                "document_name": "Lab SIM-1042",
                "receiver_id": str(receiver),
                "transfer_mode": "secure",
                "document": (handle, "lab_report_sim1042.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
    assert sent.status_code == 200

    client.get("/logout")
    login(client, "nurse.jones")
    inbox = client.get("/inbox")
    assert b"Lab SIM-1042" in inbox.data
    transfer = database.get_inbox(receiver)[0]
    receive = client.post(f"/inbox/{transfer['id']}/receive", follow_redirects=True)
    assert b"signature" in receive.data.lower() or b"verified" in receive.data.lower()


def test_tamper_is_detected(client):
    login(client, "dr.smith")
    receiver = user_id("nurse.jones")
    with SAMPLE.open("rb") as handle:
        client.post(
            "/transfer",
            data={
                "document_name": "Tamper test",
                "receiver_id": str(receiver),
                "transfer_mode": "secure",
                "document": (handle, "lab_report_sim1042.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
    transfer = database.get_sent_transfers(user_id("dr.smith"))[0]
    client.post(f"/demo/tamper/{transfer['id']}", follow_redirects=True)
    client.get("/logout")
    login(client, "nurse.jones")
    result = client.post(f"/inbox/{transfer['id']}/receive", follow_redirects=True)
    assert b"failed" in result.data.lower() or b"Rejected" in result.data or b"Verification failed" in result.data


def test_audit_chain_intact_after_activity(client):
    login(client, "admin")
    page = client.get("/audit-logs")
    assert page.status_code == 200
    assert b"Chain intact" in page.data


def test_fhir_capability_requires_role(client):
    login(client, "nurse.jones")
    denied = client.get("/api/fhir/metadata")
    assert denied.status_code == 403
    client.get("/logout")
    login(client, "dr.smith")
    ok = client.get("/api/fhir/metadata")
    assert ok.status_code == 200
    assert ok.get_json()["fhirVersion"] == "4.0.1"


def test_healthz(client):
    assert client.get("/healthz").status_code == 200
