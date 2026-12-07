"""Minimal HL7 FHIR R4 sandbox for academic interoperability demos."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import database


CAPABILITY = {
    "resourceType": "CapabilityStatement",
    "status": "active",
    "kind": "instance",
    "fhirVersion": "4.0.1",
    "format": ["json"],
    "software": {"name": "MedSecurePlus FHIR Lab", "version": "1.0"},
    "rest": [
        {
            "mode": "server",
            "resource": [
                {"type": "Patient", "interaction": [{"code": "read"}, {"code": "search-type"}]},
                {"type": "DocumentReference", "interaction": [{"code": "read"}, {"code": "create"}, {"code": "search-type"}]},
                {"type": "Practitioner", "interaction": [{"code": "read"}, {"code": "search-type"}]},
            ],
        }
    ],
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def seed_fhir() -> None:
    if database.count_fhir_resources():
        return
    patients = [
        {
            "resourceType": "Patient",
            "id": "sim-1042",
            "identifier": [{"system": "urn:medsecure:sim", "value": "SIM-1042"}],
            "name": [{"family": "Patel", "given": ["Asha"]}],
            "gender": "female",
            "birthDate": "1988-04-12",
            "text": {"status": "generated", "div": "<div>Simulated patient SIM-1042</div>"},
        },
        {
            "resourceType": "Patient",
            "id": "sim-2087",
            "identifier": [{"system": "urn:medsecure:sim", "value": "SIM-2087"}],
            "name": [{"family": "Khan", "given": ["Imran"]}],
            "gender": "male",
            "birthDate": "1975-11-03",
        },
        {
            "resourceType": "Patient",
            "id": "sim-3156",
            "identifier": [{"system": "urn:medsecure:sim", "value": "SIM-3156"}],
            "name": [{"family": "Rao", "given": ["Meera"]}],
            "gender": "female",
            "birthDate": "1992-07-21",
        },
    ]
    practitioners = [
        {
            "resourceType": "Practitioner",
            "id": "dr-smith",
            "name": [{"family": "Smith", "given": ["Alice"], "prefix": ["Dr"]}],
            "qualification": [{"code": {"text": "Radiology"}}],
        },
        {
            "resourceType": "Practitioner",
            "id": "nurse-jones",
            "name": [{"family": "Jones", "given": ["Bob"], "prefix": ["Nurse"]}],
        },
    ]
    for resource in patients + practitioners:
        database.save_fhir_resource(resource["resourceType"], resource["id"], json.dumps(resource))


def create_document_reference(
    transfer_id: int,
    document_name: str,
    filename: str,
    file_hash: str,
    sender_name: str,
    patient_id: str | None = None,
) -> dict:
    resource_id = f"doc-{transfer_id}-{uuid.uuid4().hex[:8]}"
    resource = {
        "resourceType": "DocumentReference",
        "id": resource_id,
        "status": "current",
        "type": {"text": document_name},
        "date": _now(),
        "author": [{"display": sender_name}],
        "description": f"Secure transfer #{transfer_id} of {filename}",
        "content": [
            {
                "attachment": {
                    "contentType": "application/octet-stream",
                    "title": filename,
                    "hash": file_hash,
                }
            }
        ],
        "securityLabel": [{"display": "Restricted - Academic PHI simulation"}],
    }
    if patient_id:
        resource["subject"] = {"reference": f"Patient/{patient_id}"}
    database.save_fhir_resource("DocumentReference", resource_id, json.dumps(resource))
    return resource


def infer_patient_id(document_name: str, filename: str) -> str | None:
    blob = f"{document_name} {filename}".lower()
    for pid in ("sim-1042", "sim-2087", "sim-3156"):
        if pid.replace("-", "") in blob.replace("-", "").replace("_", ""):
            return pid
        if pid.split("-")[1] in blob:
            return pid
    return None
