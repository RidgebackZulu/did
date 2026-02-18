#!/usr/bin/env python3
"""
did_vc_revocation_demo_jwt_statuslist2021.py

DID + Verifiable Credential + Revocation demo that avoids JSON-LD expansion by using JWT VCs,
and uses W3C StatusList2021-compatible credentialStatus fields (including required credentialStatus.id).

Install:
  python3 -m pip install -U didkit cryptography

Run:
  python3 did_vc_revocation_demo_jwt_statuslist2021.py
"""

import asyncio
import base64
import gzip
import inspect
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Tuple


# ---------------------------
# Time helper
# ---------------------------

def now_iso_z() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------
# Base64url helpers (JWT + status list)
# ---------------------------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

def b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - (len(data) % 4)) % 4)
    return base64.urlsafe_b64decode(data + pad)


# ---------------------------
# JWT parse helper (NO verification; verification is done via DIDKit verify)
# ---------------------------

def jwt_payload_noverify(token: str) -> Dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Not a JWT (expected 3 dot-separated parts).")
    return json.loads(b64url_decode(parts[1]))


def vc_from_jwt_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    # VC-JWT puts the VC object in the 'vc' claim
    vc = payload.get("vc")
    if not isinstance(vc, dict):
        raise ValueError("JWT payload missing 'vc' object.")
    return vc


# ---------------------------
# DIDKit helpers (robust across name variants)
# ---------------------------

async def didkit_call(name_candidates: Iterable[str], *args: Any) -> Any:
    import didkit  # type: ignore

    for name in name_candidates:
        if hasattr(didkit, name):
            fn = getattr(didkit, name)
            res = fn(*args)
            if inspect.isawaitable(res):
                return await res
            return res
    raise AttributeError(f"None of these DIDKit functions exist: {list(name_candidates)}")


async def didkit_generate_ed25519_jwk() -> str:
    # Prefer DIDKit keygen if present
    for candidates in (
        ("generate_ed25519_key", "generateEd25519Key"),
        ("generate_ed25519_keypair", "generateEd25519Keypair"),
    ):
        try:
            return await didkit_call(candidates)
        except AttributeError:
            pass

    # Fallback: build an OKP Ed25519 JWK ourselves
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization

    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()

    d = sk.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    x = pk.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {"kty": "OKP", "crv": "Ed25519", "d": b64url_encode(d), "x": b64url_encode(x)}
    return json.dumps(jwk)


async def did_key_to_did(jwk_json: str) -> str:
    return await didkit_call(("key_to_did", "keyToDID"), "key", jwk_json)


async def did_key_to_verification_method(jwk_json: str) -> str:
    return await didkit_call(("key_to_verification_method", "keyToVerificationMethod"), "key", jwk_json)


# ---------------------------
# DIDKit issue/verify in JWT mode
# ---------------------------

JWT_OPTION_VARIANTS: List[Dict[str, Any]] = [
    {"proofFormat": "jwt"},
    {"proof_format": "jwt"},
    {"format": "jwt"},
    {"proofFormat": "JWT"},
    {"proof_format": "JWT"},
]


async def didkit_issue_credential_jwt(
    credential: Dict[str, Any],
    issuer_jwk_json: str,
    verification_method: str
) -> str:
    base_opts = {
        "proofPurpose": "assertionMethod",
        "verificationMethod": verification_method,
    }

    last_err: Exception | None = None
    for ov in JWT_OPTION_VARIANTS:
        opts = dict(base_opts)
        opts.update(ov)
        try:
            signed = await didkit_call(
                ("issue_credential", "issueCredential"),
                json.dumps(credential),
                json.dumps(opts),
                issuer_jwk_json,
            )
            if isinstance(signed, str) and signed.count(".") == 2:
                return signed
            raise ValueError(f"Expected JWT string but got non-JWT output: {str(signed)[:120]!r}")
        except Exception as e:
            last_err = e

    raise RuntimeError(f"Unable to issue JWT credential with any known option variant. Last error: {last_err}")


async def didkit_verify_credential_jwt(token: str) -> Dict[str, Any]:
    last_err: Exception | None = None
    for ov in JWT_OPTION_VARIANTS:
        try:
            result = await didkit_call(
                ("verify_credential", "verifyCredential"),
                token,
                json.dumps(ov),
            )
            if isinstance(result, str):
                return json.loads(result)
            return result
        except Exception as e:
            last_err = e
    raise RuntimeError(f"Unable to verify JWT credential with any known option variant. Last error: {last_err}")


# ---------------------------
# StatusList2021-style helpers (bitstring encoding)
# ---------------------------

def encode_status_list(bit_bytes: bytes) -> str:
    compressed = gzip.compress(bit_bytes)
    return "u" + b64url_encode(compressed)  # multibase base64url prefix


def decode_status_list(encoded: str) -> bytes:
    if not encoded.startswith("u"):
        raise ValueError("Expected 'u' prefix (multibase base64url)")
    compressed = b64url_decode(encoded[1:])
    return gzip.decompress(compressed)


def make_empty_bitstring(num_bits: int) -> bytes:
    num_bytes = (num_bits + 7) // 8
    return bytes([0] * num_bytes)


def set_bit(bit_bytes: bytes, index: int, value: int) -> bytes:
    if value not in (0, 1):
        raise ValueError("value must be 0 or 1")
    b = bytearray(bit_bytes)
    byte_i = index // 8
    bit_i = index % 8
    mask = 1 << bit_i
    if value == 1:
        b[byte_i] |= mask
    else:
        b[byte_i] &= ~mask
    return bytes(b)


def get_bit(bit_bytes: bytes, index: int) -> int:
    byte_i = index // 8
    bit_i = index % 8
    return (bit_bytes[byte_i] >> bit_i) & 1


# ---------------------------
# Credential builders (StatusList2021 compatible)
# ---------------------------

VC_CONTEXT_V1 = "https://www.w3.org/2018/credentials/v1"
STATUSLIST2021_CONTEXT = "https://w3id.org/vc/status-list/2021/v1"


def build_status_list_credential(
    *,
    status_list_id: str,
    issuer_did: str,
    encoded_list: str,
) -> Dict[str, Any]:
    """
    StatusList2021Credential (revocation registry VC)

    Spec says the status list VC type MUST include StatusList2021Credential. :contentReference[oaicite:1]{index=1}
    """
    return {
        "@context": [VC_CONTEXT_V1, STATUSLIST2021_CONTEXT],
        "id": status_list_id,
        "type": ["VerifiableCredential", "StatusList2021Credential"],
        "issuer": issuer_did,
        "issuanceDate": now_iso_z(),
        "credentialSubject": {
            "id": status_list_id + "#list",
            "type": "StatusList2021",
            "statusPurpose": "revocation",
            "encodedList": encoded_list,
        },
    }


def build_pii_credential(
    *,
    cred_id: str,
    issuer_did: str,
    subject_did: str,
    pii_claims: Dict[str, Any],
    status_list_id: str,
    status_index: int,
) -> Dict[str, Any]:
    """
    A small, single-attribute PII VC with StatusList2021Entry revocation.

    IMPORTANT: StatusList2021Entry requires credentialStatus.id (this is what DIDKit complained about). :contentReference[oaicite:2]{index=2}
    """
    return {
        "@context": [VC_CONTEXT_V1, STATUSLIST2021_CONTEXT],
        "id": cred_id,
        "type": ["VerifiableCredential", "PIIAttributeCredential"],
        "issuer": issuer_did,
        "issuanceDate": now_iso_z(),
        "credentialSubject": {
            "id": subject_did,
            **pii_claims,
        },
        "credentialStatus": {
            # REQUIRED by StatusList2021Entry data model :contentReference[oaicite:3]{index=3}
            "id": f"{status_list_id}#{status_index}",
            "type": "StatusList2021Entry",
            "statusPurpose": "revocation",
            "statusListIndex": str(status_index),
            "statusListCredential": status_list_id,
        },
    }


def extract_status_ref_from_vc(vc: Dict[str, Any]) -> Tuple[str, int]:
    cs = vc.get("credentialStatus") or {}
    list_id = cs.get("statusListCredential")
    idx_str = cs.get("statusListIndex")
    if not list_id or idx_str is None:
        raise ValueError("VC missing credentialStatus.statusListCredential/statusListIndex")
    return list_id, int(idx_str)


def extract_encoded_list_from_status_vc(vc: Dict[str, Any]) -> str:
    subj = vc.get("credentialSubject") or {}
    encoded = subj.get("encodedList")
    if not encoded:
        raise ValueError("Status list VC missing credentialSubject.encodedList")
    return encoded


# ---------------------------
# Demo flow
# ---------------------------

async def main():
    print("== Generating issuer + holder keys ==")
    issuer_jwk = await didkit_generate_ed25519_jwk()
    holder_jwk = await didkit_generate_ed25519_jwk()

    issuer_did = await did_key_to_did(issuer_jwk)
    holder_did = await did_key_to_did(holder_jwk)
    issuer_vm = await did_key_to_verification_method(issuer_jwk)

    print("ISSUER DID:", issuer_did)
    print("HOLDER DID:", holder_did)
    print("ISSUER verificationMethod:", issuer_vm)

    # 1) Create status list VC (revocation registry)
    status_list_id = "https://issuer.example/status/1"
    num_slots = 1024
    bit_bytes = make_empty_bitstring(num_slots)
    encoded_list = encode_status_list(bit_bytes)

    status_list_vc = build_status_list_credential(
        status_list_id=status_list_id,
        issuer_did=issuer_did,
        encoded_list=encoded_list,
    )

    # Issue as JWT VC (avoids JSON-LD expansion)
    status_list_jwt = await didkit_issue_credential_jwt(status_list_vc, issuer_jwk, issuer_vm)

    # 2) Issue one PII attribute VC (email)
    cred_id = "urn:uuid:pii-email-001"
    status_index = 42

    email_vc = build_pii_credential(
        cred_id=cred_id,
        issuer_did=issuer_did,
        subject_did=holder_did,
        pii_claims={"email": "alice@example.com"},
        status_list_id=status_list_id,
        status_index=status_index,
    )

    email_jwt = await didkit_issue_credential_jwt(email_vc, issuer_jwk, issuer_vm)

    print("\n--- Email VC (JWT) ---")
    print(email_jwt)

    # 3) Verify both JWT VCs using DIDKit
    print("\n== Verifying JWT credentials with DIDKit ==")
    email_verify = await didkit_verify_credential_jwt(email_jwt)
    status_verify = await didkit_verify_credential_jwt(status_list_jwt)

    print("Email VC verify result:")
    print(json.dumps(email_verify, indent=2))
    print("Status-list VC verify result:")
    print(json.dumps(status_verify, indent=2))

    if email_verify.get("errors") or status_verify.get("errors"):
        raise SystemExit("Verification failed (see errors above).")

    # 4) Extract VC objects from the JWT payload to do the revocation check
    email_payload = jwt_payload_noverify(email_jwt)
    status_payload = jwt_payload_noverify(status_list_jwt)

    email_vc_obj = vc_from_jwt_payload(email_payload)
    status_vc_obj = vc_from_jwt_payload(status_payload)

    print("\n== Checking revocation bit ==")
    list_id_ref, idx = extract_status_ref_from_vc(email_vc_obj)
    decoded_bits = decode_status_list(extract_encoded_list_from_status_vc(status_vc_obj))
    revoked = (get_bit(decoded_bits, idx) == 1)
    print(f"Revoked? {revoked}  (index={idx})")

    # 5) Revoke: flip bit, re-issue (sign) updated status list VC
    print("\n== Revoking the credential ==")
    decoded_bits2 = set_bit(decoded_bits, idx, 1)
    encoded_list2 = encode_status_list(decoded_bits2)

    status_list_vc2 = build_status_list_credential(
        status_list_id=status_list_id,
        issuer_did=issuer_did,
        encoded_list=encoded_list2,
    )
    status_list_jwt2 = await didkit_issue_credential_jwt(status_list_vc2, issuer_jwk, issuer_vm)

    print("\n== Verifying updated status list + re-checking revocation ==")
    status_verify2 = await didkit_verify_credential_jwt(status_list_jwt2)
    print("Updated status-list VC verify result:")
    print(json.dumps(status_verify2, indent=2))

    if status_verify2.get("errors"):
        raise SystemExit("Updated status list verification failed.")

    status_payload2 = jwt_payload_noverify(status_list_jwt2)
    status_vc_obj2 = vc_from_jwt_payload(status_payload2)

    decoded_bits2b = decode_status_list(extract_encoded_list_from_status_vc(status_vc_obj2))
    revoked2 = (get_bit(decoded_bits2b, idx) == 1)
    print(f"After revocation, revoked? {revoked2}  (index={idx})")


if __name__ == "__main__":
    asyncio.run(main())

