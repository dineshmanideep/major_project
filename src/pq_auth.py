"""Post-quantum authentication: ML-DSA-44 (NIST FIPS 204) signatures.

Everything that proves *who sent* a message uses this module: onboarding,
rekey broadcasts and telemetry. Secrecy stays with ML-KEM-512, AES-256-GCM and
HKDF/HMAC-SHA-256.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from pqcrypto.sign import ml_dsa_44

SIGNATURE_ALGORITHM = "ML-DSA-44"
PUBLIC_KEY_SIZE = ml_dsa_44.PUBLIC_KEY_SIZE
SIGNATURE_SIZE = ml_dsa_44.SIGNATURE_SIZE


class RekeyAuthError(ValueError):
    """Raised when a rekey broadcast is malformed or not signed by the controller."""


def generate_keypair() -> tuple[bytes, bytes]:
    """Return ``(public_key, secret_key)``."""
    public_key, secret_key = ml_dsa_44.keygen()
    return bytes(public_key), bytes(secret_key)


def key_id(public_key: bytes) -> str:
    """Name of a party: SHA-256 of its public key. Signatures include it to say whom they are for."""
    return hashlib.sha256(public_key).hexdigest()


def canonical(label: str, content: Any) -> bytes:
    """Unambiguous, domain-separated bytes: the label stops cross-protocol reuse."""
    body = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return b"MP1-PQ-v2\x00" + label.encode("ascii") + b"\x00" + body.encode("ascii")


def sign(secret_key: bytes, label: str, content: Any) -> str:
    return base64.b64encode(ml_dsa_44.sign(secret_key, canonical(label, content))).decode("ascii")


def verify(public_key: bytes, label: str, content: Any, signature: Any) -> bool:
    """True only for a genuine signature; any malformed input is simply False."""
    try:
        raw = base64.b64decode(signature, validate=True)
        ml_dsa_44.verify(public_key, canonical(label, content), raw)
    except Exception:  # noqa: BLE001 - library raises several types; all mean "not valid"
        return False
    return True


def build_rekey(secret_key: bytes, branch: str, key_version: int, entries: list[dict[str, Any]],
                added: dict[str, Any] | None = None, removed: list[str] | None = None) -> bytes:
    """Controller side: one signed broadcast (key entries + publisher directory changes)."""
    content = {
        "branch": branch, "key_version": key_version, "entries": entries,
        "publishers": {"added": added or {}, "removed": removed or []},
    }
    message = {**content, "signature": sign(secret_key, "rekey", content)}
    return json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")


def open_rekey(controller_public_key: bytes, branch: str, payload: bytes) -> dict[str, Any]:
    """Device side: verify BEFORE using anything in the broadcast."""
    try:
        message = json.loads(payload.decode("utf-8"))
        signature = message.pop("signature")
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError, KeyError, TypeError) as exc:
        raise RekeyAuthError("not a signed rekey message") from exc
    if not verify(controller_public_key, "rekey", message, signature):
        raise RekeyAuthError("controller signature is invalid")
    if (set(message) != {"branch", "key_version", "entries", "publishers"} or message["branch"] != branch
            or not isinstance(message["key_version"], int) or not isinstance(message["entries"], list)):
        raise RekeyAuthError("signed content does not match this branch")
    if any(item.get("key_version") != message["key_version"] for item in message["entries"]):
        raise RekeyAuthError("entry version differs from the signed version")
    return message
