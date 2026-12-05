"""All cryptography lives here: SHA-256 hashing, RSA key handling, RSA-PSS signing."""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import config


# ---------------------------------------------------------------- hashing
def sha256_hex(data: bytes) -> str:
    """SHA-256 fingerprint of raw bytes (used for the PDF file)."""
    return hashlib.sha256(data).hexdigest()


def compute_record_hash(prev_hash, cert_id, student_name, course,
                        passing_year, doc_hash, signature, issued_at) -> str:
    """Hash-chain link: SHA-256 over the previous record's hash + this record's data.
    Changing ANY field (or the previous record) changes this value."""
    payload = "|".join([prev_hash, cert_id, student_name, course,
                        str(passing_year), doc_hash, signature, issued_at])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def signing_message(cert_id, student_name, course, passing_year, doc_hash) -> bytes:
    """The exact bytes that get signed. Binding the details to the document hash
    means the signature also protects name/course/year, not just the PDF."""
    return "|".join([cert_id, student_name, course,
                     str(passing_year), doc_hash]).encode("utf-8")


# ---------------------------------------------------------------- keys
def generate_keys_if_missing():
    """Create a 2048-bit RSA key pair on first run.
    The private key is stored encrypted (PKCS8 + passphrase)."""
    os.makedirs(config.KEY_DIR, exist_ok=True)
    if os.path.exists(config.PRIVATE_KEY_PATH) and os.path.exists(config.PUBLIC_KEY_PATH):
        return
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(config.KEY_PASSPHRASE),
    )
    pem_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(config.PRIVATE_KEY_PATH, "wb") as f:
        f.write(pem_private)
    try:
        os.chmod(config.PRIVATE_KEY_PATH, 0o600)  # owner-only (ignored on Windows)
    except OSError:
        pass
    with open(config.PUBLIC_KEY_PATH, "wb") as f:
        f.write(pem_public)


def _load_private_key():
    with open(config.PRIVATE_KEY_PATH, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=config.KEY_PASSPHRASE)


def _load_public_key():
    with open(config.PUBLIC_KEY_PATH, "rb") as f:
        return serialization.load_pem_public_key(f.read())


# ---------------------------------------------------------------- RSA-PSS
def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                       salt_length=padding.PSS.MAX_LENGTH)


def sign(message: bytes) -> str:
    """Sign with the PRIVATE key (RSA-PSS + SHA-256). Only used at registration time."""
    signature = _load_private_key().sign(message, _pss(), hashes.SHA256())
    return base64.b64encode(signature).decode("ascii")


def verify(message: bytes, signature_b64: str) -> bool:
    """Verify with the PUBLIC key only. The verifier never touches the private key."""
    try:
        _load_public_key().verify(base64.b64decode(signature_b64), message,
                                  _pss(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
