"""Business logic: registering, verifying and revoking certificates, and chain checking."""
import os
import re
from datetime import datetime, timezone

import config
import crypto_utils as cu
import database as db

CERT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,29}$")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,79}$")


class RegistryError(Exception):
    """A problem the user should be told about (bad input, duplicate, etc.)."""


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------- validation
def validate_cert_id(cert_id: str) -> str:
    cert_id = (cert_id or "").strip()
    if not CERT_ID_RE.match(cert_id):
        raise RegistryError("Certificate ID must be 3-30 characters: letters, digits, '-' or '_'.")
    return cert_id


def validate_pdf(file_storage):
    """Return the PDF bytes or raise RegistryError. Checks name, size and real PDF signature."""
    if file_storage is None or not file_storage.filename:
        raise RegistryError("Please choose a PDF file.")
    if not file_storage.filename.lower().endswith(".pdf"):
        raise RegistryError("Only .pdf files are allowed.")
    data = file_storage.read()
    if len(data) == 0:
        raise RegistryError("The uploaded file is empty.")
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise RegistryError("File is too large (maximum 5 MB).")
    if not data.startswith(b"%PDF-") or b"%%EOF" not in data[-1024:]:
        raise RegistryError("This file is not a valid PDF document.")
    return data


# ---------------------------------------------------------------- registration
def register_certificate(cert_id, student_name, course, passing_year, pdf_bytes):
    cert_id = validate_cert_id(cert_id)
    student_name = (student_name or "").strip()
    course = (course or "").strip()
    if not NAME_RE.match(student_name):
        raise RegistryError("Student name may contain only letters, spaces and . ' -")
    if not (2 <= len(course) <= 100):
        raise RegistryError("Course must be 2-100 characters.")
    try:
        passing_year = int(passing_year)
    except (TypeError, ValueError):
        raise RegistryError("Passing year must be a number.")
    if not (1990 <= passing_year <= datetime.now().year + 1):
        raise RegistryError("Passing year is out of the allowed range.")

    doc_hash = cu.sha256_hex(pdf_bytes)
    conn = db.get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")  # lock so two admins cannot break the chain
        if conn.execute("SELECT 1 FROM certificates WHERE cert_id=?", (cert_id,)).fetchone():
            raise RegistryError(f"Certificate ID '{cert_id}' is already registered.")
        dup = conn.execute("SELECT cert_id FROM certificates WHERE doc_hash=?", (doc_hash,)).fetchone()
        if dup:
            raise RegistryError(f"This exact document is already registered as '{dup['cert_id']}'.")

        last = conn.execute("SELECT record_hash FROM certificates ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last["record_hash"] if last else config.GENESIS_HASH
        issued_at = now_iso()

        message = cu.signing_message(cert_id, student_name, course, passing_year, doc_hash)
        signature = cu.sign(message)
        record_hash = cu.compute_record_hash(prev_hash, cert_id, student_name, course,
                                             passing_year, doc_hash, signature, issued_at)
        file_name = f"{cert_id}.pdf"
        conn.execute(
            """INSERT INTO certificates (cert_id, student_name, course, passing_year, file_name,
               doc_hash, signature, prev_hash, record_hash, issued_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (cert_id, student_name, course, passing_year, file_name,
             doc_hash, signature, prev_hash, record_hash, issued_at))
        os.makedirs(config.UPLOAD_DIR, exist_ok=True)
        with open(os.path.join(config.UPLOAD_DIR, file_name), "wb") as f:
            f.write(pdf_bytes)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {"cert_id": cert_id, "doc_hash": doc_hash, "signature": signature,
            "prev_hash": prev_hash, "record_hash": record_hash, "issued_at": issued_at}


# ---------------------------------------------------------------- hash-chain check
def check_chain(conn=None):
    """Walk the whole chain. Returns {'valid': bool, 'total': n, 'problems': [...], 'affected': set(cert_id)}."""
    own = conn is None
    conn = conn or db.get_conn()
    try:
        rows = conn.execute("SELECT * FROM certificates ORDER BY id").fetchall()
    finally:
        if own:
            conn.close()
    problems, affected = [], set()
    for i, r in enumerate(rows):
        expected_prev = config.GENESIS_HASH if i == 0 else rows[i - 1]["record_hash"]
        if r["prev_hash"] != expected_prev:
            problems.append({"cert_id": r["cert_id"], "reason": "Broken link to previous record (record changed or deleted)"})
            affected.add(r["cert_id"])
            if i > 0:
                affected.add(rows[i - 1]["cert_id"])
        recomputed = cu.compute_record_hash(r["prev_hash"], r["cert_id"], r["student_name"], r["course"],
                                            r["passing_year"], r["doc_hash"], r["signature"], r["issued_at"])
        if recomputed != r["record_hash"]:
            problems.append({"cert_id": r["cert_id"], "reason": "Record data does not match its stored hash"})
            affected.add(r["cert_id"])
    return {"valid": not problems, "total": len(rows), "problems": problems, "affected": affected}


# ---------------------------------------------------------------- verification
def verify_certificate(cert_id, pdf_bytes, ip_address=None):
    """Run all checks. Result priority: INVALID > REVOKED > TAMPERED > AUTHENTIC."""
    steps = []

    def step(name, status, detail):
        steps.append({"name": name, "status": status, "detail": detail})

    out = {"result": None, "message": "", "steps": steps, "record": None,
           "uploaded_hash": cu.sha256_hex(pdf_bytes), "registered_hash": None,
           "cert_id": cert_id}

    conn = db.get_conn()
    try:
        record = conn.execute("SELECT * FROM certificates WHERE cert_id=?", (cert_id,)).fetchone()
        if record is None:
            step("Certificate ID lookup", "fail", "No record with this ID exists in the registry.")
            out.update(result="INVALID", message="This certificate ID is not registered with the institution.")
            return _finish(conn, out, ip_address)
        step("Certificate ID lookup", "pass", "Record found in the registry.")
        out["record"] = dict(record)
        out["registered_hash"] = record["doc_hash"]

        chain = check_chain(conn)
        if record["cert_id"] in chain["affected"]:
            step("Hash-chain integrity", "fail", "The stored record was modified after registration.")
            step("RSA signature", "skip", "Skipped because the record is untrustworthy.")
            step("Revocation status", "skip", "Skipped.")
            step("Document hash comparison", "skip", "Skipped.")
            out.update(result="INVALID", message="The registry record for this certificate has been tampered with.")
            return _finish(conn, out, ip_address)
        step("Hash-chain integrity", "pass", "Record is correctly linked into the hash chain.")

        message = cu.signing_message(record["cert_id"], record["student_name"], record["course"],
                                     record["passing_year"], record["doc_hash"])
        if not cu.verify(message, record["signature"]):
            step("RSA signature", "fail", "Signature does not match the institution's public key.")
            step("Revocation status", "skip", "Skipped.")
            step("Document hash comparison", "skip", "Skipped.")
            out.update(result="INVALID", message="The digital signature is invalid - not issued by the institution.")
            return _finish(conn, out, ip_address)
        step("RSA signature", "pass", "RSA-PSS signature verified with the institution's public key.")

        if record["status"] == "REVOKED":
            step("Revocation status", "fail", "Revoked on " + (record["revoked_at"] or ""))
            step("Document hash comparison", "skip", "Skipped.")
            out.update(result="REVOKED", message="This certificate has been revoked by the institution.")
            return _finish(conn, out, ip_address)
        step("Revocation status", "pass", "Certificate is active.")

        if out["uploaded_hash"] != record["doc_hash"]:
            step("Document hash comparison", "fail", "Uploaded file's SHA-256 differs from the registered hash.")
            out.update(result="TAMPERED", message="The uploaded document has been modified or is not the original.")
            return _finish(conn, out, ip_address)
        step("Document hash comparison", "pass", "Uploaded file's SHA-256 matches the registered hash.")
        out.update(result="AUTHENTIC", message="The document is genuine and unchanged.")
        return _finish(conn, out, ip_address)
    finally:
        conn.close()


def _finish(conn, out, ip_address):
    conn.execute("INSERT INTO verification_log (cert_id, result, checked_at, ip_address) VALUES (?,?,?,?)",
                 (out["cert_id"], out["result"], now_iso(), ip_address))
    conn.commit()
    return out


# ---------------------------------------------------------------- revocation & stats
def revoke_certificate(cert_id, reason):
    reason = (reason or "").strip()[:200] or "Revoked by institution"
    conn = db.get_conn()
    try:
        row = conn.execute("SELECT status FROM certificates WHERE cert_id=?", (cert_id,)).fetchone()
        if row is None:
            raise RegistryError("Certificate not found.")
        if row["status"] == "REVOKED":
            raise RegistryError("Certificate is already revoked.")
        # 'status' is deliberately NOT part of the hash chain, so revoking does not break it.
        conn.execute("UPDATE certificates SET status='REVOKED', revoked_at=?, revoke_reason=? WHERE cert_id=?",
                     (now_iso(), reason, cert_id))
        conn.commit()
    finally:
        conn.close()


def get_stats():
    conn = db.get_conn()
    try:
        one = lambda q: conn.execute(q).fetchone()[0]
        stats = {
            "registered": one("SELECT COUNT(*) FROM certificates"),
            "revoked": one("SELECT COUNT(*) FROM certificates WHERE status='REVOKED'"),
            "total_checks": one("SELECT COUNT(*) FROM verification_log"),
            "verified": one("SELECT COUNT(*) FROM verification_log WHERE result='AUTHENTIC'"),
            "tampered": one("SELECT COUNT(*) FROM verification_log WHERE result='TAMPERED'"),
            "invalid": one("SELECT COUNT(*) FROM verification_log WHERE result='INVALID'"),
            "revoked_checks": one("SELECT COUNT(*) FROM verification_log WHERE result='REVOKED'"),
        }
        stats["recent"] = conn.execute(
            "SELECT * FROM verification_log ORDER BY id DESC LIMIT 8").fetchall()
        stats["chain"] = check_chain(conn)
        return stats
    finally:
        conn.close()
