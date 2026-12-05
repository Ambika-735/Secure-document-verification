"""Creates sample certificate PDFs and registers them so you can test immediately.

Run once:   python seed_data.py
Creates in sample_certificates/:
  CERT-2024-001.pdf .. CERT-2024-004.pdf   (registered; 004 is also revoked)
  CERT-2024-001_TAMPERED.pdf               (edited copy of 001  -> TAMPERED)
  FORGED-9999.pdf                          (never registered   -> INVALID)
"""
import os

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.pdfgen import canvas

import config
import crypto_utils
import database as db
import registry

OUT = os.path.join(config.BASE_DIR, "sample_certificates")

SAMPLES = [
    ("CERT-2024-001", "Ananya Rao", "B.E. Artificial Intelligence and Machine Learning", 2024, "First Class with Distinction"),
    ("CERT-2024-002", "Rohit Kumar", "B.E. Computer Science and Engineering", 2024, "First Class"),
    ("CERT-2024-003", "Sneha Patil", "B.E. Information Science and Engineering", 2023, "First Class with Distinction"),
    ("CERT-2024-004", "Arjun Mehta", "B.E. Electronics and Communication", 2022, "Second Class"),
]


def make_pdf(path, cert_id, name, course, year, grade):
    w, h = landscape(A4)
    c = canvas.Canvas(path, pagesize=(w, h), invariant=1)  # invariant=1 -> same bytes every run
    c.setFillColor(colors.HexColor("#0a1930")); c.rect(0, h - 90, w, 90, fill=1, stroke=0)
    c.setFillColor(colors.white); c.setFont("Helvetica-Bold", 26)
    c.drawCentredString(w / 2, h - 55, config.INSTITUTION_NAME.upper())
    c.setStrokeColor(colors.HexColor("#1e6fff")); c.setLineWidth(4); c.rect(25, 25, w - 50, h - 50)
    c.setFillColor(colors.HexColor("#0a1930")); c.setFont("Helvetica-Bold", 34)
    c.drawCentredString(w / 2, h - 160, "CERTIFICATE OF COMPLETION")
    c.setFont("Helvetica", 16); c.drawCentredString(w / 2, h - 210, "This is to certify that")
    c.setFillColor(colors.HexColor("#1e6fff")); c.setFont("Helvetica-Bold", 30)
    c.drawCentredString(w / 2, h - 255, name)
    c.setFillColor(colors.HexColor("#0a1930")); c.setFont("Helvetica", 16)
    c.drawCentredString(w / 2, h - 295, "has successfully completed the degree of")
    c.setFont("Helvetica-Bold", 20); c.drawCentredString(w / 2, h - 330, course)
    c.setFont("Helvetica", 16)
    c.drawCentredString(w / 2, h - 365, f"in the year {year} with {grade}")
    c.setFont("Helvetica", 12); c.setFillColor(colors.HexColor("#555555"))
    c.drawString(60, 60, f"Certificate ID: {cert_id}")
    c.drawRightString(w - 60, 60, "Principal / Registrar")
    c.save()


def main():
    os.makedirs(OUT, exist_ok=True)
    db.init_db()
    crypto_utils.generate_keys_if_missing()

    for cert_id, name, course, year, grade in SAMPLES:
        make_pdf(os.path.join(OUT, cert_id + ".pdf"), cert_id, name, course, year, grade)

    # Tampered copy: same certificate, but the grade is edited
    make_pdf(os.path.join(OUT, "CERT-2024-001_TAMPERED.pdf"), "CERT-2024-001",
             "Ananya Rao", SAMPLES[0][2], 2024, "Distinction with Gold Medal")
    # Forged certificate: ID never registered
    make_pdf(os.path.join(OUT, "FORGED-9999.pdf"), "FORGED-9999", "Fake Student",
             "B.E. Artificial Intelligence and Machine Learning", 2024, "First Class")

    for cert_id, name, course, year, _ in SAMPLES:
        with open(os.path.join(OUT, cert_id + ".pdf"), "rb") as f:
            data = f.read()
        try:
            registry.register_certificate(cert_id, name, course, year, data)
            print("Registered", cert_id)
        except registry.RegistryError as e:
            print("Skipped  ", cert_id, "-", e)

    try:
        registry.revoke_certificate("CERT-2024-004", "Degree withdrawn by the institution")
        print("Revoked   CERT-2024-004")
    except registry.RegistryError as e:
        print("Revoke skipped -", e)
    print("\nDone. Sample PDFs are in:", OUT)


if __name__ == "__main__":
    main()
