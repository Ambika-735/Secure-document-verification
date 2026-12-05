# SecureDocVerify - Secure Digital Document Verification (SHA-256 + RSA-PSS + Hash Chain)

## Setup (VS Code terminal)
    python -m venv venv
    venv\Scripts\activate            (Windows)   |   source venv/bin/activate   (Mac/Linux)
    pip install -r requirements.txt
    python seed_data.py              (creates sample PDFs + registers them)
    python app.py                    -> open http://127.0.0.1:5000

Admin login: admin / Admin@123   (internet needed once per page load for Bootstrap CDN)

## Test cases
| Test      | Certificate ID   | Upload file                         | Expected  |
|-----------|------------------|-------------------------------------|-----------|
| Authentic | CERT-2024-001    | sample_certificates/CERT-2024-001.pdf          | AUTHENTIC |
| Tampered  | CERT-2024-001    | sample_certificates/CERT-2024-001_TAMPERED.pdf | TAMPERED  |
| Invalid   | FORGED-9999      | sample_certificates/FORGED-9999.pdf            | INVALID   |
| Revoked   | CERT-2024-004    | sample_certificates/CERT-2024-004.pdf          | REVOKED   |
| DB attack | python tamper_db_demo.py CERT-2024-002, then verify 002 | INVALID + red dashboard |
Restore: python tamper_db_demo.py CERT-2024-002 --restore
Reset everything: delete the instance/, keys/ and uploads/ contents, then run seed_data.py again.

## Security note
The default admin login (`admin / Admin@123`) and key passphrase are **demo-only**.
For anything beyond a demo, set the `KEY_PASSPHRASE` environment variable and change the admin password.
Generated keys, the database and uploads are git-ignored; never commit them.
