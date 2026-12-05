"""Central configuration for the project."""
import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
KEY_DIR = os.path.join(BASE_DIR, "keys")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")

DB_PATH = os.path.join(INSTANCE_DIR, "certificates.db")
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "institution_private_key.pem")
PUBLIC_KEY_PATH = os.path.join(KEY_DIR, "institution_public_key.pem")

# The private key file is encrypted with this passphrase.
# Change it (or set the environment variable KEY_PASSPHRASE) for real use.
KEY_PASSPHRASE = os.environ.get("KEY_PASSPHRASE", "ChangeThisPassphrase@123").encode()

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB

# Default admin created on first run (change after first login in real use)
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "Admin@123"
INSTITUTION_NAME = "Sample Institute of Technology"

GENESIS_HASH = "0" * 64  # "previous hash" of the very first record


def get_secret_key():
    """Flask session secret, generated once and stored in instance/secret.key."""
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    path = os.path.join(INSTANCE_DIR, "secret.key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()
