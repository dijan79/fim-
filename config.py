"""
config.py
---------
Central configuration for the FIM-PKI Tool.

Author : Dijan Ghale
Project: File Integrity Monitoring Tool with PKI, GUI & Docker Support
"""

import os

# ---------------------------------------------------------------------------
# General application info
# ---------------------------------------------------------------------------
APP_NAME = "FIM-PKI Tool"
APP_VERSION = "2.0.0"
AUTHOR = "Dijan Ghale"

# ---------------------------------------------------------------------------
# Directory layout (all relative to project root so it works the same way
# locally and inside the Docker container)
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

KEY_DIR = os.path.join(BASE_DIR, "keys")
CERT_DIR = os.path.join(BASE_DIR, "certs")
LOG_DIR = os.path.join(BASE_DIR, "logs")
CSV_DIR = os.path.join(BASE_DIR, "CSV_logs")
DATA_DIR = os.path.join(BASE_DIR, "data")

for _d in (KEY_DIR, CERT_DIR, LOG_DIR, CSV_DIR, DATA_DIR):
    os.makedirs(_d, exist_ok=True)

# ---------------------------------------------------------------------------
# File locations
# ---------------------------------------------------------------------------
REVOKED_FILE = os.path.join(DATA_DIR, "revoked.json")
DB_FILE = os.path.join(DATA_DIR, "fim_storage.db")

LOG_KEY_FILE = os.path.join(DATA_DIR, "logkey.key")
ENCRYPTED_LOG_FILE = os.path.join(LOG_DIR, "monitor.enc")
STRUCTURED_LOG_FILE = os.path.join(LOG_DIR, "activity.jsonl")

# ---------------------------------------------------------------------------
# PKI settings
# ---------------------------------------------------------------------------
# NOTE: For a real production deployment this should come from an
# environment variable / secrets manager, NOT be hard-coded.
PRIVATE_KEY_PASSWORD = os.environ.get("FIM_KEY_PASSWORD", "ChangeMe123!").encode()

CERT_VALIDITY_DAYS = 365

# ---------------------------------------------------------------------------
# Monitoring settings
# ---------------------------------------------------------------------------
# How often (seconds) the background "deep scan" thread re-checks all
# registered files against their stored hash / signature.
PERIODIC_SCAN_INTERVAL = 30
