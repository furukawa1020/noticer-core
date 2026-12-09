"""Fixed public filenames and resource limits for the synthetic evidence set."""

SCHEMA = "notification-public-evidence.v1"
MANIFEST = "manifest.json"
MAX_FILE_BYTES = 256_000
MAX_MANIFEST_BYTES = 4_096
FILES = (
    ("report.json", "delivery-comparison"),
    ("shared.json", "shared-reservations"),
    ("correlation.json", "synthetic-correlation-control"),
)
