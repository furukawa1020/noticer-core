"""Exercise the standalone verifier without importing application dependencies."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "check-notification-capsule.py"
SPEC = spec_from_file_location("check_notification_capsule", SCRIPT)
CHECKER = module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class CapsuleTest(unittest.TestCase):
    def test_rejects_duplicate_json_members(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            CHECKER.decode(b'{"nested":{"a":1,"a":2}}')

    def test_checks_raw_limit_before_parsing(self):
        with self.assertRaisesRegex(ValueError, "byte limit"):
            CHECKER.unpack(b" " * (CHECKER.MAX_CAPSULE + 1))

    def test_does_not_accept_an_empty_capsule(self):
        with self.assertRaisesRegex(ValueError, "members"):
            CHECKER.verify(b'{"schema":"notification-evidence-capsule.v1","synthetic":true,"entries":[]}')

    def test_receipt_projection_rejects_a_false_saved_slot(self):
        lanes = [
            {"receiver": "primary", "events": [[1, 503], [2, 201]], "delivered": 1},
            {"receiver": "secondary", "events": [], "delivered": None},
        ]
        with self.assertRaisesRegex(ValueError, "contradicts"):
            CHECKER.project(lanes)
