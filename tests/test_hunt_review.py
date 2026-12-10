from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

from hunt_review import preflight_triage, review_preflight  # noqa: E402


class PreflightRecordTests(unittest.TestCase):
    def make_run(self, root: Path) -> Path:
        run = root / "run-01"
        (run / "artifacts").mkdir(parents=True)
        manifest = {"repository": {"url": "https://example.invalid/repo", "commit": "a" * 40}}
        data = (json.dumps(manifest) + "\n").encode()
        (run / "manifest.json").write_bytes(data)
        (run / "artifacts" / "snapshot.json").write_text(json.dumps({
            "manifest_sha256": hashlib.sha256(data).hexdigest(),
            "commit": "a" * 40,
        }))
        return run

    def test_new_template_asks_about_prior_work_and_weakest_caller(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            run = self.make_run(Path(directory))
            template = review_preflight(run, None)
            self.assertEqual(template["schema_version"], 2)
            self.assertEqual(template["checks"]["matches_prior_report"]["status"], "unknown")
            self.assertEqual(template["checks"]["weakest_caller_reachable"]["status"], "unknown")
            self.assertEqual(preflight_triage(template)["decision"], "needs_evidence")

            record = Path(directory) / "review.json"
            template["checks"]["matches_prior_report"] = {
                "status": "ruled_out", "note": "No matching disclosure in the checked advisory index.",
                "references": ["https://example.invalid/advisories"],
            }
            record.write_text(json.dumps(template))
            self.assertEqual(review_preflight(run, record), template)
            self.assertEqual(preflight_triage(template)["decision"], "needs_evidence")

            blocked = copy.deepcopy(template)
            blocked["checks"]["matches_prior_report"]["status"] = "confirmed"
            self.assertEqual(preflight_triage(blocked)["decision"], "defer")
            self.assertIn("matches_prior_report", preflight_triage(blocked)["blocking_checks"])

            missing_evidence = copy.deepcopy(template)
            missing_evidence["checks"]["weakest_caller_reachable"]["status"] = "confirmed"
            record.write_text(json.dumps(missing_evidence))
            with self.assertRaisesRegex(ValueError, "weakest_caller_reachable needs a note and reference"):
                review_preflight(run, record)

    def test_existing_version_one_record_still_loads(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            run = self.make_run(Path(directory))
            record_data = review_preflight(run, None)
            record_data["schema_version"] = 1
            del record_data["checks"]["matches_prior_report"]
            del record_data["checks"]["weakest_caller_reachable"]
            record = Path(directory) / "old-review.json"
            record.write_text(json.dumps(record_data))
            self.assertEqual(review_preflight(run, record), record_data)
            self.assertEqual(preflight_triage(record_data)["decision"], "needs_evidence")
            self.assertIn("weakest_caller_reachable", preflight_triage(record_data)["unknown_checks"])


if __name__ == "__main__":
    unittest.main()
