from __future__ import annotations

from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

from huntctl import validate_cloudflare_coverage_review  # noqa: E402


def review_with_path(path: str) -> dict:
    return {
        "schema_version": 1,
        "summary": "One source gap remains.",
        "task_reviews": [{
            "task_id": "ef-001",
            "status": "gap",
            "source_rechecked": ["src/App.sol: withdraw"],
            "reason": "The withdrawal path needs another check.",
        }],
        "missing_units": [{
            "surface": "App.withdraw",
            "boundary": "withdrawal authorization",
            "subsystem": "src",
            "attack_class": "business logic",
            "starting_paths": [path],
            "reason": "The boundary has not been fully checked.",
            "next_goal": "Reproduce or reject the boundary violation locally.",
        }],
        "candidate_validation_requirements": [],
        "stop": False,
    }


class CloudflareCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = {"tasks": [{"id": "ef-001"}]}
        self.manifest = {"scope": {"include": ["src/App.sol"]}}

    def test_line_and_symbol_citations_use_the_in_scope_file(self) -> None:
        for citation in (
            "src/App.sol",
            "src/App.sol:801-835",
            "src/App.sol:App.withdraw",
            "src/App.sol:801:App.withdraw",
        ):
            with self.subTest(citation=citation):
                review = review_with_path(citation)
                self.assertIs(
                    validate_cloudflare_coverage_review(review, self.plan, self.manifest),
                    review,
                )

    def test_symbol_citation_cannot_hide_an_out_of_scope_file(self) -> None:
        with self.assertRaisesRegex(SystemExit, "out-of-scope paths"):
            validate_cloudflare_coverage_review(
                review_with_path("src/Other.sol:Other.withdraw"),
                self.plan,
                self.manifest,
            )

    def test_exact_in_scope_filename_containing_a_colon_is_preserved(self) -> None:
        self.manifest["scope"]["include"] = ["src/App.sol:variant"]
        review = review_with_path("src/App.sol:variant")
        self.assertIs(
            validate_cloudflare_coverage_review(review, self.plan, self.manifest),
            review,
        )


if __name__ == "__main__":
    unittest.main()
