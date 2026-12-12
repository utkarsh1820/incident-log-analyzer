import unittest
from analyzer import analyze_logs, normalize_pattern, preprocess_logs, parse_timestamp

class AnalyzerTests(unittest.TestCase):
    def test_timestamp(self):
        self.assertTrue(parse_timestamp("2026-12-12 10:14:03 ERROR timeout").startswith("2026-12-12"))

    def test_exact_duplicate_removed(self):
        raw = "2026-12-12 10:14:03 ERROR timeout\n2026-12-12 10:14:03 ERROR timeout\n"
        result = preprocess_logs(raw)
        self.assertEqual(result["duplicates_removed"], 1)

    def test_variable_numbers_grouped(self):
        a = normalize_pattern("2026-12-12 10:14:03 ERROR request failed after 30s")
        b = normalize_pattern("2026-12-12 10:14:04 ERROR request failed after 45s")
        self.assertEqual(a, b)

    def test_db_pool_root_cause(self):
        result = analyze_logs("2026-12-12 10:14:03 ERROR database connection pool exhausted")
        self.assertIn("Database connection pool exhaustion", result["hypotheses"][0]["cause"])

    def test_empty_input(self):
        result = analyze_logs("")
        self.assertEqual(result["stats"]["raw_lines"], 0)
        self.assertTrue(result["hypotheses"])

if __name__ == "__main__":
    unittest.main()
