import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import triage  # noqa: E402


def make_file(folder, name, data):
    path = os.path.join(folder, name)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_hash_known_value(self):
        p = make_file(self.dir, "a.txt", b"abc")
        self.assertEqual(triage.hash_file(p),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_is_valid_sha256(self):
        self.assertTrue(triage.is_valid_sha256("a" * 64))
        self.assertFalse(triage.is_valid_sha256("xyz"))
        self.assertFalse(triage.is_valid_sha256("g" * 64))

    def test_reference_skips_bad_rows(self):
        ref = os.path.join(self.dir, "ref.csv")
        with open(ref, "w") as h:
            h.write("filename,sha256\nok.txt," + "a" * 64 + "\nbad.txt,notahash\n")
        reference, warnings = triage.load_reference(ref)
        self.assertEqual(list(reference), ["a" * 64])
        self.assertEqual(len(warnings), 1)

    def test_missing_reference_does_not_crash(self):
        reference, warnings = triage.load_reference(os.path.join(self.dir, "nope.csv"))
        self.assertEqual(reference, {})
        self.assertTrue(warnings)

    def test_duplicates_and_classification(self):
        make_file(self.dir, "one.txt", b"same")
        make_file(self.dir, "two.bin", b"same")
        make_file(self.dir, "three.txt", b"different")
        known_hash = triage.hash_file(os.path.join(self.dir, "three.txt"))
        results = triage.analyse_folder(self.dir, {known_hash: "demo"})
        self.assertEqual(len(results["duplicates"]), 1)
        status = {r["filename"]: r["status"] for r in results["records"]}
        self.assertEqual(status["three.txt"], triage.STATUS_KNOWN)
        self.assertEqual(status["one.txt"], triage.STATUS_UNKNOWN)

    def test_unreadable_file_is_reported_not_raised(self):
        record = triage.describe_file(os.path.join(self.dir, "ghost.txt"))
        self.assertIsNotNone(record["error"])

    def test_main_writes_reports_and_bad_folder_returns_1(self):
        make_file(self.dir, "x.txt", b"x")
        out = os.path.join(self.dir, "out")
        self.assertEqual(triage.main([self.dir, "--output-dir", out]), 0)
        self.assertTrue(os.path.exists(os.path.join(out, "triage_report.json")))
        self.assertEqual(triage.main([os.path.join(self.dir, "missing")]), 1)


if __name__ == "__main__":
    unittest.main()
