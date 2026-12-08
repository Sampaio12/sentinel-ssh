import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import sentinel


class SentinelTests(unittest.TestCase):
    def write_log(self, directory, content):
        path = Path(directory) / "auth.log"
        path.write_text(content, encoding="utf-8")
        return path

    def test_counts_valid_ipv4_ipv6_and_skips_invalid_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "\n".join([
                "Failed password for root from 203.0.113.10 port 22 ssh2",
                "Failed password for invalid user admin from 203.0.113.10 port 22 ssh2",
                "Failed password for root from 999.999.999.999 port 22 ssh2",
                "Accepted password for admin from 2001:db8::1 port 22 ssh2",
            ]))
            attempts, users, accepted, failures = sentinel.analisar(str(path), 2)
            self.assertEqual(attempts, Counter({"203.0.113.10": 2}))
            self.assertEqual(users["203.0.113.10"], {"root", "admin"})
            self.assertEqual(accepted, 1)
            self.assertEqual(failures, 2)

    def test_ipv6_is_canonicalized_and_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "Failed password for root from 0:0:0:0:0:0:0:1 port 22 ssh2\n")
            attempts, _, accepted, failures = sentinel.analisar(str(path))
            self.assertEqual(attempts, Counter({"::1": 1}))
            self.assertEqual(accepted, 0)
            self.assertEqual(failures, 1)

    def test_invalid_threshold_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "Accepted password for root from 127.0.0.1 port 22 ssh2\n")
            for threshold in (0, -1, True, 1.5):
                with self.subTest(threshold=threshold):
                    with self.assertRaises(ValueError):
                        sentinel.analisar(str(path), threshold)

    def test_symlink_log_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = self.write_log(tmp, "Accepted password for root from 127.0.0.1 port 22 ssh2\n")
            link = root / "linked.log"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                sentinel.analisar(str(link))

    def test_oversized_line_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "x" * 100)
            with patch.object(sentinel, "MAX_LINE_BYTES", 32):
                with self.assertRaises(ValueError):
                    sentinel.analisar(str(path))

    def test_file_size_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "Accepted password for root from 127.0.0.1 port 22 ssh2\n")
            with patch.object(sentinel, "MAX_LOG_BYTES", 10):
                with self.assertRaises(ValueError):
                    sentinel.analisar(str(path))

    def test_line_count_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "\n".join(["unrelated"] * 3))
            with patch.object(sentinel, "MAX_LOG_LINES", 2):
                with self.assertRaises(ValueError):
                    sentinel.analisar(str(path))

    def test_distinct_ip_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "\n".join([
                "Failed password for root from 203.0.113.1 port 22 ssh2",
                "Failed password for root from 203.0.113.2 port 22 ssh2",
            ]))
            with patch.object(sentinel, "MAX_TRACKED_IPS", 1):
                with self.assertRaises(ValueError):
                    sentinel.analisar(str(path))

    def test_report_sanitizes_control_characters_in_usernames(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_log(tmp, "Failed password for bad\x1b[2Juser from 203.0.113.8 port 22 ssh2\n")
            attempts, users, accepted, failures = sentinel.analisar(str(path), 1)
            report = sentinel.relatorio(attempts, users, accepted, failures, 1)
            self.assertNotIn("\x1b", report)
            self.assertIn("bad[2Juser", report)

    def test_report_writer_refuses_symlink_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "keep.txt"
            target.write_text("do not overwrite", encoding="utf-8")
            report = root / "report.txt"
            report.symlink_to(target)
            with self.assertRaises(ValueError):
                sentinel._write_report(str(report), "overwrite")
            self.assertEqual(target.read_text(encoding="utf-8"), "do not overwrite")

    def test_positive_int_argument_type(self):
        self.assertEqual(sentinel.positive_int("5"), 5)
        for value in ("0", "-1", "nope"):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    sentinel.positive_int(value)

    def test_report_threshold_is_positive(self):
        with self.assertRaises(ValueError):
            sentinel.relatorio(Counter(), {}, 0, 0, 0)


if __name__ == "__main__":
    unittest.main()
