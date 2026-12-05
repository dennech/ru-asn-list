from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch


REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO_ROOT / "tools" / "generate_chatgpt_voice.py"


def load_module():
    spec = importlib.util.spec_from_file_location("generate_chatgpt_voice", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load generate_chatgpt_voice.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GenerateChatGPTVoiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        root = Path(self.temp_dir.name)
        self.module.LIST_PATH = root / "chatgpt_voice.list"
        self.module.META_PATH = root / "chatgpt_voice.meta.json"
        self.module.SITE_DIR = root / "site"
        self.module.SITE_LIST_PATH = self.module.SITE_DIR / "chatgpt_voice.list"
        self.module.SITE_META_PATH = self.module.SITE_DIR / "chatgpt_voice.meta.json"
        self.module.SITE_NOJEKYLL_PATH = self.module.SITE_DIR / ".nojekyll"

    def test_parses_canonicalizes_deduplicates_and_sorts_ipv4_and_ipv6(self) -> None:
        payload = {
            "creationTime": "2026-12-05T01:30:49.256049+00:00",
            "prefixes": [
                {"ipv4Prefix": "104.211.77.132/32"},
                {"ipv6Prefix": "2001:0DB8:0000:0000::5/64"},
                {"ipv4Prefix": "198.51.100.7/24"},
                {"ipv4Prefix": "9.160.35.238/32"},
                {"ipv4Prefix": "198.51.100.25/24"},
                {"ipv6Prefix": "2001:db8::/64"},
                {"ipv6Prefix": "2001:0db8:0000:0000:0000:0000:0000:0001/128"},
                {"ipv4Prefix": "10.0.0.1/32"},
                {"ipv6Prefix": "2001:db7::1/128"},
            ],
        }
        self.module.fetch_payload = lambda: payload

        with patch.object(self.module, "utc_now", return_value="2026-12-05T10:00:00Z"):
            meta = self.module.generate_outputs(False, False)

        expected_text = (
            "IP-CIDR,9.160.35.238/32\n"
            "IP-CIDR,10.0.0.1/32\n"
            "IP-CIDR,104.211.77.132/32\n"
            "IP-CIDR,198.51.100.0/24\n"
            "IP-CIDR6,2001:db7::1/128\n"
            "IP-CIDR6,2001:db8::/64\n"
            "IP-CIDR6,2001:db8::1/128\n"
        )
        expected_bytes = expected_text.encode("utf-8")

        self.assertEqual(self.module.LIST_PATH.read_bytes(), expected_bytes)
        self.assertEqual(meta["source_url"], self.module.SOURCE_URL)
        self.assertEqual(
            meta["source_creation_time"], "2026-12-05T01:30:49.256049+00:00"
        )
        self.assertEqual(meta["generated_at_utc"], "2026-12-05T10:00:00Z")
        self.assertEqual(meta["last_successful_fetch_at_utc"], "2026-12-05T10:00:00Z")
        self.assertEqual(meta["ipv4_count"], 4)
        self.assertEqual(meta["ipv6_count"], 3)
        self.assertEqual(meta["total_count"], 7)
        self.assertEqual(meta["sha256"], self.module.compute_sha256(expected_bytes))
        self.assertNotIn("source_status", meta)
        self.assertNotIn("source_error", meta)
        self.assertNotIn("fallback_at_utc", meta)

    def test_check_passes_with_and_without_meta(self) -> None:
        list_bytes = b"IP-CIDR,9.160.35.238/32\nIP-CIDR6,2001:db8::/64\n"
        self.module.LIST_PATH.write_bytes(list_bytes)

        self.assertEqual(self.module.check_existing_list(), (1, 1))
        self.assertEqual(self.module.main(["--check"]), 0)

        meta = {
            "source_url": self.module.SOURCE_URL,
            "generated_at_utc": "2026-12-05T10:00:00Z",
            "last_successful_fetch_at_utc": "2026-12-05T10:00:00Z",
            "ipv4_count": 1,
            "ipv6_count": 1,
            "total_count": 2,
            "sha256": self.module.compute_sha256(list_bytes),
        }
        self.module.META_PATH.write_bytes(self.module.render_meta_bytes(meta))
        self.assertEqual(self.module.check_existing_list(), (1, 1))
        self.assertEqual(self.module.main(["--check"]), 0)

    def test_check_rejects_invalid_list_formats(self) -> None:
        cases = [
            ("empty", b"", "is empty"),
            ("bom", b"\xef\xbb\xbfIP-CIDR,9.160.35.238/32\n", "without BOM"),
            ("crlf", b"IP-CIDR,9.160.35.238/32\r\n", "LF line endings"),
            ("no_trailing_newline", b"IP-CIDR,9.160.35.238/32", "trailing newline"),
            ("blank_line", b"IP-CIDR,9.160.35.238/32\n\n", "must match"),
            ("comment", b"# comment\nIP-CIDR,9.160.35.238/32\n", "must match"),
            (
                "duplicate_ipv4",
                b"IP-CIDR,9.160.35.238/32\nIP-CIDR,9.160.35.238/32\n",
                "duplicate IPv4",
            ),
            (
                "duplicate_ipv6",
                b"IP-CIDR6,2001:db8::/64\nIP-CIDR6,2001:db8::/64\n",
                "duplicate IPv6",
            ),
            (
                "unsorted_ipv4",
                b"IP-CIDR,10.0.0.1/32\nIP-CIDR,9.0.0.1/32\n",
                "not strictly sorted",
            ),
            (
                "unsorted_ipv6",
                b"IP-CIDR6,2001:db8::/64\nIP-CIDR6,2001:db7::/64\n",
                "not strictly sorted",
            ),
            (
                "ipv4_after_ipv6",
                b"IP-CIDR6,2001:db8::/64\nIP-CIDR,9.0.0.1/32\n",
                "IPv4 prefix after IPv6",
            ),
            ("broken_cidr", b"IP-CIDR,999.0.0.1/32\n", "invalid CIDR"),
            ("host_bits_set", b"IP-CIDR,198.51.100.7/24\n", "invalid CIDR"),
            ("missing_prefix_len", b"IP-CIDR,9.0.0.1\n", "not canonical"),
            ("non_canonical_ipv6", b"IP-CIDR6,2001:0db8::/64\n", "not canonical"),
            ("family_mismatch_v4", b"IP-CIDR,2001:db8::/64\n", "non-IPv4"),
            ("family_mismatch_v6", b"IP-CIDR6,9.0.0.1/32\n", "non-IPv6"),
            (
                "extra_policy",
                b"IP-CIDR,9.160.35.238/32,AI-KZ\n",
                "must match",
            ),
            (
                "extra_no_resolve",
                b"IP-CIDR,9.160.35.238/32,no-resolve\n",
                "must match",
            ),
            (
                "extra_policy_and_no_resolve",
                b"IP-CIDR,9.160.35.238/32,AI-KZ,no-resolve\n",
                "must match",
            ),
        ]

        for name, content, pattern in cases:
            with self.subTest(case=name):
                self.module.LIST_PATH.write_bytes(content)
                with self.assertRaisesRegex(ValueError, pattern):
                    self.module.check_existing_list()

    def test_check_rejects_mismatched_meta(self) -> None:
        list_bytes = b"IP-CIDR,9.160.35.238/32\n"
        self.module.LIST_PATH.write_bytes(list_bytes)
        valid_meta = {
            "source_url": self.module.SOURCE_URL,
            "ipv4_count": 1,
            "ipv6_count": 0,
            "total_count": 1,
            "sha256": self.module.compute_sha256(list_bytes),
        }

        for field, bad_value, pattern in (
            ("sha256", "0" * 64, "sha256 mismatch"),
            ("ipv4_count", 2, "ipv4_count mismatch"),
            ("ipv6_count", 1, "ipv6_count mismatch"),
            ("total_count", 2, "total_count mismatch"),
        ):
            with self.subTest(field=field):
                bad_meta = dict(valid_meta)
                bad_meta[field] = bad_value
                self.module.META_PATH.write_bytes(
                    self.module.render_meta_bytes(bad_meta)
                )
                with self.assertRaisesRegex(ValueError, pattern):
                    self.module.check_existing_list()

    def test_large_change_guard_and_override(self) -> None:
        initial_payload = {
            "creationTime": "2026-12-05T01:00:00+00:00",
            "prefixes": [
                {"ipv4Prefix": f"198.51.100.{i}/32"} for i in range(1, 11)
            ],
        }
        self.module.fetch_payload = lambda: initial_payload
        self.module.generate_outputs(False, False)

        half_payload = {
            "creationTime": "2026-12-06T01:00:00+00:00",
            "prefixes": [
                {"ipv4Prefix": f"198.51.100.{i}/32"} for i in range(1, 6)
            ],
        }
        self.module.fetch_payload = lambda: half_payload
        meta_half = self.module.generate_outputs(False, False)
        self.assertEqual(meta_half["total_count"], 5)

        small_payload = {
            "creationTime": "2026-12-07T01:00:00+00:00",
            "prefixes": [
                {"ipv4Prefix": f"198.51.100.{i}/32"} for i in range(1, 3)
            ],
        }
        self.module.fetch_payload = lambda: small_payload
        with self.assertRaisesRegex(RuntimeError, "suspicious drop"):
            self.module.generate_outputs(False, False)
        self.assertEqual(
            len(self.module.LIST_PATH.read_text(encoding="utf-8").splitlines()), 5
        )

        meta_forced = self.module.generate_outputs(True, False)
        self.assertEqual(meta_forced["total_count"], 2)
        self.assertEqual(
            len(self.module.LIST_PATH.read_text(encoding="utf-8").splitlines()), 2
        )

    def test_fallback_preserves_existing_list_and_recovers_cleanly(self) -> None:
        payload = {
            "creationTime": "2026-12-05T01:30:49+00:00",
            "prefixes": [
                {"ipv4Prefix": "104.211.77.132/32"},
                {"ipv4Prefix": "9.160.35.238/32"},
            ],
        }

        seen_headers: list[dict[str, str]] = []

        def fake_urlopen(request, timeout):
            seen_headers.append(
                {
                    "user_agent": request.get_header("User-agent"),
                    "accept": request.get_header("Accept"),
                    "timeout": str(timeout),
                }
            )
            return io.BytesIO(json.dumps(payload).encode("utf-8"))

        with (
            patch.object(
                self.module.urllib.request, "urlopen", side_effect=fake_urlopen
            ) as urlopen,
            patch.object(
                self.module, "utc_now", return_value="2026-12-05T10:00:00Z"
            ) as utc_now,
        ):
            initial = self.module.generate_outputs(False, False)
            existing_list = self.module.LIST_PATH.read_bytes()
            self.assertEqual(
                seen_headers[0],
                {
                    "user_agent": "ru-asn-list/1.0",
                    "accept": "application/json",
                    "timeout": "20",
                },
            )
            self.assertEqual(initial["generated_at_utc"], "2026-12-05T10:00:00Z")
            self.assertEqual(
                initial["last_successful_fetch_at_utc"], "2026-12-05T10:00:00Z"
            )

            outages = [
                (
                    "2026-12-06T04:11:00Z",
                    urllib.error.HTTPError(
                        self.module.SOURCE_URL, 403, "Forbidden", None, None
                    ),
                ),
                (
                    "2026-12-07T04:11:00Z",
                    urllib.error.HTTPError(
                        self.module.SOURCE_URL, 429, "Too Many Requests", None, None
                    ),
                ),
                (
                    "2026-12-08T04:11:00Z",
                    urllib.error.HTTPError(
                        self.module.SOURCE_URL, 503, "Service Unavailable", None, None
                    ),
                ),
                ("2026-12-09T04:11:00Z", TimeoutError("timed out")),
            ]

            for fallback_time, error in outages:
                utc_now.return_value = fallback_time
                urlopen.side_effect = error
                with patch.object(self.module.time, "sleep") as sleep:
                    meta = self.module.generate_outputs(False, False)
                self.assertEqual(
                    [call.args[0] for call in sleep.call_args_list], [1.0, 2.0]
                )
                self.assertEqual(self.module.LIST_PATH.read_bytes(), existing_list)
                self.assertEqual(meta["source_status"], "fallback_existing")
                self.assertEqual(meta["source_error"], "fetch_failed_after_retries")
                self.assertEqual(meta["fallback_at_utc"], fallback_time)
                self.assertEqual(meta["generated_at_utc"], "2026-12-05T10:00:00Z")
                self.assertEqual(
                    meta["last_successful_fetch_at_utc"], "2026-12-05T10:00:00Z"
                )
                self.assertEqual(
                    meta["source_creation_time"], "2026-12-05T01:30:49+00:00"
                )
                self.assertEqual(self.module.check_existing_list(), (2, 0))

            payload["creationTime"] = "2026-12-10T01:30:49+00:00"
            utc_now.return_value = "2026-12-10T04:11:00Z"
            urlopen.side_effect = fake_urlopen
            recovered = self.module.generate_outputs(False, False)

        self.assertEqual(self.module.LIST_PATH.read_bytes(), existing_list)
        self.assertNotIn("source_status", recovered)
        self.assertNotIn("source_error", recovered)
        self.assertNotIn("fallback_at_utc", recovered)
        self.assertEqual(
            recovered["source_creation_time"], "2026-12-10T01:30:49+00:00"
        )
        self.assertEqual(recovered["generated_at_utc"], "2026-12-05T10:00:00Z")
        self.assertEqual(
            recovered["last_successful_fetch_at_utc"], "2026-12-10T04:11:00Z"
        )

    def test_fetch_failure_without_existing_or_with_invalid_list_fails_closed(
        self,
    ) -> None:
        with patch.object(
            self.module,
            "fetch_payload",
            side_effect=self.module.SourceFetchError("offline"),
        ):
            with self.assertRaisesRegex(RuntimeError, "no existing chatgpt_voice.list"):
                self.module.generate_outputs(False, False)

            self.module.LIST_PATH.write_bytes(
                b"IP-CIDR,10.0.0.1/32\nIP-CIDR,9.0.0.1/32\n"
            )
            with self.assertRaisesRegex(ValueError, "not strictly sorted"):
                self.module.generate_outputs(False, False)

    def test_idempotency_preserves_list_and_generated_at(self) -> None:
        payload = {
            "creationTime": "2026-12-05T01:30:49+00:00",
            "prefixes": [
                {"ipv4Prefix": "104.211.77.132/32"},
                {"ipv4Prefix": "9.160.35.238/32"},
            ],
        }
        self.module.fetch_payload = lambda: payload

        with patch.object(
            self.module, "utc_now", return_value="2026-12-05T10:00:00Z"
        ) as utc_now:
            first_meta = self.module.generate_outputs(False, False)
            first_list_bytes = self.module.LIST_PATH.read_bytes()
            first_stat = self.module.LIST_PATH.stat()

            utc_now.return_value = "2026-12-05T12:00:00Z"
            second_meta = self.module.generate_outputs(False, False)
            second_list_bytes = self.module.LIST_PATH.read_bytes()
            second_stat = self.module.LIST_PATH.stat()

        self.assertEqual(second_list_bytes, first_list_bytes)
        self.assertEqual(second_stat.st_ino, first_stat.st_ino)
        self.assertEqual(second_meta["generated_at_utc"], first_meta["generated_at_utc"])
        self.assertEqual(
            second_meta["last_successful_fetch_at_utc"], "2026-12-05T12:00:00Z"
        )
        self.assertEqual(second_meta["sha256"], first_meta["sha256"])

    def test_publish_pages_does_not_clobber_existing_site_files(self) -> None:
        self.module.SITE_DIR.mkdir(parents=True, exist_ok=True)
        existing_index = self.module.SITE_DIR / "index.html"
        existing_ru_asn = self.module.SITE_DIR / "ru_asn.list"
        existing_index.write_text("<h1>RU ASN List</h1>\n", encoding="utf-8")
        existing_ru_asn.write_text("IP-ASN,64510\n", encoding="utf-8")

        self.module.fetch_payload = lambda: {
            "creationTime": "2026-12-05T01:30:49+00:00",
            "prefixes": [{"ipv4Prefix": "9.160.35.238/32"}],
        }
        self.module.generate_outputs(False, True)

        self.assertEqual(
            self.module.SITE_LIST_PATH.read_bytes(), b"IP-CIDR,9.160.35.238/32\n"
        )
        self.assertTrue(self.module.SITE_META_PATH.exists())
        self.assertTrue(self.module.SITE_NOJEKYLL_PATH.exists())
        self.assertEqual(
            existing_index.read_text(encoding="utf-8"), "<h1>RU ASN List</h1>\n"
        )
        self.assertEqual(
            existing_ru_asn.read_text(encoding="utf-8"), "IP-ASN,64510\n"
        )


if __name__ == "__main__":
    unittest.main()
