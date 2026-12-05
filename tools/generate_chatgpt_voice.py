#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any


SOURCE_URL = "https://openai.com/chatgpt-voice.json"
USER_AGENT = "ru-asn-list/1.0"
ATTEMPTS = 3
TIMEOUT_SECONDS = 20

REPO_ROOT = Path(__file__).resolve().parent.parent
LIST_PATH = REPO_ROOT / "chatgpt_voice.list"
META_PATH = REPO_ROOT / "chatgpt_voice.meta.json"
SITE_DIR = REPO_ROOT / "site"
SITE_LIST_PATH = SITE_DIR / "chatgpt_voice.list"
SITE_META_PATH = SITE_DIR / "chatgpt_voice.meta.json"
SITE_NOJEKYLL_PATH = SITE_DIR / ".nojekyll"


class SourceFetchError(RuntimeError):
    """Raised when ChatGPT Voice IP data cannot be fetched or decoded."""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate and validate chatgpt_voice.list from OpenAI."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate the existing chatgpt_voice.list without downloading new data",
    )
    parser.add_argument(
        "--force-large-change",
        action="store_true",
        help="allow publishing when prefix count drops by more than 50%% of the previous value",
    )
    parser.add_argument(
        "--publish-pages",
        action="store_true",
        help="also copy chatgpt_voice artifacts to site/ for GitHub Pages",
    )
    return parser.parse_args(argv)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def fetch_payload() -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    delay_seconds = 1.0
    errors: list[str] = []

    for attempt in range(1, ATTEMPTS + 1):
        try:
            request = urllib.request.Request(SOURCE_URL, headers=headers)
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise RuntimeError(f"unexpected HTTP status {status}")
                raw = response.read()
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("source payload must be a JSON object")
            return payload
        except (
            OSError,
            RuntimeError,
            TimeoutError,
            ValueError,
            urllib.error.HTTPError,
            urllib.error.URLError,
        ) as exc:
            errors.append(f"attempt {attempt}: {exc}")
            if attempt == ATTEMPTS:
                break
            time.sleep(delay_seconds)
            delay_seconds *= 2

    raise SourceFetchError(
        "failed to fetch ChatGPT Voice data after retries: " + "; ".join(errors)
    )


def extract_prefixes(
    payload: dict[str, Any],
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    if not isinstance(payload, dict):
        raise ValueError("source payload must be a JSON object")

    prefixes = payload.get("prefixes")
    if not isinstance(prefixes, list):
        raise ValueError("missing prefixes list in source payload")

    ipv4_set: set[ipaddress.IPv4Network] = set()
    ipv6_set: set[ipaddress.IPv6Network] = set()

    for index, entry in enumerate(prefixes):
        if not isinstance(entry, dict):
            raise ValueError(f"prefix entry at index {index} must be an object")

        ipv4_raw = entry.get("ipv4Prefix")
        ipv6_raw = entry.get("ipv6Prefix")
        has_prefix = False

        if ipv4_raw is not None:
            if not isinstance(ipv4_raw, str) or not ipv4_raw.strip():
                raise ValueError(f"invalid ipv4Prefix value at index {index}: {ipv4_raw!r}")
            try:
                network = ipaddress.ip_network(ipv4_raw.strip(), strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"invalid ipv4Prefix CIDR at index {index}: {ipv4_raw!r}"
                ) from exc
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError(
                    f"ipv4Prefix at index {index} is not an IPv4 network: {ipv4_raw!r}"
                )
            ipv4_set.add(network)
            has_prefix = True

        if ipv6_raw is not None:
            if not isinstance(ipv6_raw, str) or not ipv6_raw.strip():
                raise ValueError(f"invalid ipv6Prefix value at index {index}: {ipv6_raw!r}")
            try:
                network = ipaddress.ip_network(ipv6_raw.strip(), strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"invalid ipv6Prefix CIDR at index {index}: {ipv6_raw!r}"
                ) from exc
            if not isinstance(network, ipaddress.IPv6Network):
                raise ValueError(
                    f"ipv6Prefix at index {index} is not an IPv6 network: {ipv6_raw!r}"
                )
            ipv6_set.add(network)
            has_prefix = True

        if not has_prefix:
            raise ValueError(
                f"prefix entry at index {index} has neither ipv4Prefix nor ipv6Prefix"
            )

    ipv4_sorted = sorted(ipv4_set)
    ipv6_sorted = sorted(ipv6_set)

    if not ipv4_sorted and not ipv6_sorted:
        raise ValueError("source prefix list is empty")

    return ipv4_sorted, ipv6_sorted


def render_list_bytes(
    ipv4_networks: list[ipaddress.IPv4Network],
    ipv6_networks: list[ipaddress.IPv6Network],
) -> bytes:
    lines = [f"IP-CIDR,{network}\n" for network in ipv4_networks]
    lines.extend(f"IP-CIDR6,{network}\n" for network in ipv6_networks)
    return "".join(lines).encode("utf-8")


def compute_sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def build_meta(
    payload: dict[str, Any],
    list_bytes: bytes,
    ipv4_count: int,
    ipv6_count: int,
) -> dict[str, Any]:
    creation_time = payload.get("creationTime")
    now = utc_now()
    meta: dict[str, Any] = {"source_url": SOURCE_URL}
    if isinstance(creation_time, str) and creation_time:
        meta["source_creation_time"] = creation_time
    meta.update(
        generated_at_utc=now,
        last_successful_fetch_at_utc=now,
        ipv4_count=ipv4_count,
        ipv6_count=ipv6_count,
        total_count=ipv4_count + ipv6_count,
        sha256=compute_sha256(list_bytes),
    )
    return meta


def render_meta_bytes(meta: dict[str, Any]) -> bytes:
    return (json.dumps(meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def validate_list_bytes(
    content: bytes, source_label: str
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    if not content:
        raise ValueError(f"{source_label} is empty")
    if content.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{source_label} must be UTF-8 without BOM")
    if b"\r" in content:
        raise ValueError(f"{source_label} must use LF line endings")
    if not content.endswith(b"\n"):
        raise ValueError(f"{source_label} must end with a trailing newline")

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{source_label} is not valid UTF-8") from exc

    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    if not lines:
        raise ValueError(f"{source_label} has no entries")

    ipv4_networks: list[ipaddress.IPv4Network] = []
    ipv6_networks: list[ipaddress.IPv6Network] = []
    seen_v4: set[ipaddress.IPv4Network] = set()
    seen_v6: set[ipaddress.IPv6Network] = set()
    prev_v4: ipaddress.IPv4Network | None = None
    prev_v6: ipaddress.IPv6Network | None = None

    for index, line in enumerate(lines, start=1):
        parts = line.split(",")
        if len(parts) != 2:
            raise ValueError(
                f"{source_label} line {index} must match IP-CIDR,<cidr> or IP-CIDR6,<cidr>: {line!r}"
            )
        rule_type, raw_cidr = parts
        if rule_type not in ("IP-CIDR", "IP-CIDR6"):
            raise ValueError(
                f"{source_label} line {index} has invalid rule type {rule_type!r}: {line!r}"
            )
        if not raw_cidr or raw_cidr != raw_cidr.strip():
            raise ValueError(
                f"{source_label} line {index} has invalid CIDR formatting: {line!r}"
            )

        try:
            network = ipaddress.ip_network(raw_cidr, strict=True)
        except ValueError as exc:
            raise ValueError(
                f"{source_label} line {index} has invalid CIDR {raw_cidr!r}: {exc}"
            ) from exc

        if str(network) != raw_cidr:
            raise ValueError(
                f"{source_label} line {index} CIDR is not canonical ({raw_cidr!r} != {str(network)!r})"
            )

        if rule_type == "IP-CIDR":
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError(
                    f"{source_label} line {index} uses IP-CIDR for non-IPv4 prefix {raw_cidr!r}"
                )
            if ipv6_networks:
                raise ValueError(
                    f"{source_label} line {index} has IPv4 prefix after IPv6 entries"
                )
            if network in seen_v4:
                raise ValueError(
                    f"{source_label} contains duplicate IPv4 prefix {network}"
                )
            if prev_v4 is not None and network <= prev_v4:
                raise ValueError(
                    f"{source_label} is not strictly sorted at line {index}"
                )
            seen_v4.add(network)
            ipv4_networks.append(network)
            prev_v4 = network
        else:
            if not isinstance(network, ipaddress.IPv6Network):
                raise ValueError(
                    f"{source_label} line {index} uses IP-CIDR6 for non-IPv6 prefix {raw_cidr!r}"
                )
            if network in seen_v6:
                raise ValueError(
                    f"{source_label} contains duplicate IPv6 prefix {network}"
                )
            if prev_v6 is not None and network <= prev_v6:
                raise ValueError(
                    f"{source_label} is not strictly sorted at line {index}"
                )
            seen_v6.add(network)
            ipv6_networks.append(network)
            prev_v6 = network

    return ipv4_networks, ipv6_networks


def validate_meta_bytes(
    meta_bytes: bytes,
    list_bytes: bytes,
    ipv4_count: int,
    ipv6_count: int,
    source_label: str,
) -> dict[str, Any]:
    try:
        meta = json.loads(meta_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{source_label} is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(meta, dict):
        raise ValueError(f"{source_label} must contain a JSON object")

    expected_sha256 = compute_sha256(list_bytes)
    if meta.get("sha256") != expected_sha256:
        raise ValueError(
            f"{source_label} sha256 mismatch: expected {expected_sha256}, got {meta.get('sha256')!r}"
        )

    expected_total = ipv4_count + ipv6_count
    for field, expected in (
        ("ipv4_count", ipv4_count),
        ("ipv6_count", ipv6_count),
        ("total_count", expected_total),
    ):
        actual = meta.get(field)
        if type(actual) is not int or actual != expected:
            raise ValueError(
                f"{source_label} {field} mismatch: expected {expected}, got {actual!r}"
            )

    return meta


def load_previous_count() -> int | None:
    if not META_PATH.exists():
        return None
    try:
        meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"failed to read previous meta file: {exc}") from exc

    if not isinstance(meta, dict):
        raise RuntimeError("previous chatgpt_voice.meta.json must be a JSON object")

    previous_count = meta.get("total_count")
    if previous_count is None:
        return None
    if type(previous_count) is not int or previous_count <= 0:
        raise RuntimeError("previous chatgpt_voice.meta.json has invalid total_count")
    return previous_count


def load_existing_meta() -> dict[str, Any] | None:
    if not META_PATH.exists():
        return None
    raw = META_PATH.read_bytes()
    try:
        meta = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(meta, dict):
        return None
    return meta


def snapshot_generated_at(meta: dict[str, Any]) -> str | None:
    if "source_status" in meta and "fallback_at_utc" not in meta:
        return None
    return meta.get("generated_at_utc")


def fallback_meta_from_existing_list(
    existing_meta: dict[str, Any] | None,
    list_bytes: bytes,
    ipv4_count: int,
    ipv6_count: int,
) -> dict[str, Any]:
    total_count = ipv4_count + ipv6_count
    sha256 = compute_sha256(list_bytes)
    source_creation_time: str | None = None
    generated_at: str | None = None
    last_successful_fetch: str | None = None

    if (
        existing_meta is not None
        and existing_meta.get("sha256") == sha256
        and existing_meta.get("ipv4_count") == ipv4_count
        and existing_meta.get("ipv6_count") == ipv6_count
        and existing_meta.get("total_count") == total_count
    ):
        existing_creation_time = existing_meta.get("source_creation_time")
        if isinstance(existing_creation_time, str) and existing_creation_time:
            source_creation_time = existing_creation_time
        generated_at = snapshot_generated_at(existing_meta)
        last_successful_fetch = existing_meta.get(
            "last_successful_fetch_at_utc", generated_at
        )

    meta: dict[str, Any] = {"source_url": SOURCE_URL}
    if source_creation_time is not None:
        meta["source_creation_time"] = source_creation_time
    meta.update(
        generated_at_utc=generated_at,
        last_successful_fetch_at_utc=last_successful_fetch,
        ipv4_count=ipv4_count,
        ipv6_count=ipv6_count,
        total_count=total_count,
        sha256=sha256,
        source_status="fallback_existing",
        source_error="fetch_failed_after_retries",
        fallback_at_utc=utc_now(),
    )
    return meta


def guard_large_change(new_count: int, force_large_change: bool) -> None:
    previous_count = load_previous_count()
    if previous_count is None:
        return
    if new_count * 2 < previous_count and not force_large_change:
        raise RuntimeError(
            "refusing to publish suspicious drop in prefix count: "
            f"previous={previous_count}, new={new_count}. "
            "Re-run with --force-large-change to override."
        )


def atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() == content:
        return

    temp_name: str | None = None
    try:
        with NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            delete=False,
            prefix=f".{path.name}.",
            suffix=".tmp",
        ) as temp_file:
            temp_file.write(content)
            temp_file.flush()
            os.fsync(temp_file.fileno())
            temp_name = temp_file.name
        os.replace(temp_name, path)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def generate_outputs(
    force_large_change: bool = False,
    publish_pages: bool = False,
) -> dict[str, Any]:
    previous_list_bytes = LIST_PATH.read_bytes() if LIST_PATH.exists() else None
    existing_meta = load_existing_meta()

    try:
        payload = fetch_payload()
    except SourceFetchError as exc:
        if previous_list_bytes is None:
            raise RuntimeError(
                "failed to fetch ChatGPT Voice data and no existing chatgpt_voice.list is available"
            ) from exc
        ipv4_networks, ipv6_networks = validate_list_bytes(
            previous_list_bytes, str(LIST_PATH)
        )
        list_bytes = previous_list_bytes
        meta = fallback_meta_from_existing_list(
            existing_meta, list_bytes, len(ipv4_networks), len(ipv6_networks)
        )
        print(f"WARNING: {exc}", file=sys.stderr)
        print(
            "WARNING: preserving existing validated chatgpt_voice.list",
            file=sys.stderr,
        )
    else:
        ipv4_networks, ipv6_networks = extract_prefixes(payload)
        list_bytes = render_list_bytes(ipv4_networks, ipv6_networks)
        validate_list_bytes(list_bytes, "generated chatgpt_voice.list")
        total_count = len(ipv4_networks) + len(ipv6_networks)
        guard_large_change(total_count, force_large_change)

        meta = build_meta(payload, list_bytes, len(ipv4_networks), len(ipv6_networks))
        if (
            previous_list_bytes == list_bytes
            and existing_meta is not None
            and existing_meta.get("sha256") == meta["sha256"]
            and existing_meta.get("ipv4_count") == meta["ipv4_count"]
            and existing_meta.get("ipv6_count") == meta["ipv6_count"]
            and existing_meta.get("total_count") == meta["total_count"]
        ):
            generated_at = snapshot_generated_at(existing_meta)
            if generated_at:
                meta["generated_at_utc"] = generated_at

    ipv4_validated, ipv6_validated = validate_list_bytes(
        list_bytes, "generated chatgpt_voice.list"
    )
    meta_bytes = render_meta_bytes(meta)
    validate_meta_bytes(
        meta_bytes,
        list_bytes,
        len(ipv4_validated),
        len(ipv6_validated),
        "generated chatgpt_voice.meta.json",
    )

    atomic_write(LIST_PATH, list_bytes)
    atomic_write(META_PATH, meta_bytes)

    if publish_pages:
        atomic_write(SITE_LIST_PATH, list_bytes)
        atomic_write(SITE_META_PATH, meta_bytes)
        atomic_write(SITE_NOJEKYLL_PATH, b"")

    return meta


def check_existing_list() -> tuple[int, int]:
    if not LIST_PATH.exists():
        raise FileNotFoundError(f"{LIST_PATH} does not exist")
    list_bytes = LIST_PATH.read_bytes()
    ipv4_networks, ipv6_networks = validate_list_bytes(list_bytes, str(LIST_PATH))
    if META_PATH.exists():
        validate_meta_bytes(
            META_PATH.read_bytes(),
            list_bytes,
            len(ipv4_networks),
            len(ipv6_networks),
            str(META_PATH),
        )
    return len(ipv4_networks), len(ipv6_networks)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.check:
        ipv4_count, ipv6_count = check_existing_list()
        total_count = ipv4_count + ipv6_count
        print(
            f"Validated {LIST_PATH.name}: {total_count} prefix entries "
            f"(IPv4={ipv4_count}, IPv6={ipv6_count})"
        )
        return 0

    meta = generate_outputs(
        force_large_change=args.force_large_change,
        publish_pages=args.publish_pages,
    )
    action = "Preserved existing" if meta.get("source_status") else "Generated"
    print(
        f"{action} chatgpt_voice.list with {meta['total_count']} prefix entries "
        f"(IPv4={meta['ipv4_count']}, IPv6={meta['ipv6_count']}); sha256={meta['sha256']}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
