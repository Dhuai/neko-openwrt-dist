#!/usr/bin/env python3
"""Neko Curated Rule Collector, Cleaner, Canonicalizer, Compiler & Circuit-Breaker.

Pipeline:
  1. Collects all 51 upstream sing-box .srs rule sets (matching backend/service_routing.go)
     plus MIT-licensed DNS adblock sources (v2fly category-ads-all + StevenBlack/hosts).
  2. Decompiles each .srs via official `sing-box rule-set decompile` into JSON.
  3. Cleans & canonicalizes under Neko standards:
       - Lowercase normalization, invalid/malformed entry removal
       - Deduplication across domain / domain_suffix / domain_keyword / domain_regex / ip_cidr
       - Subdomain redundancy folding (drops sub.example.com when example.com is in domain_suffix)
       - Applies rules/overrides.json (custom additions & conflict removals)
       - Deterministic Neko canonical sorting (reverse-domain hierarchy + normalized CIDR order)
  4. Recompiles into pure Neko binary .srs via `sing-box rule-set compile` and validates
     SRS magic (v1-v3) + zlib payload decompression.
  5. Builds curated MIT-only DNS domain filter lists (`dns/neko-adblock.txt` in Neko
     AdBlock canonical format & `dns/neko-adblock.srs`) with false-positive allowlist shield.
  6. Enforces an anomaly circuit breaker against `--prev-manifest` (aborts if any rule fails
     or drops more than `--max-drop-ratio`, default 35%).

Usage:
  python3 tools/sync_upstream_rules.py --out dist/rules --tier full --dry-run
  python3 tools/sync_upstream_rules.py --out dist/rules --tier full --sing-box /path/to/sing-box --overrides rules/overrides.json
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SRS_MAGIC_PREFIX = b"SRS"
SRS_SUPPORTED_VERSIONS = (1, 2, 3)

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
HOSTS_LINE_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([^\s#]+)")

# Complete 51-rule inventory matched 1:1 with backend/service_routing.go
UPSTREAM_RULES: list[tuple[str, str, str]] = [
    # --- Lite tier (128MB+ RAM — core CN/Global split) ---
    ("geosite-cn", "lite", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"),
    ("geoip-cn", "lite", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"),
    ("geosite-geolocation-!cn", "lite", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs"),
    # --- Standard tier (256MB+ RAM — popular AI, Dev, Media, Social) ---
    ("geosite-openai", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"),
    ("geosite-anthropic", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-anthropic.srs"),
    ("geosite-google-gemini", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google-gemini.srs"),
    ("geosite-google", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google.srs"),
    ("geosite-github", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-github.srs"),
    ("geosite-microsoft", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-microsoft.srs"),
    ("geosite-apple", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple.srs"),
    ("geosite-youtube", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs"),
    ("geosite-telegram", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-telegram.srs"),
    ("geosite-netflix", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs"),
    ("geosite-tiktok", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-tiktok.srs"),
    ("geosite-bilibili", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-bilibili.srs"),
    ("geosite-discord", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-discord.srs"),
    ("geosite-twitter", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-twitter.srs"),
    ("geosite-spotify", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-spotify.srs"),
    ("geosite-steam", "standard", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-steam.srs"),
    # --- Full tier (512MB+ RAM — complete service catalog & ad-blocking) ---
    ("geosite-category-ads-all", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"),
    ("geosite-xai", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-xai.srs"),
    ("geosite-perplexity", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-perplexity.srs"),
    ("geosite-huggingface", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-huggingface.srs"),
    ("geosite-github-copilot", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-github-copilot.srs"),
    ("geosite-cloudflare", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cloudflare.srs"),
    ("geosite-speedtest", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-speedtest.srs"),
    ("geosite-bahamut", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-bahamut.srs"),
    ("geosite-blizzard", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-blizzard.srs"),
    ("geosite-disney", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-disney.srs"),
    ("geosite-docker", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-docker.srs"),
    ("geosite-dropbox", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-dropbox.srs"),
    ("geosite-ea", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ea.srs"),
    ("geosite-epicgames", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-epicgames.srs"),
    ("geosite-facebook", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-facebook.srs"),
    ("geosite-hbo", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-hbo.srs"),
    ("geosite-homebrew", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-homebrew.srs"),
    ("geosite-hulu", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-hulu.srs"),
    ("geosite-instagram", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-instagram.srs"),
    ("geosite-line", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-line.srs"),
    ("geosite-mega", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-mega.srs"),
    ("geosite-nintendo", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-nintendo.srs"),
    ("geosite-onedrive", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-onedrive.srs"),
    ("geosite-playstation", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-playstation.srs"),
    ("geosite-primevideo", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-primevideo.srs"),
    ("geosite-reddit", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-reddit.srs"),
    ("geosite-riot", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-riot.srs"),
    ("geosite-twitch", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-twitch.srs"),
    ("geosite-ubisoft", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ubisoft.srs"),
    ("geosite-whatsapp", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-whatsapp.srs"),
    ("geosite-wikimedia", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-wikimedia.srs"),
    ("geosite-xbox", "full", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-xbox.srs"),
]

# MIT-licensed DNS adblock upstream source (combined with MIT v2fly geosite-category-ads-all)
ADBLOCK_HOSTS_SOURCES = [
    ("stevenblack-hosts", "MIT", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
]

TIER_ORDER = {"lite": 1, "standard": 2, "full": 3}


def is_valid_domain(value: str) -> bool:
    d = value.strip().lower().strip(".")
    if not d or len(d) > 253 or "." not in d:
        return False
    labels = d.split(".")
    if labels[-1].isdigit():
        return False
    return all(DOMAIN_LABEL_RE.match(lbl) is not None for lbl in labels)


def normalize_domain(value: str) -> str:
    return value.strip().lower().strip(".")


def reverse_domain_key(domain: str) -> tuple[str, ...]:
    """Sort domains hierarchically by TLD -> parent -> child (Neko canonical order)."""
    return tuple(reversed(domain.split(".")))


def fold_subdomains(suffixes: set[str], exact_domains: set[str] | None = None) -> tuple[set[str], set[str], int]:
    """Remove redundant child domains/suffixes already covered by a parent suffix."""
    kept_suffixes: set[str] = set()
    folded = 0
    # Process shortest label counts first so parents are registered before children
    for d in sorted(suffixes, key=lambda s: (s.count("."), s)):
        parts = d.split(".")
        covered = False
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in kept_suffixes:
                covered = True
                break
        if covered:
            folded += 1
        else:
            kept_suffixes.add(d)

    kept_exact: set[str] = set()
    if exact_domains is not None:
        for d in exact_domains:
            parts = d.split(".")
            covered = d in kept_suffixes
            if not covered:
                for i in range(1, len(parts) - 1):
                    if ".".join(parts[i:]) in kept_suffixes:
                        covered = True
                        break
            if covered:
                folded += 1
            else:
                kept_exact.add(d)

    return kept_suffixes, kept_exact, folded


def is_covered_by_allowlist(domain: str, allowlist: set[str]) -> bool:
    parts = domain.split(".")
    for i in range(0, len(parts) - 1):
        if ".".join(parts[i:]) in allowlist:
            return True
    return False


def validate_srs_bytes(data: bytes) -> tuple[bool, str]:
    if len(data) < 8:
        return False, "file too small"
    if not data.startswith(SRS_MAGIC_PREFIX) or data[3] not in SRS_SUPPORTED_VERSIONS:
        return False, f"unexpected header {data[:4]!r} (expected SRS v1-v3)"
    ver = data[3]
    try:
        plain = zlib.decompress(data[4:])
    except zlib.error as exc:
        return False, f"zlib decompress failed: {exc}"
    if len(plain) == 0:
        return False, "empty SRS payload"
    return True, f"ok (SRSv{ver}, {len(data)} B compressed, {len(plain)} B payload)"


def fetch_url(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Neko-RuleSync/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}")
        return resp.read()


def as_str_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [x for x in val if isinstance(x, str)]
    return []


def clean_rule_set_json(
    doc: dict[str, Any],
    override: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    """Clean, deduplicate, fold subdomains, apply overrides, and sort in Neko canonical order."""
    rules = doc.get("rules")
    if not isinstance(rules, list):
        raise ValueError("invalid rule-set JSON: missing rules list")

    # Separate simple mergeable rules from complex/logical rules so nothing semantic is broken
    simple_keys = {"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"}
    domains: set[str] = set()
    suffixes: set[str] = set()
    keywords: set[str] = set()
    regexes: set[str] = set()
    cidrs_v4: list[ipaddress.IPv4Network] = []
    cidrs_v6: list[ipaddress.IPv6Network] = []
    passthrough_rules: list[dict[str, Any]] = []

    raw_count = 0
    invalid_dropped = 0

    for r in rules:
        if not isinstance(r, dict):
            continue
        if set(r.keys()).issubset(simple_keys):
            for d in as_str_list(r.get("domain")):
                raw_count += 1
                nd = normalize_domain(d)
                if is_valid_domain(nd):
                    domains.add(nd)
                else:
                    invalid_dropped += 1
            for d in as_str_list(r.get("domain_suffix")):
                raw_count += 1
                nd = normalize_domain(d)
                if is_valid_domain(nd):
                    suffixes.add(nd)
                else:
                    invalid_dropped += 1
            for kw in as_str_list(r.get("domain_keyword")):
                raw_count += 1
                nk = kw.strip().lower()
                if nk:
                    keywords.add(nk)
                else:
                    invalid_dropped += 1
            for rx in as_str_list(r.get("domain_regex")):
                raw_count += 1
                nr = rx.strip()
                if nr:
                    regexes.add(nr)
                else:
                    invalid_dropped += 1
            for cidr in as_str_list(r.get("ip_cidr")):
                raw_count += 1
                try:
                    net = ipaddress.ip_network(cidr.strip(), strict=False)
                    if isinstance(net, ipaddress.IPv4Network):
                        cidrs_v4.append(net)
                    else:
                        cidrs_v6.append(net)
                except ValueError:
                    invalid_dropped += 1
        else:
            passthrough_rules.append(r)

    if override:
        for d in as_str_list(override.get("add_domain")):
            nd = normalize_domain(d)
            if is_valid_domain(nd):
                domains.add(nd)
        for d in as_str_list(override.get("add_domain_suffix")):
            nd = normalize_domain(d)
            if is_valid_domain(nd):
                suffixes.add(nd)
        for d in as_str_list(override.get("remove_domain")):
            domains.discard(normalize_domain(d))
        for d in as_str_list(override.get("remove_domain_suffix")):
            suffixes.discard(normalize_domain(d))

    suffixes, domains, folded = fold_subdomains(suffixes, domains)

    collapsed_v4 = [str(n) for n in ipaddress.collapse_addresses(cidrs_v4)] if cidrs_v4 else []
    collapsed_v6 = [str(n) for n in ipaddress.collapse_addresses(cidrs_v6)] if cidrs_v6 else []
    merged_cidrs = collapsed_v4 + collapsed_v6

    merged_rule: dict[str, Any] = {}
    if domains:
        merged_rule["domain"] = sorted(domains, key=reverse_domain_key)
    if suffixes:
        merged_rule["domain_suffix"] = sorted(suffixes, key=reverse_domain_key)
    if keywords:
        merged_rule["domain_keyword"] = sorted(keywords)
    if regexes:
        merged_rule["domain_regex"] = sorted(regexes)
    if merged_cidrs:
        merged_rule["ip_cidr"] = merged_cidrs

    out_rules: list[dict[str, Any]] = []
    if merged_rule:
        out_rules.append(merged_rule)
    out_rules.extend(passthrough_rules)

    cleaned_count = len(domains) + len(suffixes) + len(keywords) + len(regexes) + len(merged_cidrs) + len(passthrough_rules)
    if cleaned_count == 0:
        raise ValueError("cleaned rule-set has 0 entries")

    cleaned_doc = {
        "version": doc.get("version", 3),
        "rules": out_rules,
    }
    stats = {
        "rawEntries": raw_count,
        "cleanedEntries": cleaned_count,
        "foldedRedundant": folded,
        "invalidDropped": invalid_dropped,
    }
    return cleaned_doc, stats


def decompile_clean_compile(
    sing_box_bin: str,
    raw_srs: bytes,
    override: dict[str, Any] | None,
) -> tuple[bytes, dict[str, Any], dict[str, int]]:
    with tempfile.TemporaryDirectory(prefix="neko-srs-") as td:
        raw_path = Path(td) / "raw.srs"
        raw_json_path = Path(td) / "raw.json"
        clean_json_path = Path(td) / "clean.json"
        out_srs_path = Path(td) / "out.srs"

        raw_path.write_bytes(raw_srs)
        subprocess.run(
            [sing_box_bin, "rule-set", "decompile", str(raw_path), "-o", str(raw_json_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        raw_doc = json.loads(raw_json_path.read_text(encoding="utf-8"))
        clean_doc, stats = clean_rule_set_json(raw_doc, override)
        clean_json_path.write_text(json.dumps(clean_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        subprocess.run(
            [sing_box_bin, "rule-set", "compile", str(clean_json_path), "-o", str(out_srs_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        compiled = out_srs_path.read_bytes()
        ok, msg = validate_srs_bytes(compiled)
        if not ok:
            raise ValueError(f"recompiled SRS validation failed: {msg}")
        return compiled, clean_doc, stats


def build_curated_adblock(
    out_dir: Path,
    sing_box_bin: str,
    ads_clean_doc: dict[str, Any] | None,
    overrides: dict[str, Any],
    generated_at: str,
) -> dict[str, Any]:
    """Build MIT-only Neko curated DNS adblock filter (txt + srs)."""
    raw_domains: set[str] = set()
    sources_used: list[str] = []

    if ads_clean_doc:
        sources_used.append("v2fly-category-ads-all (MIT)")
        for r in ads_clean_doc.get("rules", []):
            if not isinstance(r, dict):
                continue
            for key in ("domain", "domain_suffix"):
                for d in as_str_list(r.get(key)):
                    nd = normalize_domain(d)
                    if is_valid_domain(nd):
                        raw_domains.add(nd)

    for src_name, src_license, url in ADBLOCK_HOSTS_SOURCES:
        data = fetch_url(url)
        sources_used.append(f"{src_name} ({src_license})")
        for line in data.decode("utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = HOSTS_LINE_RE.match(line)
            if not m:
                continue
            host = normalize_domain(m.group(1))
            if host in ("localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"):
                continue
            if is_valid_domain(host):
                raw_domains.add(host)

    for d in as_str_list(overrides.get("adblock_additions")):
        nd = normalize_domain(d)
        if is_valid_domain(nd):
            raw_domains.add(nd)

    allowlist = {
        normalize_domain(d)
        for d in as_str_list(overrides.get("adblock_allowlist"))
        if is_valid_domain(d)
    }

    protected_removed = 0
    filtered: set[str] = set()
    for d in raw_domains:
        if is_covered_by_allowlist(d, allowlist):
            protected_removed += 1
        else:
            filtered.add(d)

    folded_domains, _, folded_count = fold_subdomains(filtered)
    ordered = sorted(folded_domains, key=reverse_domain_key)
    if len(ordered) < 5000:
        raise ValueError(f"curated adblock list unexpectedly small: {len(ordered)} domains")

    dns_dir = out_dir / "dns"
    dns_dir.mkdir(parents=True, exist_ok=True)

    header = [
        "! Title: Neko Curated DNS Adblock & Tracker Filter",
        "! Homepage: https://github.com/Dhuai/neko-openwrt-dist",
        f"! Updated: {generated_at}",
        f"! Entries: {len(ordered)} (folded {folded_count} redundant subdomains, shielded {protected_removed} allowlisted domains)",
        "! Format: Neko Canonical Reverse-Domain Sorted AdBlock List",
        "! License: MIT-compatible curated dataset",
        "!",
    ]
    txt_body = "\n".join(header + [f"||{d}^" for d in ordered]) + "\n"
    txt_path = dns_dir / "neko-adblock.txt"
    txt_bytes = txt_body.encode("utf-8")
    txt_path.write_bytes(txt_bytes)
    txt_sha = hashlib.sha256(txt_bytes).hexdigest()

    srs_info: dict[str, Any] = {}
    if sing_box_bin:
        with tempfile.TemporaryDirectory(prefix="neko-adblock-") as td:
            jpath = Path(td) / "neko-adblock.json"
            spath = dns_dir / "neko-adblock.srs"
            doc = {"version": 3, "rules": [{"domain_suffix": ordered}]}
            jpath.write_text(json.dumps(doc, ensure_ascii=False) + "\n", encoding="utf-8")
            subprocess.run(
                [sing_box_bin, "rule-set", "compile", str(jpath), "-o", str(spath)],
                check=True,
                capture_output=True,
                text=True,
            )
            srs_bytes = spath.read_bytes()
            ok, msg = validate_srs_bytes(srs_bytes)
            if not ok:
                raise ValueError(f"compiled neko-adblock.srs invalid: {msg}")
            srs_info = {
                "srsFile": "dns/neko-adblock.srs",
                "srsSize": len(srs_bytes),
                "srsSha256": hashlib.sha256(srs_bytes).hexdigest(),
            }

    print(
        f"OK   {'neko-adblock':28s} {len(ordered):8,d} domains  "
        f"(folded {folded_count:,d}, shielded {protected_removed:,d})  {txt_sha[:12]}"
    )
    return {
        "tag": "neko-adblock",
        "file": "dns/neko-adblock.txt",
        "entries": len(ordered),
        "foldedRedundant": folded_count,
        "allowlistShielded": protected_removed,
        "size": len(txt_bytes),
        "sha256": txt_sha,
        "sources": sources_used,
        **srs_info,
    }


def load_prev_counts(prev_manifest_path: str) -> dict[str, int]:
    if not prev_manifest_path or not os.path.isfile(prev_manifest_path):
        return {}
    try:
        data = json.loads(Path(prev_manifest_path).read_text(encoding="utf-8"))
    except Exception:
        return {}
    counts: dict[str, int] = {}
    for item in data.get("rules", []):
        if isinstance(item, dict) and item.get("tag"):
            c = item.get("cleanedEntries") or item.get("size") or 0
            if isinstance(c, int) and c > 0:
                counts[item["tag"]] = c
    ad = data.get("dnsFilter")
    if isinstance(ad, dict) and isinstance(ad.get("entries"), int) and ad["entries"] > 0:
        counts["neko-adblock"] = ad["entries"]
    return counts


def main() -> int:
    ap = argparse.ArgumentParser(description="Collect, clean, canonicalize, and compile Neko rule sets")
    ap.add_argument("--out", required=True, help="Output directory for srs/, dns/, and rules-manifest.json")
    ap.add_argument("--tier", choices=["lite", "standard", "full"], default="full")
    ap.add_argument("--sing-box", default="", help="Path to official sing-box binary for decompile/clean/recompile")
    ap.add_argument("--overrides", default="", help="Path to rules/overrides.json")
    ap.add_argument("--prev-manifest", default="", help="Previous rules-manifest.json for anomaly circuit-breaker")
    ap.add_argument("--max-drop-ratio", type=float, default=0.35, help="Circuit-breaker max drop ratio (default 0.35)")
    ap.add_argument("--allow-drop", action="store_true", help="Bypass circuit-breaker drop check for intentional trims")
    ap.add_argument("--skip-adblock", action="store_true", help="Skip DNS adblock list generation")
    ap.add_argument("--dry-run", action="store_true", help="Print selected rule inventory without network fetch")
    args = ap.parse_args()

    max_rank = TIER_ORDER[args.tier]
    selected = [r for r in UPSTREAM_RULES if TIER_ORDER[r[1]] <= max_rank]
    if args.dry_run:
        print(
            json.dumps(
                {
                    "tier": args.tier,
                    "count": len(selected),
                    "tags": [r[0] for r in selected],
                    "adblockSources": [s[0] for s in ADBLOCK_HOSTS_SOURCES],
                },
                indent=2,
            )
        )
        return 0

    overrides: dict[str, Any] = {}
    if args.overrides and os.path.isfile(args.overrides):
        overrides = json.loads(Path(args.overrides).read_text(encoding="utf-8"))
    service_overrides: dict[str, Any] = overrides.get("service_overrides", {}) if isinstance(overrides, dict) else {}

    out_dir = Path(args.out)
    srs_dir = out_dir / "srs"
    srs_dir.mkdir(parents=True, exist_ok=True)

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prev_counts = load_prev_counts(args.prev_manifest)

    entries: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    circuit_breaks: list[str] = []
    ads_clean_doc: dict[str, Any] | None = None

    for tag, tier, url in selected:
        try:
            raw_data = fetch_url(url)
            ok, msg = validate_srs_bytes(raw_data)
            if not ok:
                raise ValueError(msg)

            stats: dict[str, int] = {}
            final_data = raw_data
            if args.sing_box:
                final_data, clean_doc, stats = decompile_clean_compile(
                    args.sing_box,
                    raw_data,
                    service_overrides.get(tag),
                )
                if tag == "geosite-category-ads-all":
                    ads_clean_doc = clean_doc

            dest = srs_dir / f"{tag}.srs"
            tmp = srs_dir / f"{tag}.srs.tmp"
            tmp.write_bytes(final_data)
            os.replace(tmp, dest)

            sha = hashlib.sha256(final_data).hexdigest()
            metric = stats.get("cleanedEntries", len(final_data))
            if not args.allow_drop and tag in prev_counts and prev_counts[tag] > 20:
                prev_val = prev_counts[tag]
                drop_ratio = (prev_val - metric) / prev_val
                if drop_ratio > args.max_drop_ratio:
                    circuit_breaks.append(
                        f"{tag}: dropped {drop_ratio:.1%} ({prev_val} -> {metric})"
                    )

            entry: dict[str, Any] = {
                "tag": tag,
                "tier": tier,
                "file": f"srs/{tag}.srs",
                "size": len(final_data),
                "sha256": sha,
                "cleaned": bool(args.sing_box),
                **stats,
            }
            entries.append(entry)
            extra = f"({stats['cleanedEntries']:,d} entries, -{stats['foldedRedundant']} folded)" if stats else ""
            print(f"OK   {tag:28s} {len(final_data):8,d} B  {sha[:12]}  {extra}")
        except Exception as exc:
            failed.append({"tag": tag, "error": str(exc)})
            print(f"FAIL {tag:28s} {exc}", file=sys.stderr)

    dns_filter_meta: dict[str, Any] | None = None
    if not args.skip_adblock and args.tier == "full":
        try:
            dns_filter_meta = build_curated_adblock(
                out_dir, args.sing_box, ads_clean_doc, overrides, generated_at
            )
            if not args.allow_drop and "neko-adblock" in prev_counts:
                prev_val = prev_counts["neko-adblock"]
                cur_val = dns_filter_meta["entries"]
                drop_ratio = (prev_val - cur_val) / prev_val
                if drop_ratio > args.max_drop_ratio:
                    circuit_breaks.append(
                        f"neko-adblock: dropped {drop_ratio:.1%} ({prev_val} -> {cur_val})"
                    )
        except Exception as exc:
            failed.append({"tag": "neko-adblock", "error": str(exc)})
            print(f"FAIL {'neko-adblock':28s} {exc}", file=sys.stderr)

    manifest: dict[str, Any] = {
        "schema": "neko-srs-manifest-v2",
        "generatedAt": generated_at,
        "tier": args.tier,
        "cleaned": bool(args.sing_box),
        "count": len(entries),
        "failed": failed,
        "circuitBreaks": circuit_breaks,
        "rules": entries,
    }
    if dns_filter_meta:
        manifest["dnsFilter"] = dns_filter_meta

    manifest_path = out_dir / "rules-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(
        f"\nManifest written: {manifest_path} "
        f"({len(entries)} ok, {len(failed)} failed, {len(circuit_breaks)} circuit-breaks)"
    )
    if circuit_breaks:
        for cb in circuit_breaks:
            print(f"CIRCUIT-BREAKER: {cb}", file=sys.stderr)
    return 1 if (failed or circuit_breaks) else 0


if __name__ == "__main__":
    raise SystemExit(main())
