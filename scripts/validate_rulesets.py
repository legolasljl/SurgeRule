#!/usr/bin/env python3
"""Deterministic matcher validation for Surge classical RULE-SET lists.

Validates syntax, compatibility subscriptions, shadowing, representative
positive/negative host cases, and README-documented combined ordering
(Apple-AI (including Siri and News) → Claude → WeChat → broad apple.com catch-all).
Does not claim on-device success.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEGACY_SIRI = "Apple-Siri.list"
DEPRECATED_SIRI = "Apple-Siri-Direct.list"
LIST_FILES = [
    ROOT / LEGACY_SIRI,
    ROOT / DEPRECATED_SIRI,
    ROOT / "Apple-AI.list",
    ROOT / "Apple-Maps-Overseas.list",
    ROOT / "Claude-AI.list",
    ROOT / "WeChat.list",
]

ALLOWED_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-WILDCARD",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "PROCESS-NAME",
    "USER-AGENT",
    "URL-REGEX",
}

RULE_RE = re.compile(
    r"^(?P<atype>DOMAIN|DOMAIN-SUFFIX|DOMAIN-WILDCARD|DOMAIN-KEYWORD|IP-CIDR6?|IP-ASN|PROCESS-NAME|USER-AGENT|URL-REGEX),"
    r"(?P<value>[^,]+?)(?:,(?P<opt>no-resolve))?$"
)

# Synthetic local catch-all used only in combined-order tests (not shipped in lists).
BROAD_APPLE_DIRECT = ("local-catchall", "DOMAIN-SUFFIX", "apple.com", None)


def parse_list(path: Path) -> list[tuple[str, str, str | None]]:
    rules: list[tuple[str, str, str | None]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Forbid embedded policies (third comma field that is not no-resolve / options-only).
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3 and parts[2] not in {"no-resolve"} and not parts[2].startswith(
            ("no-resolve", "extended-matching")
        ):
            if parts[2] not in {"no-resolve"}:
                raise AssertionError(
                    f"{path.name}:{lineno}: policy-like third field forbidden: {line!r}"
                )
        m = RULE_RE.match(line)
        if not m:
            raise AssertionError(f"{path.name}:{lineno}: invalid syntax: {line!r}")
        atype, value, opt = m.group("atype"), m.group("value"), m.group("opt")
        if atype not in ALLOWED_TYPES:
            raise AssertionError(f"{path.name}:{lineno}: unknown type {atype}")
        if atype.startswith("DOMAIN") and (value != value.lower() or " " in value):
            raise AssertionError(f"{path.name}:{lineno}: domain must be lower-case, no spaces")
        rules.append((atype, value, opt))
    return rules


def domain_matches(host: str, atype: str, value: str) -> bool:
    host = host.lower().rstrip(".")
    value = value.lower()
    if atype == "DOMAIN":
        return host == value
    if atype == "DOMAIN-SUFFIX":
        return host == value or host.endswith("." + value)
    if atype == "DOMAIN-WILDCARD":
        return fnmatchcase(host, value)
    if atype == "DOMAIN-KEYWORD":
        return value in host
    return False


def first_match(
    host: str, ordered: list[tuple[str, str, str, str | None]]
) -> tuple[str, str, str] | None:
    """ordered: (list_name, atype, value, opt)"""
    for list_name, atype, value, _opt in ordered:
        if atype.startswith("DOMAIN") and domain_matches(host, atype, value):
            return list_name, atype, value
    return None


def expand_lists(
    parsed: dict[str, list[tuple[str, str, str | None]]], names: list[str]
) -> list[tuple[str, str, str, str | None]]:
    ordered: list[tuple[str, str, str, str | None]] = []
    for fname in names:
        for atype, value, opt in parsed[fname]:
            ordered.append((fname, atype, value, opt))
    return ordered


def main() -> int:
    errors: list[str] = []
    parsed: dict[str, list[tuple[str, str, str | None]]] = {}

    for path in LIST_FILES:
        if not path.exists():
            errors.append(f"missing file: {path}")
            continue
        try:
            parsed[path.name] = parse_list(path)
        except AssertionError as exc:
            errors.append(str(exc))

    if errors:
        print("FAIL: parse")
        for e in errors:
            print(" -", e)
        return 1

    # Deprecated Apple-Siri-Direct.list must mirror Apple-Siri.list matchers
    if parsed[LEGACY_SIRI] != parsed[DEPRECATED_SIRI]:
        errors.append(
            f"{DEPRECATED_SIRI} matchers must equal {LEGACY_SIRI} "
            "(deprecated duplicate drift)"
        )

    # Point clients using the old Direct URL to the equivalent legacy subset.
    deprecated_text = (ROOT / DEPRECATED_SIRI).read_text(encoding="utf-8")
    if "DEPRECATED" not in deprecated_text:
        errors.append(f"{DEPRECATED_SIRI}: missing DEPRECATED header marker")
    if "Apple-Siri.list" not in deprecated_text:
        errors.append(f"{DEPRECATED_SIRI}: header should point to Apple-Siri.list")
    deprecated_lower = deprecated_text.lower()
    if "do not bind" not in deprecated_lower or "direct" not in deprecated_lower:
        errors.append(f"{DEPRECATED_SIRI}: header should warn not to bind to DIRECT")

    # No policy names / DIRECT / PROXY literals in matcher values beyond domains.
    for name, rules in parsed.items():
        for atype, value, _opt in rules:
            if value.upper() in {"DIRECT", "PROXY", "REJECT"} and atype == "DOMAIN":
                errors.append(f"{name}: suspicious policy-as-domain {value}")

    # Intra-list exact duplicates
    for name, rules in parsed.items():
        seen: dict[tuple[str, str], int] = {}
        for atype, value, _opt in rules:
            key = (atype, value)
            if key in seen:
                errors.append(f"{name}: duplicate {atype},{value}")
            seen[key] = 1

    # Old subscribers retain only the Siri, Search and News subset. The merged
    # list starts with those matchers so old two-list profiles keep their order.
    legacy = parsed[LEGACY_SIRI]
    if len(legacy) != 11 or parsed["Apple-AI.list"][:len(legacy)] != legacy:
        errors.append("Apple-AI.list must start with the 11 legacy Siri matchers in order")

    # Forbidden over-broad matchers in Apple lists
    forbidden_substrings = [
        ("Apple-AI.list", "DOMAIN-SUFFIX", "cloudflare.com"),  # bare CF — cp4 exact DOMAIN ok
        ("Apple-AI.list", "DOMAIN-SUFFIX", "ls.apple.com"),
        ("Apple-AI.list", "DOMAIN-KEYWORD", "siri"),
        ("Apple-AI.list", "DOMAIN-SUFFIX", "apps.mzstatic.com"),
        ("Apple-AI.list", "DOMAIN-SUFFIX", "mzstatic.com"),
        ("Apple-AI.list", "DOMAIN-SUFFIX", "apple.com"),  # whole Apple catch-all forbidden here
        (LEGACY_SIRI, "DOMAIN-KEYWORD", "siri"),
        (DEPRECATED_SIRI, "DOMAIN-KEYWORD", "siri"),
    ]
    for fname, atype, value in forbidden_substrings:
        if (atype, value) in {(a, v) for a, v, _ in parsed[fname]}:
            errors.append(f"forbidden matcher present: {fname} {atype},{value}")

    # Private Relay hosts stay out of the combined Apple list.
    private_relay_forbidden = {
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "mask-api.icloud.com",
        "mask.apple-dns.net",
        "mask-t.apple-dns.net",
        "mask-api.fe.apple-dns.net",
        "mask-api.fe2.apple-dns.net",
    }
    ai_values = parsed["Apple-AI.list"]
    for atype, value, _ in ai_values:
        if value in private_relay_forbidden:
            errors.append(f"Private Relay host should not be in Apple-AI.list: {atype},{value}")

    # Required restored community AI-relay aliases (independent recheck)
    ai_pairs = {(a, v) for a, v, _ in ai_values}
    for required in (
        ("DOMAIN-SUFFIX", "apple-relay.mask.apple-dns.net"),
        ("DOMAIN-SUFFIX", "apple-carry-relay.cloudflare.com"),
    ):
        if required not in ai_pairs:
            errors.append(f"Apple-AI.list missing restored matcher {required[0]},{required[1]}")

    # Claude preservation smoke: anthropic + muse still present
    claude_vals = {v for _a, v, _ in parsed["Claude-AI.list"]}
    for must in ("anthropic.com", "claude.ai", "muse.ai"):
        if must not in claude_vals and not any(must in v for v in claude_vals):
            errors.append(f"Claude-AI.list missing expected {must}")

    # WeChat snapshot: kelee core plus the broad client / ASN matchers.
    wechat_rules = parsed["WeChat.list"]
    if len(wechat_rules) != 44:
        errors.append(f"WeChat.list expected 44 matchers, got {len(wechat_rules)}")
    wechat_pairs = {(a, v) for a, v, _ in wechat_rules}
    for required in (
        ("DOMAIN", "btrace.qq.com"),
        ("DOMAIN", "apd-pcdnwxlogin.teg.tencent-cloud.net"),
        ("DOMAIN-SUFFIX", "wechat.com"),
        ("DOMAIN-SUFFIX", "weixin.com"),
        ("DOMAIN-SUFFIX", "tenpay.com"),
        ("DOMAIN-SUFFIX", "wxapp.tc.qq.com"),
        ("USER-AGENT", "MicroMessenger*"),
        ("USER-AGENT", "WeChat*"),
        ("PROCESS-NAME", "WeChat"),
    ):
        if required not in wechat_pairs:
            errors.append(f"WeChat.list missing kelee matcher {required[0]},{required[1]}")
    if ("IP-ASN", "132203", "no-resolve") not in {(a, v, o) for a, v, o in wechat_rules}:
        errors.append("WeChat.list missing IP-ASN,132203,no-resolve")
    for forbidden in (
        ("DOMAIN-SUFFIX", "qq.com"),
        ("DOMAIN-SUFFIX", "tencent.com"),
        ("DOMAIN-SUFFIX", "gtimg.com"),
        ("DOMAIN-SUFFIX", "apple.com"),
    ):
        if forbidden in wechat_pairs:
            errors.append(f"WeChat.list over-broad matcher {forbidden[0]},{forbidden[1]}")

    # Check actual RULE-SET entries, independent of wording in the migration guide.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in (LEGACY_SIRI, DEPRECATED_SIRI):
        if name not in readme:
            errors.append(f"README missing migration guidance for {name}")
    example = readme.partition("[Rule]")[2].partition("```")[0]
    example_rules = [s.strip() for s in example.splitlines() if s.strip() and not s.lstrip().startswith("#")]
    prefix = "RULE-SET,https://raw.githubusercontent.com/legolasljl/SurgeRule/main/"
    names = ["Apple-AI.list", "Claude-AI.list", "WeChat.list"]
    if len(example_rules) < 3 or any(
        not row.startswith(prefix + name + ",") for row, name in zip(example_rules, names)
    ):
        errors.append("README must put Apple-AI, Claude and WeChat before catch-alls")
    elif example_rules[0].endswith(",DIRECT") or not example_rules[2].endswith(",DIRECT"):
        errors.append("README should proxy Apple-AI and use DIRECT for WeChat")
    if re.search(r"^RULE-SET,.*?/Apple-Siri(?:-Direct)?[.]list,", readme, re.MULTILINE):
        errors.append("README example still requires a legacy Siri subscription")

    ordered = expand_lists(parsed, names)

    # Positive / negative cases: host -> expected winning list (or None)
    cases: list[tuple[str, str | None]] = [
        # Siri positives
        ("guzzoni.apple.com", "Apple-AI.list"),
        ("guzzoni-apple-com.v.aaplimg.com", "Apple-AI.list"),
        ("foo.guzzoni.apple.com", "Apple-AI.list"),
        ("api.smoot.apple.com", "Apple-AI.list"),
        ("seed.siri.apple.com", "Apple-AI.list"),
        ("api-siri-prod.apple.com", "Apple-AI.list"),
        ("dejavu.apple.com", "Apple-AI.list"),
        ("sequoia.apple.com", "Apple-AI.list"),
        # Apple News shares the Siri policy. The wildcard matches the full host.
        ("news-edge.apple.com", "Apple-AI.list"),
        ("news-events.apple.com", "Apple-AI.list"),
        ("news-client.apple.com", "Apple-AI.list"),
        ("news-client-search.apple.com", "Apple-AI.list"),
        ("news-assets.apple.com", "Apple-AI.list"),
        ("news-todayconfig-edge.apple.com", "Apple-AI.list"),
        ("news-sports-events.apple.com", "Apple-AI.list"),
        # AI / proxy positives
        ("apple-relay.cloudflare.com", "Apple-AI.list"),
        ("x.apple-relay.fastly-edge.com", "Apple-AI.list"),
        ("cp4.cloudflare.com", "Apple-AI.list"),
        ("apple-relay.apple.com", "Apple-AI.list"),
        ("apple-relay.mask.apple-dns.net", "Apple-AI.list"),
        ("staging.apple-carry-relay.cloudflare.com", "Apple-AI.list"),
        ("gspe1-ssl.ls.apple.com", "Apple-AI.list"),
        ("apple-relay.akamaized.net", "Apple-AI.list"),
        ("api.openai.com", "Apple-AI.list"),
        ("chatgpt.com", "Apple-AI.list"),
        ("cdn.oaistatic.com", "Apple-AI.list"),
        ("files.oaiusercontent.com", "Apple-AI.list"),
        # Claude positives
        ("api.anthropic.com", "Claude-AI.list"),
        ("muse.ai", "Claude-AI.list"),
        # WeChat positives (after the proxy sets)
        ("weixin.com", "WeChat.list"),
        ("pay.wechat.com", "WeChat.list"),
        ("btrace.qq.com", "WeChat.list"),
        ("wx.qq.com", "WeChat.list"),
        ("soup.v.qq.com", "WeChat.list"),
        # Negatives — must NOT be claimed by Apple or WeChat lists
        ("gspe19-cn-ssl.ls.apple.com", None),  # Maps-ish; not gspe1 exact / not Siri
        ("maps.apple.com", None),
        ("www.apple.com", None),
        ("apps.mzstatic.com", None),
        ("mask.icloud.com", None),
        ("mask-api.icloud.com", None),
        ("mask-h2.icloud.com", None),
        ("mask-t.apple-dns.net", None),
        ("mask-api.fe.apple-dns.net", None),
        ("mask.apple-dns.net", None),  # Private Relay DNS alias — not AI list
        ("gateway.icloud.com", None),
        ("www.cloudflare.com", None),
        ("something.cp4.cloudflare.com", None),  # DOMAIN exact only for cp4
        ("notsiri.example.com", None),
        ("news.apple.com", None),
        ("other-news-edge.apple.com", None),
        ("news-edge.apple.com.example.org", None),
        ("news-edge.example.org", None),
        ("apple.com", None),
        ("www.qq.com", None),  # no bare qq.com suffix in WeChat
        ("v.qq.com", None),  # soup.v.qq.com is exact DOMAIN only
    ]

    for host, expected in cases:
        hit = first_match(host, ordered)
        got = hit[0] if hit else None
        if expected is None:
            if got in {"Apple-AI.list", "WeChat.list"}:
                errors.append(f"negative case {host} unexpectedly matched {got} via {hit}")
        else:
            if got != expected:
                errors.append(f"case {host}: expected {expected}, got {got} ({hit})")

    # Compatibility subscriptions must continue to route Siri and News only.
    # With both URLs installed, the winning matcher must be identical.
    for alias in (LEGACY_SIRI, DEPRECATED_SIRI):
        subset = expand_lists(parsed, [alias])
        for host, _ in cases:
            old = first_match(host, subset + ordered)
            new = first_match(host, ordered)
            if (old and old[1:]) != (new and new[1:]):
                errors.append(f"{alias} changes the winning matcher for {host}")
        for host in ("guzzoni.apple.com", "api.smoot.apple.com", "news-edge.apple.com"):
            if not first_match(host, subset):
                errors.append(f"{alias} missing {host}")
        for host in ("apple-relay.apple.com", "api.openai.com", "mask.icloud.com"):
            if first_match(host, subset):
                errors.append(f"{alias} unexpectedly includes {host}")

    # Catch broad entries that would mask an exact host or suffix rule.
    for atype, value, _ in ai_values:
        if atype in {"DOMAIN", "DOMAIN-SUFFIX"}:
            for host in [value] + ([f"x.{value}"] if atype == "DOMAIN-SUFFIX" else []):
                if first_match(host, ordered) != ("Apple-AI.list", atype, value):
                    errors.append(f"Apple-AI.list matcher shadowed for {host}")

    combined_correct = ordered + [BROAD_APPLE_DIRECT]
    proxy_must_win = [
        "guzzoni.apple.com",
        "api.smoot.apple.com",
        "dejavu.apple.com",
        "news-edge.apple.com",
        "gspe1-ssl.ls.apple.com",
        "apple-relay.apple.com",
        "apple-relay.cloudflare.com",
        "apple-relay.mask.apple-dns.net",
        "staging.apple-carry-relay.cloudflare.com",
        "cp4.cloudflare.com",
    ]
    for host in proxy_must_win:
        hit = first_match(host, combined_correct)
        if not hit or hit[0] != "Apple-AI.list":
            errors.append(
                f"combined correct order: {host} should win Apple-AI.list, got {hit}"
            )

    # Generic apple.com host falls through to catch-all only after AI
    hit = first_match("maps.apple.com", combined_correct)
    if not hit or hit[0] != "local-catchall":
        errors.append(f"combined correct order: maps.apple.com should hit catch-all, got {hit}")

    for host in ("weixin.com", "pay.wechat.com", "btrace.qq.com"):
        hit = first_match(host, combined_correct)
        if not hit or hit[0] != "WeChat.list":
            errors.append(
                f"combined correct order: {host} should win WeChat.list, got {hit}"
            )
    hit = first_match("api.anthropic.com", combined_correct)
    if not hit or hit[0] != "Claude-AI.list":
        errors.append(
            f"combined correct order: api.anthropic.com should stay Claude-AI.list, got {hit}"
        )

    # Check all six process rules in the merged subscription.
    for proc in (
        "assistantd", "Siri", "SiriPreferenceExtension",
        "BlackPowderInferenceExtension", "generativeexperiencesd", "modelmanagerd",
    ):
        if ("PROCESS-NAME", proc) not in ai_pairs:
            errors.append(f"Apple-AI.list missing PROCESS-NAME,{proc}")

    # Mac-only Apple-Maps-Overseas.list precedes shared ordered chain + broad apple.com
    mac_combined = expand_lists(
        parsed,
        ["Apple-Maps-Overseas.list", *names],
    ) + [BROAD_APPLE_DIRECT]
    for host in (
        "gspe19-ssl.ls.apple.com",
        "gspe21-ssl.ls.apple.com",
        "gspe35-ssl.ls.apple.com",
        "gs-loc.apple.com",
        "maps.apple.com",
    ):
        hit = first_match(host, mac_combined)
        if not hit or hit[0] != "Apple-Maps-Overseas.list":
            errors.append(f"mac combined order: {host} should win Apple-Maps-Overseas.list, got {hit}")
    for host in ("guzzoni.apple.com", "guzzoni-apple-com.v.aaplimg.com", "news-edge.apple.com", "apple-relay.apple.com"):
        hit = first_match(host, mac_combined)
        if not hit or hit[0] != "Apple-AI.list":
            errors.append(f"mac combined order: {host} should win Apple-AI.list, got {hit}")
    hit = first_match("www.apple.com", mac_combined)
    if not hit or hit[0] != "local-catchall":
        errors.append(f"mac combined order: www.apple.com should hit catch-all, got {hit}")

    # An Apple catch-all placed first must reproduce the ordering regression.
    wrong = [BROAD_APPLE_DIRECT] + ordered
    shadowed = ("guzzoni.apple.com", "news-edge.apple.com", "gspe1-ssl.ls.apple.com", "apple-relay.apple.com")
    for host in shadowed:
        hit = first_match(host, wrong)
        if not hit or hit[0] != "local-catchall":
            errors.append(f"wrong-order fixture expected catch-all for {host}, got {hit}")

    if errors:
        uniq = list(dict.fromkeys(errors))
        print(f"FAIL ({len(uniq)} issues)")
        for e in uniq:
            print(" -", e)
        return 1

    print("PASS")
    for name, rules in parsed.items():
        by = defaultdict(int)
        for a, _v, _o in rules:
            by[a] += 1
        print(f"  {name}: {len(rules)} rules {dict(by)}")
    print(f"  cases checked: {len(cases)}")
    print(
        "  combined-order: Apple-AI→Claude→WeChat→DOMAIN-SUFFIX,apple.com "
        f"proxy-wins={len(proxy_must_win)} wrong-order cases={len(shadowed)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
