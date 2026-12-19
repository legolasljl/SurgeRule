# SurgeRule

Use [Apple-AI.list](Apple-AI.list) for **Siri, Search, Apple News, Apple Intelligence, Private Cloud Compute (PCC) and ChatGPT**. One subscription applies the same policy to all six services. The optional [Maps override](Apple-Maps-Overseas.list) stays separate so you can use it on Mac without changing iOS Maps.

## Rule order

Surge processes rules from top to bottom. **Earlier rules win.** Place Apple-AI before general Apple, China and GEOIP rules. Keep Claude and WeChat in the order shown if you use them. Substitute your existing policy names for the placeholders.

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/legolasljl/SurgeRule/main/Apple-AI.list,<APPLE_POLICY>
RULE-SET,https://raw.githubusercontent.com/legolasljl/SurgeRule/main/Claude-AI.list,<POLICY>
RULE-SET,https://raw.githubusercontent.com/legolasljl/SurgeRule/main/WeChat.list,DIRECT
# General Apple, regional, LAN and FINAL rules follow here.
```

The files contain only matchers and comments. Set the policy in your Surge profile or compatible classical rule provider. Apple News needs [DOMAIN-WILDCARD support](https://manual.nssurge.com/rules/domain.html). Each client caches [external rule sets](https://manual.nssurge.com/rules/ruleset.html) locally.

## Migrate existing subscriptions

| Current subscription | What to do |
| --- | --- |
| Apple-AI.list only | Keep the URL and refresh it. Siri, Search and News now use its policy too. |
| Apple-Siri.list and Apple-AI.list | Refresh Apple-AI on each device first. Check that the two policies agree, keep the combined rule at the earlier position and remove the redundant Siri line. |
| [Apple-Siri.list](Apple-Siri.list) or [Apple-Siri-Direct.list](Apple-Siri-Direct.list) only | Both URLs still provide the original 11 Siri, Search and News matchers. Keep either for that scope. For all 26 matchers, switch to Apple-AI and select your verified proxy policy. |

If your Mac and iPhone [include the same rules file](https://manual.nssurge.com/profile/format.html), edit it once. Back it up first. An older cached Apple-AI file has only 15 matchers. Keep the Siri line until the combined list is available on each client. If the two policies were different, choose which exit you want before removing the older rule.

### Verify the migration

After refreshing the rules, check these destinations in Surge. On Mac you can also use [`surge-cli rule explain`](https://manual.nssurge.com/tools/cli.html) with a hostname.

| Test | Expected match |
| --- | --- |
| `guzzoni.apple.com`, `news-edge.apple.com`, `apple-relay.cloudflare.com`, `api.openai.com` | Apple-AI.list with the same policy |
| `gspe1-ssl.ls.apple.com` | Apple-Maps-Overseas.list when enabled first on Mac, otherwise Apple-AI.list |
| `mask.icloud.com`, `news.apple.com`, `www.apple.com` | Continue to the other rules in your profile |

The combined subscription also contains the macOS process rules for `assistantd`, `Siri`, `SiriPreferenceExtension`, `BlackPowderInferenceExtension`, `generativeexperiencesd` and `modelmanagerd`. Test process rules separately from hostname rules.

Run `python3 scripts/validate_rulesets.py` to check matcher syntax, both legacy URLs, routing order, and positive and negative test cases.

## Apple-AI.list

### Siri, Search and Apple News

| Matcher | Documented / claimed purpose | Routing note |
| --- | --- | --- |
| `DOMAIN-SUFFIX,guzzoni.apple.com` | Siri & dictation ([Apple 101555](https://support.apple.com/en-us/101555)) | Use the same verified exit as PCC. |
| `DOMAIN-SUFFIX,smoot.apple.com` | Search incl. Siri/Spotlight/… ([Apple 101555](https://support.apple.com/en-us/101555)) | Includes Spotlight and other search features. |
| `DOMAIN-SUFFIX,siri.apple.com` | [Netify: Apple Siri](https://www.netify.ai/resources/hostnames/siri.apple.com); also [Aegis Apple.list](https://raw.githubusercontent.com/Thoseyearsbrian/Aegis/main/rules/Apple.list) | **Uncertain** — not in 101555 AI/Siri table; purpose label ≠ required egress region. |
| `DOMAIN,api-siri-prod.apple.com` | Prior list / Siri API host | **Uncertain** — not in 101555 table. |
| `DOMAIN,dejavu.apple.com` | [Netify: Apple Siri](https://www.netify.ai/resources/hostnames/dejavu.apple.com) | **Uncertain** — not in 101555 table. |
| `DOMAIN,sequoia.apple.com` | [Netify: Siri](https://www.netify.ai/resources/hostnames/sequoia.apple.com); [Aegis: 翻译服务接口](https://raw.githubusercontent.com/Thoseyearsbrian/Aegis/main/rules/Apple.list) | **Uncertain** — conflicting labels; exact DOMAIN only. |
| `DOMAIN-WILDCARD,news-*.apple.com` | Apple News hosts such as `news-edge.apple.com`, `news-client-search.apple.com` and `news-assets.apple.com` | Matches hosts starting with `news-` and ending in `.apple.com`. Surge allows `*` to span dots. The bare `news.apple.com` stays outside this rule. |

### Apple Intelligence, PCC and ChatGPT

| Matcher | Documented / claimed purpose | Routing note |
| --- | --- | --- |
| `DOMAIN-SUFFIX,apple-relay.cloudflare.com` | Private Cloud Compute ([Apple 101555](https://support.apple.com/en-us/101555)) | PCC shares the Siri policy. iCloud Private Relay uses separate hosts. |
| `DOMAIN-SUFFIX,apple-relay.fastly-edge.com` | PCC ([Apple 101555](https://support.apple.com/en-us/101555)) | Same. |
| `DOMAIN,cp4.cloudflare.com` | PCC ([Apple 101555](https://support.apple.com/en-us/101555)) | Exact `DOMAIN` — avoid `DOMAIN-SUFFIX,cloudflare.com`. |
| `DOMAIN-SUFFIX,apple-relay.apple.com` | Apple Intelligence Extensions ([Apple 101555](https://support.apple.com/en-us/101555)) | ChatGPT extension path; shared egress with Siri is operational, not officially mandatory. |
| `DOMAIN-SUFFIX,apple-relay.mask.apple-dns.net` | Community: CNAME for `apple-relay.apple.com` ([hagezi share list](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/share/apple-private-relay.txt); [v2fly apple-intelligence](https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/apple-intelligence)) | **Not** Private Relay `mask.apple-dns.net`. Restored after recheck. |
| `DOMAIN-SUFFIX,apple-carry-relay.cloudflare.com` | Community/hagezi after `staging.*` reports ([issue #6422](https://github.com/hagezi/dns-blocklists/issues/6422)) | **Uncertain** AI vs Private Relay; kept narrow; not in 101555. |
| `DOMAIN,gspe1-ssl.ls.apple.com` | Internet region / GCC probe (`/pep/gcc`) — [iRingo docs](https://nsringo.github.io/guide/GeoServices/location-service) | **Not** Siri voice. Exact DOMAIN only (not `*.ls.apple.com`). Egress region is operational, not Apple-mandated. |
| `DOMAIN,apple-relay.akamaized.net` | Prior list / [hagezi AI section](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/share/apple-private-relay.txt) | **Uncertain** — absent from 101555 AI table. |
| `DOMAIN-SUFFIX,openai.com` / `chatgpt.com` / `oaistatic.com` / `oaiusercontent.com` | ChatGPT / OpenAI | Minimal companion domains; not a full OpenAI.list. |

PCC overview (architecture, not an allowlist): [Apple Security Research — Private Cloud Compute](https://security.apple.com/blog/private-cloud-compute/).

Maintained cross-checks (fetched for comparison; not copied wholesale):

- https://ruleset.isteed.cc/List/Source/AppleIntelligence.conf
- https://raw.githubusercontent.com/RocM301/Apple-Rule/main/Apple-AI.list
- https://raw.githubusercontent.com/hagezi/dns-blocklists/main/share/apple-private-relay.txt
- https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/apple-intelligence

### Intentionally excluded (avoid regressions)

- **iCloud Private Relay** (`mask.icloud.com`, `mask-h2.icloud.com`, `mask-api.icloud.com`, `mask.apple-dns.net`, related `mask-api.fe*.apple-dns.net`) — different service from PCC / from `apple-relay.mask.apple-dns.net` ([Apple 101555](https://support.apple.com/en-us/101555) iCloud section; [Apple Developer Private Relay prep](https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/)).
- **`DOMAIN-SUFFIX,ls.apple.com`** — Maps / GeoServices collateral ([issue discussion](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/issues/601)).
- **`DOMAIN-KEYWORD,siri`** — over-broad keyword catch.
- **`DOMAIN-SUFFIX,apps.mzstatic.com` / generic Apple CDN** — App Store asset catch-all.
- **`DOMAIN-SUFFIX,cloudflare.com` / bare `cp4` wildcards beyond the exact host** — CDN blast radius.

### Model download note

On-device Apple Intelligence model download is separate from PCC relay routing. If download stalls, some users temporarily send App Store / Apple CDN traffic through a supported-region node, then revert. This repo does **not** permanently proxy broad `mzstatic` / Apple CDN suffixes. Validate on device; do not treat Gestalt/wapi-only edits as proof of download or routing success.

## Optional Fake-IP / real-IP guidance (Surge `[General]`)

List files **cannot** set these. Edit your **local** profile only; do not expect RULE-SET subscription to mutate `[General]`.

Verified against Surge docs:

- [`always-real-ip`](https://manual.nssurge.com/profile/general.html) — Host List; exempts matching DNS queries from Fake-IP and returns a real upstream answer ([Advanced DNS](https://manual.nssurge.com/dns/advanced.html)). Optional if you observe Siri issues under Fake-IP, e.g. append (do not overwrite your whole list):  
  `guzzoni.apple.com, *.guzzoni.apple.com, *.siri.apple.com, *.smoot.apple.com`
- [`skip-proxy`](https://manual.nssurge.com/profile/general.html) — on iOS forces listed hosts onto Surge VIF instead of the HTTP system-proxy path; Surge explicitly states it is **not** a way to keep requests off a **proxy policy**. Use the Apple-AI policy for routing. Do not treat screenshot advice that equates `skip-proxy` with “global DIRECT” as authoritative.

## iRingo / MitM coexistence (diagnosis, not certainty)

Modules that MitM `gspe1-ssl.ls.apple.com` or `smoot.apple.com` (e.g. iRingo LocationServices / Siri-related rewrites) **may** fight with region probes or search traffic after hardware/Gestalt changes. That is a conflict hypothesis from module design + overlapping hosts — **not** a guaranteed root cause, and this repo does **not** instruct blanket disabling of unrelated modules. Inspect Surge recent requests / MitM hostnames if Siri or eligibility still fails after correct RULE-SET order.

HTTPS interception of Apple hosts in [101555](https://support.apple.com/en-us/101555) is unsupported by Apple.

## Claude / Anthropic / Muse

Subscription URL

```
https://raw.githubusercontent.com/legolasljl/SurgeRule/main/Claude-AI.list
```

Place **after** Apple-AI and **before** broad Apple/China/GEOIP catch-alls (see Rule order above).

```ini
RULE-SET,https://raw.githubusercontent.com/legolasljl/SurgeRule/main/Claude-AI.list,<POLICY>
```

## WeChat

Snapshot of [kelee WeChat.lsr](https://rule.kelee.one/Loon/WeChat.lsr) (upstream UpdateTime 2026-10-29, 43 matchers), converted to a policy-free classical list. It already contains every rule in [blackmatrix7 WeChat.list](https://github.com/blackmatrix7/ios_rule_script/blob/master/rule/Loon/WeChat/WeChat.list) (2025-06-06). Ten extra `DOMAIN` lines are hostnames already covered by `DOMAIN-SUFFIX` in the same file (`wechat.com`, `tenpay.com`, `wxapp.tc.qq.com`).

Raw URL:

```
https://raw.githubusercontent.com/legolasljl/SurgeRule/main/WeChat.list
```

Bind to `DIRECT`. Place **after** Apple-AI and Claude-AI, and **before** broad Apple / China / GEOIP catch-alls.

```ini
RULE-SET,https://raw.githubusercontent.com/legolasljl/SurgeRule/main/WeChat.list,DIRECT
```

`PROCESS-NAME,WeChat` matches the local WeChat process, including IP-literal mmtls that never exposes a domain. It only works on the device running Surge, not on a router. `USER-AGENT,MicroMessenger*` / `USER-AGENT,WeChat*` match the HTTP User-Agent header, which mmtls does not send. `IP-ASN,132203` is Tencent's ASN, not a WeChat-only range; Surge's ASN database is bundled with the app and has no separate setting. Do not put this list above the proxy sets.

### Apple-Maps-Overseas.list (Mac-only optional override)

Raw URL:

```
https://raw.githubusercontent.com/legolasljl/SurgeRule/main/Apple-Maps-Overseas.list
```

Place this **only** in your Mac profile (e.g., `Mac.conf`) **before** `#!include Common.dconf.conf` (and thus before any `apple.txt` / broad Apple `DIRECT` rules) if you want macOS Apple Maps / GeoServices / MacGPS overseas sync to override `apple.txt` without affecting iOS devices sharing `Common.dconf.conf`.

## Notes

- `PROCESS-NAME` rules only work on local clients (macOS / Windows / iOS apps); they have no effect on routers or remote gateways.
- `IP-ASN` uses the GeoLite2 ASN database bundled with the Surge app. It updates with the app; there is no separate download or settings entry. The GeoIP Database setting is the country database used by `GEOIP`, not ASN.
- The shared policy reflects the maintainer’s iPhone tests. Choose an exit you have verified on your device. Successful rule matching alone cannot confirm service availability.
