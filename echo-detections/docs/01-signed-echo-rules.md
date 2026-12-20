# Layer 1 — Signed Echo rules bundle (`GET /tool/detection/rules`, version `538e7c2d`)

Cloud-delivered, signed and encrypted rule bundle (delivery 8,240,740 B, `ERB1` envelope). After decryption the payload is JSON
with keys `v` (version), `g` (game context), `l` (label lists), `y` (compiled YARA-X blobs) and `r` (rules).
All 1089 rules are evaluated **locally** by the scanner (`rulerun` / `rulewire`); hits are uploaded as `echo_rules.h`
(`w` wire id, `t` tag, `l` level, `i` instance/historic, `o`/`f` artifact).

* Complete, human-readable list of every rule: **[`01-signed-echo-rules-index.md`](01-signed-echo-rules-index.md)**
* Raw data: `layers/01_signed_echo_rules/rules.json` · enriched (with plain-English `description`): `rules_enriched.json`
* Game context: `layers/01_signed_echo_rules/game_context.json` · label lists: `labels.json`

## Rule counts

| Dimension | Breakdown |
|---|---|
| Total rules | **1089** |
| Game group (`g`) | generic 819 · minecraft 270 |
| Platform targets (`o`) | windows 720 · windows+macos+linux 369 |
| Match type | process_string 523 · web 370 · yara_hit 86 · Go-coded checks (`e:"go"`) 80 · window 28 · browser_profile 2 |
| YARA-X rule sets (`y`) | 83 compiled blobs (see `05-yarax-compiled.md`) |
| Gating field (`i`) | after_start 2, required 1 |

## Rule model

| Field | Meaning |
|---|---|
| `w` | wire id — random 21-hex id, **rotated on every delivery** (use it only to correlate hits with one scan) |
| `g` | game scope: `["generic"]` or `["minecraft"]` |
| `o` | platforms: `["windows"]` and/or `macos`, `linux` |
| `m` | declarative matcher `{artifact, all[] | any[] | none[]}` — see grammar below |
| `e` | `"go"` → Go-coded check compiled into `echo-tool.exe`; rule then carries `r` (Go check id) |
| `r` | Go check id (ULID) registered in the binary's Go rule table |
| `a` | optional arguments for a Go check (12 rules) |
| `i` | optional gating: `after_start` (only evaluated after game start), `required` (always evaluated) |
| `f` | web facet: `domain`, `url`, `browser` |

### Matcher grammar (`m`)

`m.artifact` ∈ `process_string`, `web`, `yara_hit`, `window`, `browser_profile`. `all` = every clause must match; `any` = at least one;
`none` = none may match. Clause = `{field, op, value | values | values_from, case_sensitive?, min?, max?}`; one nested
`{any:[…]}` clause exists (overlay window `layered`/`transparent`/`topmost`). Observed `(field, op)` pairs:

| field | ops | meaning |
|---|---|---|
| `process` | `eq`, `glob` | process name (exact, or glob; `glob` with `values_from:"game.processes"` = the selected game's processes) |
| `string` | `contains` | memory string of the process contains one of the values; `xxh:<16 hex>` = 64-bit hash of the string, otherwise literal |
| `domain` | `eq`, `ends_with` | browser-history domain equals / ends with value |
| `url` | `regex` | browser-history URL matches regex |
| `rule` | `eq` | a YARA-X rule name matched (`yara_hit` rules) |
| `width`, `height` | `range` | overlay window geometry (px) |
| `class`, `title`, `style` | `eq`, `contains`, `starts_with` | window attributes |
| `covers_game`, `above_game`, `layered`, `transparent`, `topmost`, `owner_process`, `owner_signer` | `eq`, `glob`, `contains` | overlay stacking / ownership |
| `doh`, `history_starts_after_boot` | `eq` | browser-profile flags |

## Breakdown by family

### a) `process_string` — 523 rules — memory strings inside running processes

`m.all = [process matcher, string matcher]`. Process matchers: svc:dps (300), game.processes (138), javaw.exe (44), lsass.exe (14), msmpeng.exe (6), svc:dnscache (5), svc:diagtrack (4), nissrv.exe (4), explorer.exe (3), ctfmon.exe (2), dwm.exe (1), searchindexer.exe (1), catz*.exe (1), msedge.exe (1).
String matcher is always `contains`: 1034 hashed values (`xxh:…`), 1046 literal strings (Java class names, commands, DLL names, URLs …).
Example: `process glob game.processes AND memory string contains any of 7: [xxh:0099642a6d954380, …]`.

### b) `web` — 370 rules — browser history domains & URLs

237 distinct cheat/DMA/spoofer/loader storefront domains checked with `domain == X` / `domain ends_with .X`, plus 91 `url regex` clauses
(cheat client GitHub repos, jsonblob API blobs, trycloudflare tunnels, download links …). 278 rules are `f:"domain"`, 90 `f:"url"`, the rest are mixed `any` conditions.
Example: `domain == "vexcheats.net" OR domain ends_with ".vexcheats.net"`.

### c) `yara_hit` — 86 rules → 83 YARA-X rule sets

Each rule is `rule == "r_y<12hex>_0"`. 86 rules reference 86 distinct names; 83 compiled YARA-X blobs are shipped in `y` (the remaining names have no blob in this delivery).
The blobs are compiled YARA-X v0.13 bytecode (see `05-yarax-compiled.md`); blob contents show strings/loader patterns such as `dll-mode_edge.dll`, `squid-mtls-ca`, `fivem-external-recoded`, `ServiceMain`, PE import/export checks.

### d) Go-coded checks (`e:"go"`) — 80 rules

`{w, e:"go", g, o, r:"<ULID>"}` — `r` is a Go check function compiled into the binary. 12 rules carry arguments `a`:

| Go rule id (`r`) | arguments | plain reading |
|---|---|---|
| `01M9YARE24CFG15W0FM07D41NE` | `{"processes": ["msedge.exe"], "remotes": ["104.234.63.248:1009"]}` | processes=["msedge.exe"], remotes=["104.234.63.248:1009"] |
| `01M9YARDHJ6DC8KHAVQVW7XKVH` | `{"untrusted": true}` | untrusted=true |
| `01M9YARDT6XEWWA1RBJ1YVHQ2Q` | `{"processes": ["msedge.exe"]}` | processes=["msedge.exe"] |
| `01M9YARD9DZF2PV0C6TKAKSCS0` | `{"notDll": true}` | notDll=true |
| `01M9YD19JN6QH6FQ5X9WP1ART2` | `{"objects": ["\\Device\\WinDrvMgr", "\\Driver\\WinDrvMgr"]}` | objects=["\\Device\\WinDrvMgr", "\\Driver\\WinDrvMgr"] |
| `01M9YCC2KM2XRFW6MVDC895CKD` | `{"sources": ["serviceDll", "services", "run"]}` | sources=["serviceDll", "services", "run"] |
| `01M9YD1A2YYW6SX7NRRVBX22AQ` | `{"events": [3023, 3033, 3077], "maxLetters": 32, "minLetters": 10}` | events=[3023, 3033, 3077], maxLetters=32, minLetters=10 |
| `01M9YFPHZSQGDD7RX494VM77ZY` | `{"remotes": ["185.213.240.199:20010"]}` | remotes=["185.213.240.199:20010"] |
| `01M8M5GMN25YFV8BSYS99CYXSP` | `{"equals": 0, "hive": "HKLM", "key": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "value": "EnableLUA"}` | equals=0, hive="HKLM", key="SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", value="EnableLUA" |
| `01M9YD19TCR2RAKTG0W66DED54` | `{"equals": 0, "hive": "HKLM", "key": "SYSTEM\\CurrentControlSet\\Control\\CI\\Config", "value": "VulnerableDriverBlocklistEnable"}` | equals=0, hive="HKLM", key="SYSTEM\\CurrentControlSet\\Control\\CI\\Config", value="VulnerableDriverBlocklistEnable" |
| `01M9YCC2B68E41T1AEHF3WMAMW` | `{"hostnames": ["api.kittycord.dev"]}` | hostnames=["api.kittycord.dev"] |
| `01M9YCC2W96CJ5F5GSHWCX9GZ4` | `{"dataExtension": true, "fakeMicrosoftSigner": true}` | dataExtension=true, fakeMicrosoftSigner=true |

The other 68 Go rules have no arguments (ignored placeholder in this build log: 23 rules "not runnable: no Go function registered").

### e) `window` — 28 rules (overlay / clicker detection)

Visible window geometry, titles, classes and overlay stacking. 20 rules are exact `width`/`height` matches; the others check
`style`, `title`, `class`, `covers_game`+`above_game`+(`layered`|`transparent`|`topmost`), `owner_process`, `owner_signer`.
Example: `window covers game is true AND window above game is true AND (layered is true OR transparent is true OR topmost is true) AND NOT (window owner process matches glob "<game process>…")`.

### f) `browser_profile` — 2 rules

`doh == "true"` (DNS-over-HTTPS enabled) and `history_starts_after_boot == "true"`.

## Game context (`g`) and labels (`l`)

* `g.id = "minecraft"`, `g.processes = ["javaw.exe", "java.exe"]`; 27 `path_markers` (`.minecraft`, `.lunarclient`, `badlion client`, `labymod`, `prismlauncher`, `curseforge\minecraft`, `modrinthapp`, `atlauncher`, `technic`, `tlauncher` …); `start_sources = ["process", "prefetch", "launcher_log"]`; 26 launchers (vanilla, lunar, badlion, labymod, dawn, feather, prism, modrinth, hmcl, xmcl, atlauncher, ftb, technic, tlauncher … each with roots/logs/processes).
* `l[0]` label `overlays` → ["Discord Inc.", "NVIDIA Corporation", "Advanced Micro Devices, Inc.", "Valve Corp.", "Valve", "OBS Project", "Microsoft Corporation", "Microsoft Windows"].

Raw rule ids rotate; counts and logic are stable for version `538e7c2d`.
