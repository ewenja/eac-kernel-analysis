# Layer 4 — Custom YARA delivery (`GET /tool/detection/yara`) and local heuristics / upload

## Custom YARA delivery (`EYR1`)

A separate `GET /tool/detection/yara` call (request headers `Echo-Key` + `Echo-Yarax: 1.24.0`) returns a 202-byte `EYR1` envelope
(`raw/025_tool_detection_yara.resp`), verified in `yarawire.openYaraEnvelope` / loaded by `data.loadYara`. It carries the extra custom YARA ruleset.
In the local offline crack this delivery logs a non-fatal `Rejected custom YARA delivery` because only the rules-delivery key/binding is pinned
(the larger custom YARA set is `rules.yara` inside `/tool/detection/custom`, see `04-custom-yara.md`).

## Local heuristics

* `summary.heuristic` (12,468 entries on the test PC) — built-in prefetch / Amcache / DPS / PCA / EVTX heuristics scored locally
  (visible in notes as `SCORED PREFETCH CANDIDATES`, `DPS records`, `Prefetch files gone` …). These are not rules delivered by the server; they are
  heuristics compiled into `echo-tool.exe` (collectors + scoring).
* Echo rules hits become indications with severity from the rule's level and tag `t` (e.g. `KT` = "Kernel Driver Loaded From Temp [KT]", Badger Detection Set; `EP`).
  Hits with `i:"historic"` display as "out of instance".
* Upload: `echo_rules: {v:"538e7c2d", k:1, h:[hits], n:<rules run>, ms:<duration>}`; `gd.ed.echo_rules.h` entries: `w` rule wire id, `t` tag, `l` level, `i` instance/historic, `o`/`f` artifact.
  Tags seen from custom JS detections: `tag.score_prefetch`, `tag.prefetch_hit_a/b/c`, `tag.prefetch_double`, `tag.prefetch_white`,
  `tag.prefetch_module_tamper`, `tag.discord_cheat_injection`, `tag.discord_cheat_module`, `tag.nvidia_pc_research`,
  `tag.nvidia_cheat_overlay_HIGH/MEDIUM/protected`, `tag.servicesFinding`, `tag.echo_self_defense`, `tag.powershell_cheat_execution`.
