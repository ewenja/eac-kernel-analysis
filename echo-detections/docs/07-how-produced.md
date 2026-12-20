# How this folder was produced

| Artefact | Source | Method |
|---|---|---|
| Signed rules bundle (`01_signed_echo_rules/`, `05_yara_x_compiled/`) | `GET /tool/detection/rules` captured response (8,240,740 B `ERB1`, version `538e7c2d`) | X25519 fixed key + HKDF-SHA256 ("echo-rules-v1") + XChaCha20-Poly1305 (`raw/decoded_rules_plaintext.json` via `decode_upload.py` / `echo_rules_key.json` in the workspace) |
| Echo detection set (`02_echo_detection_set/`) | `GET /tool/detection/echo` | ASCII85 → brotli → JSON (`decoded_001_tool_detection_echo.json`) |
| Custom JS detections + `rules.yara` (`03_custom_js_detections/`, `04_custom_yara/`) | `GET /tool/detection/custom` | ASCII85 → brotli → JSON; JS deobfuscated/renamed with the `js_deobf/` pipeline (see `03-custom-js-detections.md`) |
| Compiled YARA-X blobs (`05_yara_x_compiled/`) | `y[]` of the decrypted rules bundle | base64-decoded to raw `.yarx`; printable literals recovered by ASCII/UTF-16LE scan |
| Rule index (`docs/01-signed-echo-rules-index.md`, `rules_enriched.json`) | `r[]` of the rules bundle | every rule's `m` matcher rendered to plain English by `build_echo_detections_folder.py` |

Verification notes:
* Counts: 1,089 signed rules (819 generic / 270 minecraft; 523 process_string, 370 web, 86 yara_hit, 80 Go, 28 window, 2 browser_profile), 83 YARA-X blobs,
  55 built-in YARA rules, 17 custom YARA rules (16 active), 9 custom JS detections, 204 memory-string checks, 134 game-string groups (969 hashes), 281 DPS entries (611 strings).
* Wire ids (`w`) rotate between deliveries; everything else is stable for version `538e7c2d`.
* Go-coded checks (`e:"go"`) are only referenced by ULID (`r`); their implementations live inside `echo-tool.exe` (23 rules logged "not runnable: no Go function registered" in the captured run).
* Rule names/ids were not invented: every value in the index is read from the decrypted bundle / decoded endpoints; plain-English descriptions are generated from the matcher grammar.

Regenerate this folder with `python build_echo_detections_folder.py` (workspace root).
