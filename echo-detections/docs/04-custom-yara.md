# Layer 3b — Custom YARA bundle `rules.yara` (delivered inside `/tool/detection/custom`)

17 rules (16 active, 1 commented out in the bundle). Exact file: `layers/04_custom_yara/rules.yara`; split copies next to it; index: `index.json`.

| # | rule | active | imports | strings | condition | file |
|---|---|---|---|---|---|---|
| 0 | `Keyauth` | yes |  | $s1="keyauth.cc" nocase ascii wide; $s2="keyauth.win" nocase ascii wide | `any of them` | `00_Keyauth.yar` |
| 1 | `Imgui` | no (commented) |  | $s1="imgui" nocase ascii wide | `any of them` | `01_Imgui_COMMENTED.yar` |
| 2 | `Zenith_Cheat` | yes |  | $s1="\\FiveM\\FiveM.app\\CitizenFX.ini" ascii wide; $s2="\\Release\\zenith.online v2.pdb" ascii wide | `all of them` | `02_Zenith_Cheat.yar` |
| 3 | `TZX` | yes |  | $s1={ 52 55 70 65 50 62 2E F2 56 37 75 E1 F7 10 61 8A }; $s2={ 66 57 31 14 2E 3B B9 73 A5 F5 43 CB A5 5E BF 02 }; $s3={ 24 6D 77 3C 2E 6D B1 19 F2 A1 96 9B D6 D4 7E 2D} | `all of them` | `03_TZX.yar` |
| 4 | `machocheats` | yes |  | $custom_string="machocheats"; $custom_string2="https://www.machocheats.com/discord" | `any of them` | `04_machocheats.yar` |
| 5 | `Dray_Bypass` | yes |  | $s1="draybypass" nocase ascii; $s2="kernel32.dll" nocase ascii; $s3="virtualprotect" nocase ascii | `all of them` | `05_Dray_Bypass.yar` |
| 6 | `Initz_Bypass` | yes |  | $s1="D:\\29.07\\LoaderBP\\x64\\Release\\kowdjkoodf.pdb" nocase ascii; $s2="kernel32.dll" nocase ascii; $s3="virtualprotect" nocase ascii; $s4="!This program cannot be run in DOS mode" nocase ascii wide | `all of them` | `06_Initz_Bypass.yar` |
| 7 | `Star_Bypass` | yes |  | $s1="cstretch" fullword ascii; $s2="onedotleader" fullword ascii; $s3="cr_lc_read(len=%zu) -> %d, nread=%zu, eos=%d" fullword ascii; $s4="Alt-svc connecting from [%s]%s:%d to [%s]%s:%d" fullword ascii; $s5="Error %d sending MQTT CONNECT request" fullword ascii; $s6="#532654&#\"" fullword ascii; $s7="/4763317167" fullword ascii; $s8="tackleftsubcomb" fullword ascii; $s9="#!\"&&546633" fullword ascii; $s10="macpqbam" fullword ascii | `8 of them` | `07_Star_Bypass.yar` |
| 8 | `StoppedBypass` | yes |  | $s1="_Query_perf_frequency" ascii wide nocase; $s2="blPRX.y" ascii wide nocase | `all of them` | `08_StoppedBypass.yar` |
| 9 | `Quanta` | yes |  | $s1={ 38 41 5F 41 5E 5F 5B }; $s2={ 28 41 5F 41 5E 41 5C 5E }; $s3={ 41 5F 41 5E 41 5D 41 5C 5F 5E 5D }; $s4={ 56 43 52 55 4E 54 49 4D 45 31 34 30 5F 31 2E 64 6C 6C }; $s5={ 2E 30 30 63 66 67 } | `pe.is_pe and (pe.characteristics & pe.DLL) == 0 and all of them and filesize >= 7000000 and filesize <= 11000000` | `09_Quanta.yar` |
| 10 | `Spoofer` | yes |  | $s1="Spoofer" ascii wide nocase; $s2="spoof fivem" ascii wide nocase; $s3="auto spoof fivem" ascii wide nocase; $s4="Permwoofer" ascii wide nocase; $s5="tempwoofer" ascii wide nocase | `2 of them` | `10_Spoofer.yar` |
| 11 | `Keyser` | yes |  | $s1="KeyserSpoofer" ascii wide nocase; $s2="keyser-cleaner.pdb" ascii wide nocase | `any of them` | `11_Keyser.yar` |
| 12 | `Oler_Cleaner` | yes |  | $s1="olerlogo200x200" ascii wide nocase; $s2="ProcessprefetchFiles" ascii wide nocase; $s3="This is an All In One cleaner" ascii wide nocase | `all of them` | `12_Oler_Cleaner.yar` |
| 13 | `Oler_Spoofer` | yes |  | $s1="PermWoofer" ascii wide nocase; $s2="Oler.exe" ascii wide nocase | `all of them` | `13_Oler_Spoofer.yar` |
| 14 | `Uzui_Cleaner` | yes |  | $s1="Uzui Cleaner" ascii wide nocase | `all of them` | `14_Uzui_Cleaner.yar` |
| 15 | `Skript_dll` | yes |  | $s1="skript.dll" ascii wide nocase; $s2="please visit www.skript.gg" ascii wide nocase | `all of them and (pe.characteristics & pe.EXECUTABLE_IMAGE) == 0` | `15_Skript_dll.yar` |
| 16 | `Skript` | yes |  | $s1="t$09k@~WH" fullword; $s2="`A_A^A]A\\_][" fullword; $s3="pA_A^A]A\\_^[" fullword; $s4="XA_A^A]A\\_^][" fullword | `3 of them and (pe.characteristics & pe.DLL) == 0 and filesize >= 2000000 and filesize <= 3000000 and math.entropy(0, filesize) > 6.5 and math.entropy(0, filesize) < 7.5` | `16_Skript.yar` |

Rules target cheat-config / loader artefacts (e.g. `Keyauth` → `keyauth.cc`/`keyauth.win`; `Zenith_Cheat` → `\FiveM\FiveM.app\CitizenFX.ini` + `\Release\zenith.online v2.pdb`; bypass/loader families Dray/Initz/Star/Stopped, Spoofer, Cleaner, Skript …). Note: the Go engine evaluates `rules.yara` client-side; a second, separately signed custom YARA envelope exists (`/tool/detection/yara`, `EYR1`, 202 B; see `06-custom-yara-delivery-and-heuristics.md`).

