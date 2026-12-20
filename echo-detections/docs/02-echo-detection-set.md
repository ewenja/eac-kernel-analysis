# Layer 2 — Echo detection set (`GET /tool/detection/echo`)

Plain JSON delivered per scan (85–108 KB; ASCII85 → brotli → JSON). Evaluated locally by the built-in `detect` engine;
the 204 memory-string checks are the `echo_detections: 204` figure of the scan summary.
Original JSON: `layers/02_echo_detection_set/tool_detection_echo.decoded.json` (split copies next to it).

| Field | Content | Count |
|---|---|---|
| `gameStrings` | game UUID → list of 16-hex string hashes (game-specific cheat strings) | 134 games / 969 hashes |
| `dpsStrings` | legacy compile-timestamp strings (e.g. `2065/06/21:08:47:04`) → hashes; detects deleted/edited prefetch DPS records | 281 entries / 611 strings |
| `vpnHostnames` | VPN provider domains (DNS/history) | 7 |
| `shell` | shell-command regex patterns (DNS flush, jar launch/delete) | 7 |
| `blacklist` | process names flagged by name | 3 |
| `strings.strings` | process-memory string checks (`name`, `process`, `string`, `in_instance`, `severity`) | 204 |
| `yara` | inline built-in YARA rules (`name`, `enabled`, `warning`, `rule`, `hide_file_name`, `process`) | 55 |
| `websites` / `urls` / `vpnURLs` / `recording` / `yaraSearchDirectories` | empty in this delivery | 0 |

## Memory-string checks (204)

Processes watched: `svc:DiagTrack`, `lsass.exe`, `MsMpEng.exe`, `explorer.exe`, `svc:DnsCache`, `ctfmon.exe`, `nissrv.exe`, `javaw.exe`, `lsass.exe`, `SearchIndexer.exe`.

By process: javaw.exe 133, svc:DiagTrack 40, lsass.exe 14, MsMpEng.exe 4, svc:DnsCache 4, ctfmon.exe 4, nissrv.exe 3, explorer.exe 1, SearchIndexer.exe 1. Severity: (none) 201, Warning 3. `in_instance`: False 71, True 133.

| # | process | string | severity | in_instance | check uuid |
|---|---|---|---|---|---|
| 0 | `svc:DiagTrack` | `reg delete hkey_current_user\software\microsoft\windows\currentversion\explorer\runmru /va /f` |  | false | 84fcf686-22dd-4e90-a79d-806ef400bebb |
| 1 | `svc:DiagTrack` | `start /MIN cmd.exe /C "del %windir%\Prefetch` |  | false | f3e08da0-aff6-4aae-b155-ade344489d0d |
| 2 | `svc:DiagTrack` | `fsutil usn createjournal m=2147483648 a=1 C:\` |  | false | 201ece4c-ec42-43b9-9646-f63641b6a915 |
| 3 | `svc:DiagTrack` | `cmd.exe /C "del %windir%\Prefetch` |  | false | d112cd52-d755-4349-bee4-74919fc9cabd |
| 4 | `svc:DiagTrack` | `.pf /f /q >nul & reg delete` |  | false | 747f9db6-b4e2-467f-a055-7f15894ce9c5 |
| 5 | `svc:DiagTrack` | `fsutil usn deletejournal` |  | false | 13558308-6dc8-408a-aef6-2a9647dc3cb1 |
| 6 | `svc:DiagTrack` | `fsutil usn deletejournal /d c:` |  | false | ae2d729b-cf71-4b02-910c-4ec2c6449547 |
| 7 | `svc:DiagTrack` | `fsutil usn deletejournal /d d:` |  | false | b4174585-aa55-47bb-aee4-7fd656f453ae |
| 8 | `svc:DiagTrack` | `fsutil usn deletejournal /d e:` |  | false | b19f182f-3e78-4e56-9a47-7d5fd457ab2d |
| 9 | `svc:DiagTrack` | `fsutil usn deletejournal /d f:` |  | false | a79ff5ef-2ebc-4f7f-82b5-a25a345c1169 |
| 10 | `svc:DiagTrack` | `/c ping 1.1.1.1 -n 1 -w 3000 > nul & del /f /q` |  | false | 4c562270-a646-4bb6-987c-98fc70097f00 |
| 11 | `svc:DiagTrack` | `/c ipconfig /flushdns` |  | false | 6ac7a729-0b69-4441-b88a-731394c36278 |
| 12 | `svc:DiagTrack` | `ipconfig/flushdns` |  | false | 04826603-1020-4e90-81ba-c548de77a754 |
| 13 | `svc:DiagTrack` | `ipconfig /flushdns` |  | false | 490bce6c-3b4d-4c85-8724-2ce31031b718 |
| 14 | `svc:DiagTrack` | `fsutil deletejournal` |  | false | 0ac58a06-82f7-4d35-9b47-dfea36c1e8d2 |
| 15 | `svc:DiagTrack` | `fsutil usn createjournal m=2147483648 a=1 C` |  | false | 867407c8-42f7-41b8-a46e-1cec44ef39cd |
| 16 | `svc:DiagTrack` | `vssadmin delete shadows /for=c: /all` |  | false | 273c4f99-5b61-4c03-9ee6-204b1056d8a1 |
| 17 | `svc:DiagTrack` | `del /s /q C:\Windows\Prefetch\*.pf` |  | false | 8c6d886d-70c9-4d0e-96c2-69c67c2b48ab |
| 18 | `svc:DiagTrack` | `del /s /q C:\Users\%USERNAME%\AppData\Local\Temp\*` |  | false | f17e0968-07da-4ef7-9b89-58c3deefc2e8 |
| 19 | `svc:DiagTrack` | `del /f /s /q %APPDATA%\Microsoft\Windows\Recent\*` |  | false | 4d63dccc-5af5-42e8-b855-ff7139df2916 |
| 20 | `svc:DiagTrack` | `del /f /s /q %APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\*` |  | false | 92caf59a-26aa-4625-8c78-af18699bc680 |
| 21 | `svc:DiagTrack` | `del /f /s /q %APPDATA%\Microsoft\Windows\Recent\CustomDestinations\*` |  | false | ddd1c7ed-cc4a-400c-9675-e49459d5f494 |
| 22 | `svc:DiagTrack` | `wevtutil cl Application` |  | false | a98464d8-0476-43b0-9bc3-bc46abab8a25 |
| 23 | `svc:DiagTrack` | `wevtutil cl Security` |  | false | a89fb67e-9a71-48bb-a7bf-dcd50e165458 |
| 24 | `svc:DiagTrack` | `wevtutil cl System` |  | false | c5a8230b-107a-46b9-81ba-b4c8c9aabaa4 |
| 25 | `svc:DiagTrack` | `wevtutil el \| ForEach-Object { wevtutil cl "$_" }` |  | false | d49ff647-e8af-4527-926c-fcc6899c442e |
| 26 | `svc:DiagTrack` | `reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU /f` |  | false | de6c7b23-aee3-4564-afa8-bd106e23038e |
| 27 | `svc:DiagTrack` | `reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs /f` |  | false | f0152487-4eea-4c3f-9b2f-443af3fc24b0 |
| 28 | `svc:DiagTrack` | `del /s /q C:\Windows\Temp\*` |  | false | d0312b87-7a5c-499a-8227-d3df5bed6aa5 |
| 29 | `svc:DiagTrack` | `cleanmgr /sagerun:1` |  | false | 0571b9ec-1b52-4faf-a1e8-cb58ea17ca74 |
| 30 | `svc:DiagTrack` | `rd /s /q C:\$Recycle.Bin` |  | false | 77f4a279-0d4c-41ae-8d33-3a33d2a2c244 |
| 31 | `svc:DiagTrack` | `rd /s /q C:\Windows\Temp` |  | false | 28ceff6c-4067-4dca-87e2-d9b7a79fa5a5 |
| 32 | `svc:DiagTrack` | `net stop EventLog` |  | false | 3037f535-fe71-4b38-a156-30bce20a97cd |
| 33 | `svc:DiagTrack` | `sc config EventLog start= disabled` |  | false | 7e49cf7d-7c47-4adf-b814-9fc282765d51 |
| 34 | `svc:DiagTrack` | `sc stop EventLog` |  | false | 07e0fb94-5a11-4027-99b5-93c8550a9d15 |
| 35 | `svc:DiagTrack` | `reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v ClearPageFileAtShutdown /t REG_DWORD /d 1 /f` |  | false | 3a0ef777-aca9-4690-af43-beeea43ed57f |
| 36 | `svc:DiagTrack` | `powercfg -h off` |  | false | ea563527-a1df-410c-8ebb-14bd7594e91d |
| 37 | `svc:DiagTrack` | `cmd /c del "%~f0"` |  | false | b01c561e-2544-49c0-bb37-c6eaf8d919ee |
| 38 | `lsass.exe` | `keyauth.win` |  | false | 9a791e10-cf6d-4108-9204-1837f60d309b |
| 39 | `lsass.exe` | `keyauth.cc` |  | false | 5253f812-8643-43cf-8758-27bd2d67c8a9 |
| 40 | `svc:DiagTrack` | `Penguin Macro Switcher` |  | false | e9195f77-7430-4cc6-9434-b02ee995de13 |
| 41 | `svc:DiagTrack` | `Penguin_Switcher_DLL.dll` |  | false | d029d3b2-329b-4f23-b323-4ec8b3815578 |
| 42 | `MsMpEng.exe` | `sc stop DPS` |  | false | 10f3d064-a754-4726-b596-720f5790f4a2 |
| 43 | `MsMpEng.exe` | `MoonDLL.pdb` |  | false | 85c52949-771c-42b8-9e2e-e973a35d4ae5 |
| 44 | `MsMpEng.exe` | `"IspoAC\/1.0.0"` |  | false | eeae6f52-8d2c-4075-852e-2dcf6d7ae4bb |
| 45 | `MsMpEng.exe` | `IspoAC.dll` |  | false | 45bb96a0-2229-471e-92f1-042dc736f652 |
| 46 | `explorer.exe` | `slinky_library` |  | false | 849b958e-a43c-46e3-8b7f-af0184d0b7d8 |
| 47 | `svc:DnsCache` | `cortana-analytics.com` |  | false | 3f0e2995-52f1-40bd-9e21-8c713c9186be |
| 48 | `svc:DnsCache` | `neverlack.proxy.cosmicdns.com` |  | false | 965e7625-652e-4ec0-bfe8-767cd12d6526 |
| 49 | `svc:DnsCache` | `dl.uc.tk` |  | false | 9223ccf7-6f8b-40f5-84b6-3903d534d1a6 |
| 50 | `svc:DnsCache` | `paranoidclient.xyz` |  | false | 2f4717ea-dc86-421c-ba44-cb191ba8b04f |
| 51 | `ctfmon.exe` | `Press F11, if it still doesn't work, restart your minecraft and mango` |  | false | 14f7bbfe-d50e-4eb8-9508-fe2083ce7dd8 |
| 52 | `ctfmon.exe` | `Go into the settings of mango, and check"uninstall mouse hooks"` |  | false | e75fe946-390f-43fa-ad83-9fa58e1f8dde |
| 53 | `ctfmon.exe` | `to Mango v5` |  | false | 0401d15f-a5e6-4aed-a7ad-1d63396f19fa |
| 54 | `ctfmon.exe` | `minecraft and mango` |  | false | 039d17fe-55cf-4e52-a9c1-d4e6d1ce658f |
| 55 | `nissrv.exe` | `Dream-Agent/` |  | false | 6cfe2c29-0afa-429e-a0bf-7093e9b77a3e |
| 56 | `nissrv.exe` | `205.178.182.40` |  | false | d08325c1-a7a0-47e7-94fe-33f662cf0d61 |
| 57 | `nissrv.exe` | `Host: 167.99.154.93` |  | false | c10978e6-3c36-4bc5-99d4-fa210eab0515 |
| 58 | `javaw.exe` | `neverlack.proxy.cosmicdns.com` |  | true | 926b7af3-166e-4585-abfd-8adac123e0dd |
| 59 | `javaw.exe` | `neverlack.proxy.cosmicdns.comlan` |  | true | 04f0110c-b860-43f6-ae75-29da72b3db20 |
| 60 | `javaw.exe` | `neverlack.proxy.cosmicdns.cometS` |  | true | 8e3909ca-d45f-4b5e-a55d-d8ce9c4e74f2 |
| 61 | `javaw.exe` | `neverlack.proxy.cosmicdns.com*` |  | true | 084b6eea-ade8-40e6-8700-2696840d3e82 |
| 62 | `javaw.exe` | `neverlack.proxy` |  | true | 81c49b96-075f-463e-8cad-6e1e31d8fe02 |
| 63 | `javaw.exe` | `me/vene/skilled/utilities/TimerUtil` |  | true | 1b581494-d892-41b2-85f7-3f54f1cd5bbe |
| 64 | `javaw.exe` | `me.vene.skilled` |  | true | ed9e47f6-72da-4787-86de-77f4f26f01e2 |
| 65 | `javaw.exe` | `me/vene/skilled/utilities/DrawUtil.c` |  | true | 056865d8-46d8-4d0e-9a11-e23b9dba8901 |
| 66 | `javaw.exe` | `me/vene/skilled/utilities/StringRegistry` |  | true | dbf30258-4a47-4305-9e12-60413fadb1f4 |
| 67 | `javaw.exe` | `me/vene/skilled/modules/mods/utility/InfoTab` |  | true | 7a507f5e-789b-49ee-ace7-6d286e305253 |
| 68 | `javaw.exe` | `me/vene/skilled/modules/mods/combat/Reach.cl` |  | true | 3ecebdde-9a9b-40e0-a584-3830ec7bc100 |
| 69 | `javaw.exe` | `me/vene/skilled/modules/mods/other/SelfDestruct` |  | true | c8123c6c-5b67-480a-a742-04426fef79fe |
| 70 | `javaw.exe` | `meteordevelopment.meteorclient.systems.modules.combat.AutoTotem` |  | true | 86b7f518-6a32-4c66-8227-c3ca70384f8d |
| 71 | `javaw.exe` | `meteordevelopment.discordipc.DiscordIPC.class` |  | true | f0f57542-3d4a-4ad5-95e0-80c18c3bb65f |
| 72 | `javaw.exe` | `keystrokesmod.client.module.modules.client.SelfDestruct` |  | true | 5bf2a88c-0d8b-4e87-80cd-5fe6ab8e5a01 |
| 73 | `javaw.exe` | `Lac/sapphire/client/module/impl/combat/ReachModule;ty.class` |  | true | 9608decc-89f4-4469-82e0-c38ae1dec096 |
| 74 | `javaw.exe` | `ac.sapphire.client.module.impl.visual.ESPModule` |  | true | ff9ade86-d1f0-40d6-98ba-e574fd66a22a |
| 75 | `javaw.exe` | `me/peanut/hydrogen/module/modules/combat/AimBot.classU` |  | true | 53b93fe4-7ac3-4268-bac4-6e175663c9db |
| 76 | `javaw.exe` | `ravenweave/client/module/modules/combat/HitBoxes.classPK` |  | true | 44e7ea07-348a-45ef-8c7a-e9eb49659305 |
| 77 | `javaw.exe` | `xyz/flapjack/fractal/modules/impl/combat/Velocity` |  | true | 991f44f3-6b05-42cb-b036-d19a5b9decb9 |
| 78 | `javaw.exe` | `me/kopamed/module/render/ClickGUI.classUT` |  | true | 771dadb3-7837-43a6-96ee-0f7ee6bdff2b |
| 79 | `javaw.exe` | `net.ccbluex.liquidbounce.file.FileManage` |  | true | d18e4396-2c57-4012-af2f-4db3669eddf9 |
| 80 | `javaw.exe` | `Bnet/aspw/client/visual/hud/element/elements/Notification$FadeState` |  | true | 38cb40cb-40bd-4f57-84ed-a0e391d6d40d |
| 81 | `javaw.exe` | `Autoclicker.class` |  | true | 75fb81e6-3c58-4e98-9bec-b83ccc81187a |
| 82 | `javaw.exe` | `AutoClickerModule.kt` |  | true | 6727864f-c2ed-45fa-a750-d51ca664b770 |
| 83 | `javaw.exe` | `killaura.class` |  | true | 56da143e-66a5-42e5-be42-94eeef79bf3f |
| 84 | `javaw.exe` | `8sVf7` |  | true | ce61a719-abdf-4a89-ac98-6637bb38bcc0 |
| 85 | `javaw.exe` | `[MSG] INJECT WHILE YOU'RE IN A SERVER OR LOCAL WORLD` |  | true | abe956f5-123e-41c3-be9f-e5a4c47543f1 |
| 86 | `javaw.exe` | `fault.haru` |  | true | fe671ce8-e6f0-45e0-a923-4061b4d165ed |
| 87 | `javaw.exe` | `=mdefault.haru` |  | true | 2d223f9b-705c-471e-a70f-3b70aa3f5b2f |
| 88 | `javaw.exe` | `cc/unknown/module/impl/combat/AimAssist` |  | true | 82a0f995-c751-492f-9723-ed0ecd46ded6 |
| 89 | `javaw.exe` | `cc/unknown/module/impl/combat/Reach` |  | true | 3f2ca5a6-3eff-40a1-860b-ed22f11dc63f |
| 90 | `javaw.exe` | `com/trytodupe/ttdaddons/features/GhostHand` |  | true | ebd55548-fe41-4abc-9446-388658d3ff86 |
| 91 | `javaw.exe` | `com.mrzak34.thunderhack.util.tooltip.ThunderTooltipData.classPK` |  | true | c624a053-0166-48cd-b0a2-00398430e886 |
| 92 | `javaw.exe` | `devs@aristois.net` |  | true | c2ad3af1-62dd-4f82-aafd-b98519841385 |
| 93 | `javaw.exe` | `net.skliggahack.util.DamageUtils.class` |  | true | 06f8df43-27d1-42dc-8d36-996328de9bcd |
| 94 | `javaw.exe` | `net.skliggahack.module.modules.combat.CwCrystal.class` |  | true | 57401375-7f82-4b8c-a37c-b8130139fa18 |
| 95 | `javaw.exe` | `net/skliggahack/module` |  | true | fbbbd72b-b485-45d1-b10d-32c5bf641592 |
| 96 | `javaw.exe` | `net.skliggahack.module` |  | true | f62c24e1-2224-4789-9fee-d963fa428678 |
| 97 | `javaw.exe` | `net.skliggahack.module.modules.combat.AutoInventoryTotem.class` |  | true | cb6a4c39-65e1-4cc5-b58a-0262b17b5fcf |
| 98 | `javaw.exe` | `net.mommymarlow.marlowclient.module.impl.combat.TriggerBot.class` |  | true | b6eeea2f-b8d1-42dd-b3bb-b41e78d3ec73 |
| 99 | `javaw.exe` | `me.stormcph.lumina.module.impl.player.NoFall.classUT` |  | true | 8a082e77-9ad4-4b00-bf23-40dc3973fc4d |
| 100 | `javaw.exe` | `net.cwhack.features.PlayerEspFeature.classPK` |  | true | cf79ecae-9aff-4e77-b6f9-d27dbde511a8 |
| 101 | `javaw.exe` | `phantom.clientlauncher.net:6550` |  | true | 04e1cb54-b1b7-49da-8260-b30d0ce2947c |
| 102 | `javaw.exe` | `me.dustin.jex.feature.mod.impl.combat.AnchorAura$1.classUT` |  | true | 29ced834-8e7f-4b43-9713-dcffdf2aa673 |
| 103 | `javaw.exe` | `bbcdevelopment.addon.bbcaddon.modules.combat.DeathAnchor$1.classUT` |  | true | d3d6023e-1129-4790-b19f-61704d4c0bee |
| 104 | `javaw.exe` | `net.pugware.module.modules.combat.AnchorMacro.class` |  | true | 58bb391b-da86-40eb-aeb4-909bc08ef6d0 |
| 105 | `javaw.exe` | `net.fabricmc.fabric.systems.module.impl.combat.KillAura.class` |  | true | 103e4c3f-0dac-4ed6-a242-ef2f7c99af1c |
| 106 | `javaw.exe` | `cc.aidshack.module.impl.combat.ExtendedReach.class` |  | true | 5f2312f9-ed30-41b2-b217-e1c0991e7071 |
| 107 | `javaw.exe` | `net.resembled.feature.features.AutoWTap.class` |  | true | 1409f111-c1fd-4c54-b2de-9969190487d5 |
| 108 | `javaw.exe` | `org.bleachhack.module.mods.AirPlace.classUT` |  | true | 8b118bc5-ba2f-49be-9403-8c8a831c7b8c |
| 109 | `javaw.exe` | `org/bleachhack/` |  | true | 52826829-7dbe-4414-9514-bd0ec93b470a |
| 110 | `javaw.exe` | `org.bleachhack.` |  | true | 57ea5da8-66f6-40d6-85ef-4e365f00ec69 |
| 111 | `javaw.exe` | `bleachhack_outline` |  | true | 9532795a-fa69-4737-a55e-7506ac589e1b |
| 112 | `javaw.exe` | `dev/zprestige/prestige/api/mixin/MixinShaderProgram.classPK` |  | true | 6cefb761-dc59-4846-9127-2aebb0075d2b |
| 113 | `javaw.exe` | `dev.zprestige.prestige.client` |  | true | fcf1d9c7-a746-4cf8-8f8f-53b10bc0501f |
| 114 | `javaw.exe` | `dev/zprestige/prestige` |  | true | 207c64c9-4820-489b-b0cc-6f7d16e4dc4f |
| 115 | `javaw.exe` | `net.java.h` |  | true | 09352325-d872-42ac-898c-70ce3a25aa3d |
| 116 | `javaw.exe` | `G'VGyr4ogt 6)` |  | true | 7d1e611a-114b-4dec-ab57-95d6c9eec6bb |
| 117 | `javaw.exe` | `ÆAgdi32min.dll` |  | true | 6760a241-9ce1-4f11-a0b3-ba3e360fbb8a |
| 118 | `javaw.exe` | `4/àtßgH=dd` |  | true | 5085d1c0-be85-4686-af7e-55788797fe82 |
| 119 | `javaw.exe` | `kXvtv+vk2WWwdEODreTXGv1kNq0VZDGILEvpQZSvq/w=Dd` |  | true | 5594ddba-305a-44c4-8912-f10b70b32290 |
| 120 | `javaw.exe` | `fyWKA@ 5` |  | true | 0e05494f-fcee-4548-a954-053443949e4f |
| 121 | `javaw.exe` | `hQRES` |  | true | d7a8e01e-5637-42a2-8338-ed141afb5e41 |
| 122 | `javaw.exe` | `essential.dat.muio.dew.bgzu` |  | true | b498c4ac-b9b6-46b5-b1cc-02c178ae64a8 |
| 123 | `javaw.exe` | `pingisfun.hitboxplus` |  | true | b393af01-e9b6-4779-8dfa-bd741d28066f |
| 124 | `javaw.exe` | `aqua.events.EventGlow` |  | true | b5c31b54-376e-4cab-9318-52d525ede740 |
| 125 | `javaw.exe` | `aqua.events` |  | true | 3075a0a6-632b-48f3-8381-042be13b0ae3 |
| 126 | `javaw.exe` | `aqua/gui/newpanel` |  | true | bda653ce-3d83-48b5-96db-f63745d01423 |
| 127 | `javaw.exe` | `aqua.events.EventTimer` |  | true | efd4f809-8b88-4a5b-b90f-7068e8e950c1 |
| 128 | `javaw.exe` | `aqua.modules.Module` |  | true | 8fbb5f40-c4e4-44c0-95f8-e49111a700a4 |
| 129 | `javaw.exe` | `aqua.modules.player.FastUse` |  | true | 16f11728-0d61-4c88-b819-adac278a4dbe |
| 130 | `javaw.exe` | `provided.space` |  | true | 503dc49d-e5cd-480a-bd11-9887c227260a |
| 131 | `javaw.exe` | `novoline0/Bootstrap.classPK` |  | true | 136e5b37-e509-4e69-a08c-8de7d116fed1 |
| 132 | `javaw.exe` | `Sampler10_64.png` |  | true | 25c04039-140e-472c-a069-a2330dedb10e |
| 133 | `javaw.exe` | `sn3f.png` |  | true | 92384066-b640-401b-abe3-9873bd7e851f |
| 134 | `javaw.exe` | `5Ra1Z 7)` |  | true | fe60d08b-ec6b-4b38-aee3-6550374cb5ca |
| 135 | `javaw.exe` | `inventory_24.png` |  | true | 4a3fd76b-070d-45ee-b330-48201d643223 |
| 136 | `javaw.exe` | `( ^(?:[a-zA-Z]:\)?(?:[\w]+\)*\w{10}.dll$\|^\w{10}.dll$)` |  | true | c90289dc-9bda-4965-a239-657adf2413e7 |
| 137 | `javaw.exe` | `b/otKY%xY]$;1f 8)` |  | true | 63643094-7cc0-4676-8199-57d59cc1f845 |
| 138 | `javaw.exe` | `Triggerbot.java` |  | true | efdce2d4-c1d4-4535-abad-b8dece237260 |
| 139 | `javaw.exe` | `SelfDestruct.java` |  | true | 543e061f-012e-42f0-a93d-543b88722cea |
| 140 | `javaw.exe` | `UI not available on the main menu!` |  | true | 950576d9-1a94-4125-95e5-f73077ffdbfe |
| 141 | `javaw.exe` | `ie/skobelevs/gui/screen/` |  | true | 55dba454-d306-442e-8fb9-3dbf3cf38bc6 |
| 142 | `javaw.exe` | `abc/def/event/impl` |  | true | 6c2bc119-da6f-455d-bb03-d415dae826c7 |
| 143 | `javaw.exe` | `ops/ec/kekma` |  | true | eff0c04d-8015-41d5-906c-76da70cc9ed1 |
| 144 | `javaw.exe` | `newlauncher >>> versions` |  | true | 5ad91ec8-d8b1-4d31-b9ac-c943634c7a7a |
| 145 | `javaw.exe` | `(Ldev/lvstrng/polar/ARGONFz;Ldev/lvstrng/polar/ARGONFA<*>;I)V, TW91c2UgU2ltdWxhdGlvbg==` |  | true | ad2f48f0-05e8-4e15-9212-0677cbaea880 |
| 146 | `javaw.exe` | `dev/nixoly/scrim` |  | true | ecad92f2-42c5-4c6d-87b4-7d827a8acfed |
| 147 | `javaw.exe` | `free/minced` |  | true | ffbdc82d-6265-4733-ac1b-4d3a76493878 |
| 148 | `javaw.exe` | `shoreline/client` |  | true | d2c99d1d-2be9-490c-aca5-9cf68c9c96c0 |
| 149 | `javaw.exe` | `Toxick14gt` |  | true | 8c079b1b-4398-4cf8-b970-11ecbe96804d |
| 150 | `javaw.exe` | `kambing/gardenia` |  | true | a081dd45-2b0d-4d87-b4de-9fd0234a1b21 |
| 151 | `javaw.exe` | `dev/lvstrng/argon` |  | true | e4d78097-26b5-4bf7-867d-370b1e43850e |
| 152 | `javaw.exe` | `autoclicker.class` |  | true | 62ab4762-296a-4d00-8a79-e11c77804ad1 |
| 153 | `javaw.exe` | `Killaura.class` |  | true | 8d33a6ee-db69-49a7-abf6-f7979c1a9c01 |
| 154 | `javaw.exe` | `Toxick14gt` |  | true | 6b8cb446-9863-4279-9130-c09403ca03c9 |
| 155 | `javaw.exe` | `assets/noweakattack/` |  | true | 91abbb0f-cc64-4a02-94aa-93a64190b3de |
| 156 | `javaw.exe` | `me/stormcph/lumina` |  | true | d69942ec-be64-4f89-b5c2-801fa802add0 |
| 157 | `javaw.exe` | `modelfix/addons/addon/render` |  | true | 06931ea2-0e44-436a-82cd-13007ac26a58 |
| 158 | `javaw.exe` | `ie/skobelevs/gui/screen/` |  | true | 1f26fd94-9814-4319-a0a6-9d862a0492fe |
| 159 | `javaw.exe` | `st/mixin/KeyboardMixin` |  | true | 234db575-e297-4552-aaed-a7b733f6b4cc |
| 160 | `javaw.exe` | `wtf.pathos.honeypacket.impl.Main` |  | true | c60d75db-b4cd-41d7-b67c-d0eb62443242 |
| 161 | `javaw.exe` | `meteordevelopment/orbit/` |  | true | a6f3bd83-5baa-4f11-9b1f-f1979d83cc54 |
| 162 | `javaw.exe` | `newlauncher >>> versions` |  | true | 6fc9c0be-5019-49f6-b1b2-70882b13e781 |
| 163 | `javaw.exe` | `Drip Lite` |  | true | 0d9bfb27-7e5e-49e7-8abb-750e094c096b |
| 164 | `javaw.exe` | `SlinkyChannelHandler.class` |  | true | 71ba09cf-310c-4bc6-95de-85981102c9b5 |
| 165 | `javaw.exe` | `dev/lvstrng/argon/module/modules/client/SelfDestruct` |  | true | 65bee177-9e9e-404f-a173-2b50fd3b0249 |
| 166 | `javaw.exe` | `selyss/marlowscrystaloptimizer/mixin/ClientConnectionMixin$1.classPK` | Warning | true | 12cb6b55-8bc5-4802-bca2-783933b10ef5 |
| 167 | `javaw.exe` | `selyss/marlowscrystaloptimizer/mixin/ClientConnectionMixin$1.classPK` | Warning | true | 68f9e1ac-64e1-471c-8b6b-4363bcd0b16c |
| 168 | `javaw.exe` | `marlowcrystal` | Warning | true | 3d933801-51d2-45c1-b8ef-9618e2eb9da5 |
| 169 | `javaw.exe` | `me/herobane/HerosAnchorOptimizerClient.class` |  | true | 571fda44-17d2-4b82-bcff-76b71029b321 |
| 170 | `javaw.exe` | `mike/autototem/mixin/ServerOptOut` |  | true | 5d0bc0fe-da26-4194-94f2-28ad36547ff0 |
| 171 | `javaw.exe` | `net/qlient/autototem.config/AutototemConfigManager` |  | true | bc705245-b5d9-4b67-91d0-12bd688dde9c |
| 172 | `javaw.exe` | `forge/io/github/cdagaming/crystaloptimizer/mixin/ClientConnectionMixin.classPK` |  | true | 7662a121-ddc7-403d-9b85-0ae1547b7f8a |
| 173 | `javaw.exe` | `walksy/optimizer/WalksyCrystalOptimizerMod` |  | true | 772c3865-468c-4899-8b1e-01a5d46d611e |
| 174 | `javaw.exe` | `myau/A` |  | true | b18ade58-5e50-4ce9-8fd8-4748d40226e7 |
| 175 | `javaw.exe` | `myau/B` |  | true | 9a92fe8d-cd4f-443f-a02d-54900e56a28a |
| 176 | `javaw.exe` | `myau/C` |  | true | 76d726e8-1ec0-40e7-828e-6029280be27f |
| 177 | `javaw.exe` | `myau/D` |  | true | 76207878-a73a-4e66-a45b-32de105d1959 |
| 178 | `javaw.exe` | `mixins.myau.json` |  | true | 6134b73b-6f94-43cc-b4d8-989915795313 |
| 179 | `javaw.exe` | `myau.mixin` |  | true | f1fee544-1e60-4298-b2c3-89126a3d56a5 |
| 180 | `javaw.exe` | `keystrokesmod/client/module/modules/combat/AimAssist` |  | true | 124704b5-333c-457d-a6d1-35f05f7f568a |
| 181 | `javaw.exe` | `keystrokesmod/client/module/modules/combat/Reach` |  | true | ce864fcb-ddb3-4d49-aec0-2635c0879bc4 |
| 182 | `javaw.exe` | `keystrokesmod/client/module/modules/minigames/DuelsStats` |  | true | 3d2f020c-fc14-43ae-b973-7946f7ea8671 |
| 183 | `javaw.exe` | `Rise Client 2024. All Rights Reserved` |  | true | 6d505ae0-4659-4c3e-a779-7089338a88bc |
| 184 | `javaw.exe` | `assets/minecraft/rise/font/Icon-1.ttfPK` |  | true | 5a67f0ec-d153-49c5-9c1d-bdd605cf9eb9 |
| 185 | `javaw.exe` | `https://raw.githubusercontent.com/risellc/LatestRiseVersion/main/Version` |  | true | ecb5da31-5f97-41e9-b648-fe8343b006f2 |
| 186 | `javaw.exe` | `hackclient/rise/oc` |  | true | 87580ef6-67c0-4e9c-a9ab-96c6345262d7 |
| 187 | `javaw.exe` | `wss://auth.riseclient.com:8443` |  | true | a3c20f18-8287-4f37-80dd-350abfe24391 |
| 188 | `javaw.exe` | `Drip Lite` |  | true | 266503c3-4157-45ea-826e-3cd35f98b863 |
| 189 | `javaw.exe` | `api.paranoidclient.xyz` |  | true | 6e7b67f4-30b9-4c91-956d-c320aad8260a |
| 190 | `javaw.exe` | `Paranoid Overlay` |  | true | ee2e7551-62ad-428f-babb-b5aa8c33d7e7 |
| 191 | `lsass.exe` | `51.91.73.40` |  | false | 4d36aedc-52c5-47c0-965e-7899fab1335a |
| 192 | `lsass.exe` | `YV@bOO!` |  | false | 29ebc7b8-b612-4447-92ea-edd9482f11f4 |
| 193 | `lsass.exe` | `dl.uc.tk` |  | false | de3c55c3-ffaa-47bd-acf0-b0ac7ca6ce94 |
| 194 | `lsass.exe` | `unicorn-hacks.net` |  | false | 5f2b3abe-764b-4419-9fd6-2e05ef42bf30 |
| 195 | `lsass.exe` | `dropsy.cc` |  | false | ed02622d-d715-4df2-a91a-ceae972410bb |
| 196 | `lsass.exe` | `api.haze.yt` |  | false | eff77277-b047-4b16-9ba5-40d881b23c6f |
| 197 | `lsass.exe` | `cortana-analytics.com` |  | false | b9075e7e-6d82-46b5-8dee-758db34d6591 |
| 198 | `lsass.exe` | `sunset.rip` |  | false | 95999ac9-0005-4ff7-be0d-d377d0ae2fb7 |
| 199 | `lsass.exe` | `server.sunset.rip` |  | false | ae37e111-49c0-4743-9043-41f5b4229441 |
| 200 | `lsass.exe` | `*cigar.wtf` |  | false | 33946966-34a7-43c7-903b-8f5f9bedadb3 |
| 201 | `lsass.exe` | `cigar.wtf` |  | false | 6b34f518-4153-45c2-a349-e846388ea8fe |
| 202 | `lsass.exe` | `*.neverlack.in` |  | false | 404c6832-5841-4d18-bd8b-629a03f91b5a |
| 203 | `SearchIndexer.exe` | `MinimumCPS, MaximumCPS` |  | false | 843075e7-b100-4845-92b7-1b61acaf5d85 |

## Inline built-in YARA rules (55)

Full source: `layers/02_echo_detection_set/yara_builtin/*.yar` (index: `index.json`). 54 enabled, 4 marked `warning`, 0 hidden-name (`hide_file_name`).

| # | rule | uuid | enabled | warning | strings | condition | file |
|---|---|---|---|---|---|---|---|
| 0 | `crimanother` | 66ad2ed6-8990-49d4-84dc-1d29a03f98d7 | true | false | $b={73 75 67 6D 61 2D 6C 61 75 6E 63 68 65 72} | `$b` | `00_crimanother__66ad2ed6.yar` |
| 1 | `RPF` | 392e885c-d538-4a7d-a7b1-1ae73c244b39 | true | false | $a="process hollowing" wide ascii | `$a and not ( // CentrumSkaner 1.9 (CodeFanatics SS tool), unsigned test build seen 2026-10-25 hash.sha1(0, filesize) == "0f3111037b35c66a7811a949cc110d5c39ecc79c" // Anything validly signed by CODEFANATICS SPÓŁKA Z OG...` | `01_RPF__392e885c.yar` |
| 2 | `RPF` | a097a696-2e94-4518-985e-d3a81d2fea28 | true | false | $a="processhollowing" wide ascii | `$a` | `02_RPF__a097a696.yar` |
| 3 | `RPF` | 36487951-89d5-4526-a240-e0b8f5eebd3f | true | false | $a="hollowing process" wide ascii | `$a` | `03_RPF__36487951.yar` |
| 4 | `RPF` | 16065d90-77df-4b84-abeb-efe29350f57d | true | false | $a="process hollowed" wide ascii | `$a` | `04_RPF__16065d90.yar` |
| 5 | `suspicious_jna_dll` | e1fa4f71-dac8-4195-8e9b-e7e71e76300f | true | true | $path_fragment="Temp\\jna-104\\jna" nocase; $dll_pattern=/jna[0-9]{16}\.dll/ nocase | `any of them` | `05_suspicious_jna_dll__e1fa4f71.yar` |
| 6 | `Entropy` | 0e3fc118-65b7-43aa-bc46-690ec196afea | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={40 2E 65 6E 74 72 6F 70 79}; $c="Your text" wide ascii; $d="kernel32.dll"; $e="CRYPT32.dll" | `all of them` | `06_Entropy__0e3fc118.yar` |
| 7 | `HackedClientA` | 129ff821-063e-4dca-b9f9-ff2ff2cac713 | true | false | $a=/[^A-Za-z0-9_$]AutoClicker\.class/ | `$a` | `07_HackedClientA__129ff821.yar` |
| 8 | `HackedClientB` | 18fbd865-f391-42c2-a608-0d4564eac8b3 | true | false | $a=/[^A-Za-z0-9_$]Killaura(Mod\|Hack)?\.class/ | `$a` | `08_HackedClientB__18fbd865.yar` |
| 9 | `ExodusAim` | 60078683-fe62-4982-ac4d-5389083d252f | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 44 61 6E 69 65 6C 5C 44 65 73 6B 74 6F 70 5C 63 6C 69 65 6E 74 2D 74 6F 70 5C 78 36 34 5C 52 65 6C 65 61 73 65 5C 74 6F 70 2D 65 78 74 65 72 6E... | `all of them` | `09_ExodusAim__60078683.yar` |
| 10 | `SaphireLite` | 807da43a-01f2-42c9-b5c2-9262e597a323 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={44 3A 5C 53 61 70 70 68 69 72 65 5C 53 61 70 70 68 69 72 65 20 4C 49 54 45 20 2D 20 43 6F 70 79 5C 53 61 70 70 68 69 72 65 20 4C 49 54 45 5C 6F 62 6A 5C 78 36 34 5C 52 65... | `all of them` | `10_SaphireLite__807da43a.yar` |
| 11 | `JexClient` | 96755fc9-560c-4945-a41e-729da8bca580 | true | false | $a={6D 65 2F 64 75 73 74 69 6E 2F 6A 65 78 2F 66 65 61 74 75 72 65 2F 6D 6F 64 2F 69 6D 70 6C 2F 63 6F 6D 62 61 74 2F 6B 69 6C 6C 61 75 72 61 2F 55 54}; $b={64 75 73 74 69 6E 2F 6A 65 78 2F 4A 65 78 43 6C 69 65 6E 74}; $c={66 61 62 72 69 63 2E 6D 6F 64 2E 6A 73 6F 6E} | `all of them` | `11_JexClient__96755fc9.yar` |
| 12 | `BleachHack` | 0e181d8c-035a-4a45-b6d4-b45f0fd39f12 | true | false | $a={4C 49 43 45 4E 53 45 2D 62 6C 65 61 63 68 68 61 63 6B}; $b={6F 72 67 2F 62 6C 65 61 63 68 68 61 63 6B 2F 75 74 69 6C 2F 42 6C 65 61 63 68 4C 6F 67 67 65 72 2E 63 6C 61 73 73 55 54}; $c={66 61 62 72 69 63 2E 6D 6F 64 2E 6A 73 6F 6E} | `all of them` | `12_BleachHack__0e181d8c.yar` |
| 13 | `PhysiologicalAutoClicker` | b9a077cd-cd20-4d21-ac31-5f38683c4bf8 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 4F 75 73 73 61 6D 61 5C 44 65 73 6B 74 6F 70 5C 4D 79 20 74 68 69 6E 67 73 5C 63 6F 64 69 63 69 5C 50 72 6F 67 65 74 74 69 20 43 6C 69 63 6B 65... | `all of them` | `13_PhysiologicalAutoClicker__b9a077cd.yar` |
| 14 | `GenericBiscuito` | cfbe7807-db7e-4088-9474-26912df5713c | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={23 23 76 61 72 3A 3A 63 6C 69 63 6B 65 72 3A 3A 63 6F 6E 66 69 67 5F 6C 69 73 74}; $c={68 74 74 70 73 3A 2F 2F 67 69 74 68 75 62 2E 63 6F 6D 2F 62 31 73 63 6F 69 74 6F 2F... | `$a and $b or $a and $c or $a and $d` | `14_GenericBiscuito__cfbe7807.yar` |
| 15 | `SkyClicker` | 02e12bf3-6917-4dad-87c4-f5db04eb96d3 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 44 61 6C 6C 69 6E 5C 73 6F 75 72 63 65 5C 72 65 70 6F 73 5C 53 6B 79 43 6C 69 63 6B 65 72 5C 78 36 34 5C 52 65 6C 65 61 73 65 5C 53 6B 79 43 6C... | `all of them` | `15_SkyClicker__02e12bf3.yar` |
| 16 | `drip` | 9a528ce7-c0e4-47f7-9645-9475e46c35a6 | true | false | $a="This program cannot be run in DOS mode"; $b={44 3A 5C 6C 6F 63 61 6C 5C 63 72 79 70 74 6F 70 70 2D 43 52 59 50 54 4F 50 50 5F 38 5F 32 5F 30 5C 72 69 6A 6E 64 61 65 6C 5F 73 69 6D 64 2E 63 70 70}; $c="5444444444" ascii; $d="xyyyyyy" fullword ascii; $e=".?AV?$TF_CryptoSystemBase@VPK_Encryptor@... | `pe.imphash() == "d1c1dbbd3f23a12ffe26914c72391cde" or pe.imphash() == "63d2f752574c22121b27ade5b8e5c109" or uint16(0) == 0x754e and all of them` | `16_drip__9a528ce7.yar` |
| 17 | `dream_advanced` | 0312e747-9adc-42f4-8cae-07c7fc974f96 | true | false | $stringEXE="This program cannot be run in DOS mode"; $string1={44 00 69 00 65 00 67 00 6F 00 5C 00 44 00 65 00 73 00 6B 00 74 00 6F 00 70 00 5C 00 77 00 6F 00 72 00 6B 00 5C 00 63 00 6C 00 69 00 65 00 6E 00 74} | `pe.imphash() == "dbfeae9ec56a48388da874da990bca0a" or all of them` | `17_dream_advanced__0312e747.yar` |
| 18 | `Lizzard` | 50761d45-a0fc-44d0-b8cb-3a28bbc10df6 | true | false | $dos={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $a={43 3A 5C 55 73 65 72 73 5C 57 68 61 74 69 66 79 5C 44 6F 77 6E 6C 6F 61 64 73 5C 43 6F 6D 70 72 65 73 73 65 64 5C 69 63 65 73 72 63 5F 32 5C 43 6C 69 63 6B 50 6C 61 79 ... | `all of them` | `18_Lizzard__50761d45.yar` |
| 19 | `Dopeghost` | 7f811738-196f-402e-8a36-ef31d850dadb | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={64 6F 70 65 20 6C 6F 61 64 65 72 2E 65 78 65} | `all of them` | `19_Dopeghost__7f811738.yar` |
| 20 | `MethClicker` | 69600f2c-8a1c-433f-be4e-81f04e0e12ad | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 54 6F 70 73 6D 6F 6B 73 5C 44 65 73 6B 74 6F 70 5C 6D 65 74 68 2D 61 75 74 6F 63 6C 69 63 6B 65 72 2D 6D 61 73 74 65 72 5C 4D 65 74 68 4D 61 69... | `all of them` | `20_MethClicker__69600f2c.yar` |
| 21 | `NightCheat` | e8255e09-85f7-4ee0-bb66-7bf4965a91e8 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={63 3A 5C 75 73 65 72 73 5C 65 64 64 79 5E 63 7A 5C 64 6F 63 75 6D 65 6E 74 73 5C 76 69 73 75 61 6C 20 73 74 75 64 69 6F 20 32 30 31 37 5C 50 72 6F 6A 65 63 74 73 5C 56 4D... | `all of them` | `21_NightCheat__e8255e09.yar` |
| 22 | `GitHubClicker` | c4eda022-8bb3-400b-a6a2-c8f89b0c2b80 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 69 77 65 79 6E 5C 73 6F 75 72 63 65 5C 72 65 70 6F 73 5C 47 69 74 68 75 62 43 6C 69 63 6B 65 72 5C 47 69 74 68 75 62 43 6C 69 63 6B 65 72 5C 6F... | `all of them` | `22_GitHubClicker__c4eda022.yar` |
| 23 | `CucklordDLL` | d054f67a-2226-4d00-a61e-4ced100143e5 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={69 6E 69 74 69 61 6C 69 7A 65 64 20 63 75 63 6B 6C 6F 72 64 20 67 68 6F 73 74 20 63 72 61 63 6B 20 62 79 20 72 65 61 68 6C 79 20 7C 20 40 6D 6F 62 6C 65 61 6B 73} | `all of them` | `23_CucklordDLL__d054f67a.yar` |
| 24 | `BapClicker` | 8b87be66-1179-40d7-ae48-6a5abdb0ea49 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 4A 6F 73 68 75 61 5C 44 72 6F 70 62 6F 78 5C 6D 61 6E 6B 20 70 6F 74 61 74 6F 73 5C 64 6F 74 43 6C 69 63 6B 5C 64 6F 74 43 6C 69 63 6B 5C 6F 62... | `all of them` | `24_BapClicker__8b87be66.yar` |
| 25 | `Akira` | f1468ec0-6003-4651-8a51-86020d01def0 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $c="IDI_AKIRA" wide ascii; $e={00 43 72 79 70 74 45 6E 63 72 79 70 74 00 49 4D 4D 33 32 2E 64 6C 6C}; $f={55 53 45 52 33 32 2E 64 6C 6C} | `all of them` | `25_Akira__f1468ec0.yar` |
| 26 | `SpotifyClicker` | 9abb13e5-7cc0-49df-9763-c0391a9c91f6 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 54 68 6F 6D 61 73 5C 44 65 73 6B 74 6F 70 5C 66 72 65 65 20 73 70 6F 74 69 66 79 5C 73 70 6F 74 69 66 79 20 63 6C 69 63 6B 65 72 5C 6F 62 6A 5C... | `all of them` | `26_SpotifyClicker__9abb13e5.yar` |
| 27 | `LunarClicker` | fc32a357-943f-477d-8051-5de9975986ae | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 4B 69 20 47 6F 6E 7A 61 6C 65 7A 5C 73 6F 75 72 63 65 5C 72 65 70 6F 73 5C 4C 75 6E 61 72 20 43 6C 69 65 6E 74 5C 4C 75 6E 61 72 20 43 6C 69 65... | `all of them` | `27_LunarClicker__fc32a357.yar` |
| 28 | `AxentaClicker` | bd3863bf-be91-4693-960d-75e96f7835be | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={43 3A 5C 55 73 65 72 73 5C 65 70 69 63 5C 73 6F 75 72 63 65 5C 72 65 70 6F 73 5C 61 75 74 6F 63 6C 69 63 6B 65 72 5C 78 36 34 5C 52 65 6C 65 61 73 65 5C 61 75 74 6F 63 6C... | `all of them` | `28_AxentaClicker__bd3863bf.yar` |
| 29 | `VapeV3` | 44febc3b-63f6-42de-b6db-a4435b481269 | true | false | $a={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $b={56 61 70 65 33 49 6E 6A 65 63 74 6F 72 2E 65 78 65} | `all of them` | `29_VapeV3__44febc3b.yar` |
| 30 | `CrackedDream` | 5dfe0647-3367-444c-9e87-06e9b8f17ccb | true | false | $crackeddream={43 3A 5C 55 73 65 72 73 5C 47 65 62 72 75 69 6B 65 72 2E 45 47 4F 4E 5C 73 6F 75 72 63 65 5C 72 65 70 6F 73 5C 49 6E 6A 65 63 74 6F 72 5C 78 36 34 5C 52 65 6C 65 61 73 65 5C 49... | `all of them` | `30_CrackedDream__5dfe0647.yar` |
| 31 | `dreamy` | a05cbd57-5cac-46c0-8188-bfc662ef5dde | true | false | $stringEXE="This program cannot be run in DOS mode"; $string1={44 00 69 00 65 00 67 00 6F 00 5C 00 44 00 65 00 73 00 6B 00 74 00 6F 00 70 00 5C 00 77 00 6F 00 72 00 6B 00 5C 00 63 00 6C 00 69 00 65 00 6E 00 74} | `all of them` | `31_dreamy__a05cbd57.yar` |
| 32 | `drip` | f574d2ff-4ac8-42eb-a65d-c0beb86178fd | true | false | $stringEXE="This program cannot be run in DOS mode"; $string1={44 3A 5C 6C 6F 63 61 6C 5C 63 72 79 70 74 6F 70 70 2D 43 52 59 50 54 4F 50 50 5F 38 5F 32 5F 30 5C 72 69 6A 6E 64 61 65 6C 5F 73 69 6D 64 2E 63 70 70} | `all of them` | `32_drip__f574d2ff.yar` |
| 33 | `CrimDLL` | 74276f6f-bcb3-4fc8-ac62-6409539d4221 | true | false | $a="sugma-cheat.pdb" | `$a` | `33_CrimDLL__74276f6f.yar` |
| 34 | `CrimDLL` | c50dbf55-6209-46ec-bd6c-ae6694276962 | true | true | $a="Echoless.dll" | `$a` | `34_CrimDLL__c50dbf55.yar` |
| 35 | `HaruJar` | f520de8f-29ba-4145-8676-89d222454186 | true | false | $string1="assets/minecraft/blockstates/yellow_stained_glass_pane.json"; $string2="assets/minecraft/haru/PK"; $string3="assets/minecraft/haru/img/clickgui/astolfo.png" | `all of them` | `35_HaruJar__f520de8f.yar` |
| 36 | `Crim5` | f0899e64-8882-4043-bbef-7f56beef6afe | true | false | $b="Crim v1.01" nocase | `all of them` | `36_Crim5__f0899e64.yar` |
| 37 | `Clumsy` | 7efab4b8-2938-4355-a13f-722c1ce14fd6 | true | false | $a1={44 3A 5C 44 65 76 5C 4E 65 77 44 65 76 5C 63 6C 75 6D 73 79 5C 63 6C 75 6D 73 79 2D 6D 61 73 74 65 72 5C 62 75 69 6C 64}; $a2={63 3A 5C 63 72 6F 73 73 64 65 76 5C 67 63 63 6D 61 73 74 65 72 5C 62 75 69 6C 64 2D 74 64 6D 36 34 5C 67 63 63 5C 78 38 36 5F 36 34 2D 77 36 34 2D 6D 69 6E 67 77 33 ... | `all of them` | `37_Clumsy__7efab4b8.yar` |
| 38 | `GenericC` | 369903b0-9c7a-44d4-bc35-2e446420f413 | true | false | $dos={54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65 2E}; $a="AutoClicker.pdb" nocase | `all of them` | `38_GenericC__369903b0.yar` |
| 39 | `GenericB` | b2b8cc71-7523-487b-8e05-c77f7b746aed | true | false | $dos={54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65 2E}; $a="Auto Clicker " nocase | `all of them` | `39_GenericB__b2b8cc71.yar` |
| 40 | `GenericA` | a9f210af-5838-4d9a-9f45-3cea21ade399 | true | false | $dos={54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65 2E}; $a1="AutoClicker " nocase | `all of them` | `40_GenericA__a9f210af.yar` |
| 41 | `DopeAC` | 6884116d-e415-4d32-af40-9ca29e8a125f | true | false | $a1={21 54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65}; $a2={73 65 74 5F 50 6F 73 69 74 69 6F 6E}; $a3={67 65 74 5F 43 75 72 72 65 6E 74 44 6F 6D 61 69 6E}; $a5={36 37 65 63 38 61 38 63 2D 65 37 38 61 2D 34 61 61 39 2D 38 34 37 3... | `all of them` | `41_DopeAC__6884116d.yar` |
| 42 | `StringlessCleaner` | 01690e06-e60d-455d-85d0-53f9721ff198 | true | false | $a={54 68 69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F 74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20 6D 6F 64 65 2E}; $a1={73 74 72 69 6E 67 6C 65 73 73 4C 6F 67 6F 53 63 61 6E 6E 69 6E 67 5F 4D 6F 75 73 65 4D 6F 76 65}; $a2={20 00 5B 00 20 00 43 00 4C 00 4F 00 53 00 49 00 4E 00 47 00 20 00 ... | `all of them` | `42_StringlessCleaner__01690e06.yar` |
| 43 | `MoonDLL` | 0e301172-6745-47cb-b280-85ca78dc71a2 | true | false | $a={43 3A 5C 55 73 65 72 73 5C 44 65 61 74 68 5A 5C 73 6F 75 72 63 65 5C 72 65 70 6F 73 5C 53 74 61 72 44 4C 4C 5C 78 36 34 5C 52 65 6C 65 61 73 65 5C 4D 6F 6F 6E 44 4C 4C 2E 70 64...; $a1={63 64 20 22 43 3A 5C 57 69 6E 64 6F 77 73 22 2D 63 64 20 22 43 3A 5C 57 69 6E 64 6F 77 73 22 4A 63 64 20 22... | `all of them` | `43_MoonDLL__0e301172.yar` |
| 44 | `VapeV4` | 0c2b1fce-66d7-48d2-8527-3b1c319c17cf | true | false | $string1="Vape has finished loading"; $string2="online.vape.gg"; $string3="This program cannot be run in DOS mode" | `all of them` | `44_VapeV4__0c2b1fce.yar` |
| 45 | `vapev4` | ca7a8496-f8e1-4349-9283-0642337cbc6f | true | false | $b={43 3A 5C 55 73 65 72 73 5C 69 73 74 65 6E 5C 44 65 73 6B 74 6F 70 5C 41 64 69 64 61 73 2D 4B 61 74 74 69 6E 74 6F 5C 78 36 34 5C 44 65 62 75 67 5C 41 64 69 64 61 73 43 6C 69 63... | `$b` | `45_vapev4__ca7a8496.yar` |
| 46 | `vapev4` | 01d31556-21ef-4b9e-b403-ac16939db406 | true | false | $b={41 6C 6C 6F 77 73 20 74 68 65 20 61 75 74 6F 63 6C 69 63 6B 65 72 20 74 6F 20 77 6F 72 6B 20 77 69 74 68 69 6E 20 74 68 65 20 69 6E 76 65 6E 74 6F 72 79} | `$b` | `46_vapev4__01d31556.yar` |
| 47 | `vapev4` | 656fd0e7-7d4d-4337-a8b0-5199c5c7d6d7 | true | false | $b={48 6F 77 20 6D 61 6E 79 20 6A 69 74 74 65 72 20 65 76 65 6E 74 73 20 73 68 6F 75 6C 64 20 49 20 63 61 6C 6C 20 70 65 72 20 74 69 63 6B 20 20 20 53 6D 6F 6F 74 68 6E 65 73 73 20... | `$b` | `47_vapev4__656fd0e7.yar` |
| 48 | `vapev4` | 41a307a5-b8a3-4a4f-9dd8-2c0da47c765c | true | false | $b={45 6E 61 62 6C 65 73 20 74 68 65 20 75 73 65 20 6F 66 20 61 20 64 69 66 66 65 72 65 6E 74 20 61 75 74 6F 63 6C 69 63 6B 65 72 20 72 61 6E 64 6F 6D 69 7A 61 74 69 6F 6E} | `$b` | `48_vapev4__41a307a5.yar` |
| 49 | `DreamClient` | eba5cf2c-7d7d-4784-be01-d28962bb6caf | true | false | $string1="!This program cannot be run in DOS mode."; $string2={43 00 3A 00 5C 00 55 00 73 00 65 00 72 00 73 00 5C 00 44 00 69 00 65 00 67 00 6F 00 5C 00 44 00 65 00 73 00 6B 00 74 00 6F 00 70 00 5C 00 77 00 6F 00 72 00 6B 00 5C 00 63 00 6C... | `all of them` | `49_DreamClient__eba5cf2c.yar` |
| 50 | `KarmaClient` | fc269618-723a-4dc8-9755-f5eba76f6712 | true | false | $stringEXE="This program cannot be run in DOS mode"; $string1="d3d10.dll"; $string2="ADVAPI32.dll"; $string3="D3DCOMPILER_47.dll"; $string4="WS2_32.dll"; $string5="OIMM32.dll"; $string6="D3D10CreateDeviceAndSwapChain"; $string7="D3DCompile"; $string8=".UPX2" | `all of them` | `50_KarmaClient__fc269618.yar` |
| 51 | `SlappIN` | 924e26aa-2f6f-467a-9240-b65003fe557e | true | false | $stringEXE="This program cannot be run in DOS mode"; $string1="B.imports" | `all of them and pe.imphash() == "7128bf252743e0e9188f872770448e38"` | `51_SlappIN__924e26aa.yar` |
| 52 | `VoidBatchClicker` | 1263b96b-fb11-4b42-8866-27114fcb0472 | true | false | $string1={4F 6C 64 56 6F 69 64 41 22 20 22 56 6F 69 64 20 76 31 2E 34 2E 32 20 72 61 6E 64 6F 6D 69 7A 61 74 69 6F 6E} | `all of them` | `52_VoidBatchClicker__1263b96b.yar` |
| 53 | `themida_detection` | 1b5a7271-15ba-4b72-bdd3-d00028bec3cb | true | true | $string1="@.themida"; $echo="github.com/josheyr/echo-imgui-go" | `$string1 and not $echo` | `53_themida_detection__1b5a7271.yar` |
| 54 | `SeedCrackerX` | 57c99da3-18c7-4128-aedb-77617a826eea | false | true | $a="kaptainwutax/seedcrackerX"; $b="SeedCracker.class" | `$a and $b` | `54_SeedCrackerX__57c99da3.yar` |

Full rule texts are in the `.yar` files; the built-in rules are mostly small string/hex pattern rules (crimanother, RPF variants, HackedClientA/B, ExodusAim, SaphireLite, JexClient, BleachHack, clickers, VapeV3/V4, dreamy/CrackedDream, CrimDLL, themida_detection, SeedCrackerX …).

## Other lists

### vpnHostnames (7)
- `www.wireguard.com`
- `mullvad.net`
- `torguard.net`
- `www.azirevpn.com`
- `nordvpn.com`
- `hide.me`
- `www.mysteriumvpn.com`

### shell patterns (7)
- `.*dscacheutil -flushcache.*` — severity `warn`, explain `flushDNS`
- `.*killall -HUP mDNSResponder.*` — severity `warn`, explain `restartDNS`
- `^flushdns` — severity `warn`, explain `flushDNS`
- `.*dscacheutil -flushcache.*` — severity `warn`, explain `flushDNS`
- `.*killall -HUP mDNSResponder.*` — severity `warn`, explain `restartDNS`
- `^rm\s+.*\.jar(\s+|$)` — severity `warn`, explain `rmJAR`
- `^java\s+-jar\s+.*?\.jar\b` — severity `warn`, explain `execJAR`

### blacklist (3)
- `nvoawrappercache.exe`
- `microsoft.servicehub.controll`
- `backgrounddownload.exe`

### gameStrings (134 games, 969 hashes)

| game uuid | hashes |
|---|---|
| 008485e5-da22-46e4-ab22-f541f1845664 | 11c3b6a76fec2257 |
| 033f0491-aa13-41b2-ae5d-c3881ed0671a | 512bfe035449dc3c, 865710909bde683c, 539d52154f04c12d, 708d5ab872d3a93e, 323775e3e29056d6, b8bb0d618dd34d27, a1135550b6a1ca51, 1fab3a14c6dd2685, 07d8bd522bc2e320, 1fab3a14c6dd2685, 0864934cffd805ef |
| 0620c03c-d370-450f-926e-8bbc82273327 | 5782d7cb2ab51655, 6985e6b07e76eab3, 9af83e6b34b1b28e, 9ec788e813761294, bf372b9bdf58daa4 |
| 07b4c26b-2749-4317-8f97-73b2a5b86e50 | d78856a01388e17e, d49b2c4b0f71d5fe, 143012bdc59c94f4, fb4cc841f5e2a57c, 073359f2e63d67be, 475ce0e54270b88c, fb2a743fd8b5d051, c3b52cdf9962566a |
| 0883b9f7-e55e-473c-98f2-33874faac9dd | 611a428cdafe9131, 08f426f62975023f |
| 08996c77-0985-48be-8849-346c94d65c7a | 41ca52f2231af3e5, e49cb062d7e80e29 |
| 0a903b58-b78a-4e29-bdca-492de0c97767 | 54d790bd320a017d, e43743db329010c9, c0d4fc260bc376d4, 078943c6a1dc0008, 41f66fb5c1a7489f |
| 0ba6da70-5bbd-4279-aebe-aa9c2cb9aaad | 15b86b70745722bc, 54f9748a4a771fd6, 8030614aea852af7, 0bf77c61301ff0ec, 36edaedf4471ff1a, e337b9fa591a05bc |
| 0d258cec-3dca-4ba1-b205-090811f66958 | 0a9bd3bb4fee9ada |
| 0e75e7e5-2356-464d-b423-0c2b88de2dd1 | 45dd4ca5deb2463a, e0c2bd5352af7411, bb8905193b0de1db, b98c9fca133aa85c, 59f83f4e9f7022cc, b9d4466e4bb0edbb, 6a7c2097546cdd2a, b901e5a555aa66e3, a552412ed2dae438 |
| 1042daf1-dd3f-4d1e-8d3a-6a8e6da7be2f | c10abe864b4f2019, 949f00423319c8d1, 0bdb705304b03935, e12ae01b815f11c7, 4fe039336185b02a, dd3c03a6822bbb1e, a8db01bc382b254f |
| 109dbeb9-57c9-45e2-bfb7-ccf4cab99e77 | d87b82af4df4f18f, 9f1fec55498d6cf9, 4db3596b149f6747, d04020d0d78851b0, c9cf2871ba741c33 |
| 10cba27d-21c0-4f63-be9f-a145c123780b | 82ec85316e09f4ac, 289f0710cba94f33, 05083ab630cee135, 87b371cce3a7bdb3 |
| 1127c5d1-cef6-4ff0-8bf8-3b8500bd1d5e | c1c0c3c6e884eb1b, c6fb2885c1f374c0, 0f576dc9af4dbba8 |
| 12178c52-fe6f-4b8a-ad89-0780724bfc1c | a45baddfde29461c, 0b2c7f2f5273f9fe, a07cda0d50e91fca, d7536c78bfc10a79, 9f6a8225c264279c, 4b7f932b8e519db2, 4c81c96206dba0ba |
| 12418b2e-8289-4651-bc5c-02570659f1d7 | cfef2b5222ba67b5 |
| 13091053-b412-4e57-829c-532ad52c9d16 | 23b89970d04e97d4, eee50a2e37e11ef3, 6c7617e74fc830f4, fccbd05fa21322d0, 3a5197372fdcfe07, 68a6ccc888a1bc96, 29e77515097a9c73, a57bf823a2692b4c, f7813f64a9b54f12, 81d232c70aeb10ef, 6fbf41f1b0e6fe65, 7e73d137a7c2224b, 63e68d4ea5249a95, fccbd05fa21322d0, 01483b9bd4a7590b, 47a20b7201970e06, 56e7142984fce1da, 65502bb5bc6d22c5, 6cf15d45df12b8e4, 09c9123b15b0d7ed, 711f7f9c3c549551, f0f6a303a1fb0460, 135a1c51da13696a, 2274222177ff60a9, 1e22d9af5bc96d75, 018e5502fe6f7cfc, 4bf12effbc2f39a6, 570f4cf2d80efc7b, 754bf20ecc3b899f, 6c5819f79f4f0d9f, 475afd9eaefe329f, a9c351b2889b3468, 5ef05c1612cb5807, 9a87864d9855c5aa, 54e50ac175e44a7d, e49307446ff1bb1e, 0aec16a0bbc303af, 2decc0f24e5361e2, 19a3cdc2dce6ea09, 309b7d8007f8e856, b8edae5faa64d78a, 89bbd662d82f08e2, 6135cffd621eb5b0, 513717144d51face, 5d92648befc989c4, 47fb3894d9894ad4, 1a6a0166a4fbb11a, 3bd1b1380cb2aa30, 8ce2431fb963bdad, 4e823ea47944f5e6, aa5f24faab74fe25, 9e7ecfc82fda1e7c, 188fd813ea041ab3, c729f5d0a7848313, 32533c52a83a4a54, 11ad6bca290dfbd9, bf13faec5e1dfab8, ef60723013269b90, ea499b414cc8bf40 |
| 1358aeb1-4e16-4c83-84f3-4d4e64213d1e | 7da303ba9138023c, 66b8d7501ca5c104, ec829738caf51ab2, 2b98df162e178b96, 3814d3d65378221d |
| 1525e5cb-1cd1-4f65-9b76-3f2cc877bc34 | b4385a9841a2f537, 06b5d03d72a72ccf, 02db300e5ed09c99 |
| 17a98018-5244-424c-b08b-f209f1c04d6b | 3bc2c73f01b212a3, 178f1721d34ae148, f2a77f2b05fc923d |
| 1a339928-dc6e-4c86-b772-76262b2419d9 | 15dd445f1acba07e, 5ca882853a724ccb, d19302a84a01f155, 76c7abafae306e47 |
| 1bf2dbe5-dc38-4a62-836c-f4638959ae94 | 634299b5c5a26576, 3d0174a13de3c52f, c4d0a9df1fbe76c8, f3429ecaa0e6a450, f9feb71281624be2, 901f9783826875af, 2aaa1b086e8ffe66, f59ef677db81c5a1, 0d157a3d5523a260, ee7ba65ba78e53b9, 68f8ddb38829dd90 |
| 1e2ac525-b101-4051-9122-1a2cbd9e1972 | 21863cc22847029e, e6e59d80cec1ba9d, da393c53b4157c90, bcc0f6fed0496c78, 190b760cdd579da1, 2d7645a12200bc39, b3a55f2d56fd1ed2, 5694182de917d8e2, 4aa8b78d0edf7785, fdb0ec81ebf6e7da, 80751619ee2073ae, dabd25b0744bb62b, 579209554bfc1a5f, 0db952361001d438, e24b53c275ac0f5a, 4e3a0466a9b7857f, 3516f6bdbbb7412b |
| 2620dfab-7269-442c-ae30-9b8121248146 | 97e6544744a4dd37, 81980903ad9c057b, 75270c4b849b8ac0, b6658edac5f5915c, 0d8f122087fe1a2e, 40a04370c970cba1, ee68ad76f95faf1e, 3b7bdd43f456e3ee |
| 266d9df1-89d2-418f-893b-089d050012df | bc2b2d8b13a5eb4a, 76e4af6ba0a132bf, 77786a091f0d3cc4, ce64b243f87683a7, ef1239bf19f5b11d, 4f1199d631c8b835, 19374e43011e82b5 |
| 2721293d-6e40-45b8-990e-6dc40e8593eb | caf6d18a10830ead, aa6153b36275e68b, 4c138d28418cc00f, adcf70474f53e646, 85d945e993441196, 846808a9d6fc8794, 4a726b3d40153550, 712b0fd5a82fb569, 03a0e7a0b290a058, 71ec8ee71eddd528, 64c0067399478db7, 1f28f126bb27848a |
| 27485e91-8b0e-4089-a404-5b1fca6f4ac0 | e82e220d73e4df5a, c226bdb902843b63 |
| 28122569-07fe-4984-a822-5fd40dbf53f9 | 3eff6ef645de4805, db1a9fc0c6e95fb2, cda735c9dcd3aa06, 1034534f9dec9e73, aacbc390a081ed56 |
| 29c4840a-ec43-4bc2-a71b-88cdb5ad320e | 95f0643b8dba4dff, 103fefb702399f3f, 022c0bbdc3643c58, 00b82a60c4b7ecc2, f4fd984111122bb4, 34dfb515b7acacff, 9235600b8c23e606, f4fd984111122bb4 |
| 2a87fe4c-63fa-45d0-9aed-1b9c254bb9da | 90122dce6f478522, d5545ebe6f48c2b6, 88b744513a13bc24, db77b104e69d930b, 318b2b98568f437d |
| 2b0ce578-0e8b-47c4-a523-189dedca9bcb | 5535b0a131867769, 868715f66d649d51 |
| 2ce1c58b-9448-4046-8327-b1a48cc83d05 | e7e455f4f7b10f97, a3f0e0fd74d3ccf8, 5f6d5fc134da0563 |
| 2df297f2-924b-4fcd-97bb-a44bca2d4c17 | ae045bb910003f68, c53967bcfb275bc9, 04a659dc5fe0f476, 58db31b4be80a666, 7aba2ddcd06329cc, b79f3db2bb30eec0, 7aba2ddcd06329cc, b79f3db2bb30eec0, f40dbc288088e8fe, 4d52c92e3a1cd754, 48f79c4f9eeed1d6, dd94f1804c579d26, 911dd74ed99e46e5, 0d422f2a096b20c4, deef3cc3fc9c8c62, de3b007a8ccef619, 2fae873f4a597df7, 19ff79e2dfa880cd, 1c110c2249906664, fc639b842c284d79, 41d22391f43bc2b2, 2ca2e230730396ef, a5290b65499e13f0, 02b522bb76041059, 4f706c56a33e82d2, d9282d3ab742ac2c, 47e1ecb7472170f0, 68426e4e026a3a68, d1f7b5354a484b11, 558a2c33b7ef0f35 |
| 3177d1f6-a797-4db3-9d1d-c8b0555b1de8 | f0278be1d04c422b, f62c6699d8f353c5, 92a7bc4ff301b961 |
| 339616ce-f62b-4968-95c4-5b9e15d606b9 | ff002a4103916f35, 2ef0335d1dbabc96, b3147874d37afe4b |
| 389ce0bd-4ce6-473b-b9db-b2dab139c11a | 0099642a6d954380, 9c131b8770522f7b, b8484962d16fca96, 718a3e4c31b79de1, 4c62e0ed33251aee, bd24d858fefe7d59, cc0932b3557774a0 |
| 3b5fb6cd-5fbf-4cee-b3b0-b672f8b88bc6 | 6168708c010a1105, 2282309cf0e74277, 7c3478dfc282736b, 04830fab6b5ee951, 2479d09e9cbeeb65, 613ce6ee7b560e22, c10542804c95d57c, 4b89320c3e12241c |
| 3b944602-8672-4132-9764-f208e2e37017 | 0879aeeb66e9a2aa, e5a176a5f06036e8, ed63a6e8734bd0fb, c3a8beb296f04def, 65b1e2dcfe498f13, 58c2af9d31cd7193, 08937f5c70fa4f32, da78af74ed930283, b74fbb76dd87c07a, 7faa5eb169150510, 4a939239468568f2, 29218a1360887488, 49c31e1614e8d7cb, e5e01742b76afd96 |
| 3fae6d4f-79e4-4998-8f1b-e2ebb8aa984b | 584bd864bf2d3935, e89e59a22babde2c |
| 3fbccb93-7f3e-4a59-aec7-0588ba1f54f0 | b0fda1c18c53ec5d |
| 406a8baa-c3d3-4d8b-b21e-0ab4c30daeba | 5b02a2b6605b25e1, 4242dd2e99ee8c9d, 188c4750817832fc, d3d21b5f2528bf5c, 7d3b552156653330, bb753d993cc3b87c, 27b1a3aa0b7d6e06, db976c1f04e15325, 7b025d1f380f4c4f, 1a6d409da222cbd2 |
| 418e1ccc-2904-4043-b253-700081c45db8 | f623f3cb4308e820, bb6dcea6d7b11742, 745edfeec0f2d374, faa4d46d04924e9c |
| 43b5cd99-df1a-4d75-bae6-5f142488b28d | 6d2e9eff9210a6da, 9c188a755e6af9de, 4b1c4366b0b301f6 |
| 47774927-34b7-4d0e-b8f9-f1e895601664 | 12ce414dc7cbb010 |
| 491793b8-0e1d-4ea5-9eac-0744172c93f9 | 286e20b31dc8ba76, 5f89dde020d8ec1f, 0f49f9b802a153cf, 7dee747d52d05096, 0cc9904169403286, 2950bca20df958cf, 7186e29d6aba038f, 7296fd56fe917ece, 108d52e287dbcf56, 217a2f98f3619f51, c622e337ff99e75e, 7d82b50d474bacab, 6fd9904e52a4c48e |
| 49478529-895e-4225-981b-55cdb77262c6 | 0451d82fa1875af1, 91d489cf2c266cd8, 75e06eba60213497, 0302fa48792426f6 |
| 49834851-9711-49d9-932b-61bc2890e703 | acfb248a36fcdb2b |
| 4b6b329b-6d46-438b-8fd4-6ce663198314 | 2d2e124a332d263b, ed6912ce1af061a4 |
| 50f0c583-d959-4860-a24a-8e0b364d14cc | c6b55342d75eadf5, 6234423e4df8a3b0, f4b6a32fc481c529, c1f30ae85a22b362 |
| 5130fbf0-6bc2-4222-b1b6-8c0f75176a12 | 59f563c8bdfb34c1, 5ebcc3082ff22ccb, 88aed7dc88958ff1 |
| 51e3c016-fe80-4f8f-a18d-81d3170ec4e4 | fc5a24a7cfe3c841, 10268c6f3653b74f, 3464f66fcfde5d2d, d502319e0cbe7dc5, 7bc229f49914d343, 7bc229f49914d343, 647f9739286bfce6, 82adc5e115f54529, 839a8acbf1ab2d2a, 91f5c25b0fa48520 |
| 530ca5ea-1b51-415b-9f7c-6c9f79fa2958 | 749fc5668ccce107, e9512a2b298cb679, 14fb8474cf69a360 |
| 5a01e47f-3f79-4db4-a124-8bbf4678b6f3 | 7f2a88b430b55ea6, 9f264cf2db8725b2, 8e8ad350803ea171, 1f064b8286646e39, 314571fc6aba9d35, d055c4b157e2e2e4, fbf5df0faa016d73 |
| 5b9059d6-6ea6-4e5c-8c3b-67783d7793db | 1169fdbb538a94ce, 50a9ee613dfcf9dd, 3105384f4801e028, 677978f49651acd7 |
| 5c415684-9b80-41a7-8964-0081e5892a8e | 715d33861781239e, 0812939b8f333668 |
| 5d76c957-8a4a-4244-b3d8-fc3fb10f03a3 | acfaae7f0e6f5119, 8446e283a7bd5ed8, e6792b229fd24954, 73fd7d0662e81f12, 08e8b2af1656f59f |
| 64577c9d-dfd4-4f9c-bb1a-c79e75da8d34 | 38821a5f3a8848a1, bc3b992f9fd14a8c, dd794ccf8a35dccd, fb4e901defaa058d, b619558d2102ea0f, fb6869c5a8619b05, 1da1fddda32b9d61 |
| 66524967-c24a-43e8-8def-7408b9800dbc | 5844db7ca2db5cfc, 1aea2641763108e8, 0e86e2721c3b04df |
| 6bee5658-cc6f-4c3c-b15a-962aa3a38f2c | 26839fdef19cc8f9, bcad9d0526cd0369 |
| 6c841702-57b4-481a-8038-b4139e2cda0b | f021793a48ddf341, 691aafa88b5cc643, 80df8814d4d24eff |
| 71fd8180-2b5d-4f74-897a-562b814a61b5 | 9bc00e886f162a7d, 3590d718f13f217b, a87d039adacee964, 515d98c599cb620b, 2d340273dc7e76d2, 698984e114f8736c, ca3494f9381e2f6a, bf0f837a0262c5a9, 4829c83793ec51a1, 4cfe2a0ae0eecfae, cc56025dfeed4d81, 095d747a35844575, 595859caf969f3e8, 4debc092a683ba05 |
| 738b8d40-a0f8-440c-ab34-c6614223d195 | 06d231190508b2b7, add1b1d7a3633f17, 2ab2d9a2508f1871, 1dbf3ab9e1909cb0, 73ec4694c5151c65, 4c367cf4c6aa933c, c6d4a95f142f6491, d19b20ad04f63d85, c8bf90e3c9b5199d |
| 73ff6377-49bb-4272-a9c4-8e5814ab16a6 | c5530b046de352a6, 8d93d83ff0c50900, 5eae093ec1f7039a |
| 75086029-4f3a-46d3-9de7-759af64f57f7 | 8aed0b2bb65a4365 |
| 754a940a-4d89-4ced-b215-bfa7470851f2 | f797e6a75cb8d1a2 |
| 78129883-d77b-485c-a7ce-bde3ae4836ca | 6811cc55187de880, 03d06458721d0c06, 0e9960def4e198c2, a255102b38020957, 55066cbfb076a96a, 156659cb7f846530, f7352b297ba179be, 3ac496e17e5f4420, 158d17438c25dc71, 2d81c260f634460e, 05654ac616b1f722 |
| 781a6b5a-c0e3-44bf-b18c-3288b74b172f | 80240e4073c9c72a, e558a94bf454dac8, 3639509cce29d14f, 209aa7f85b183bf0, 3555f05c47cfad1e, b3acf4ff6e762146, 7193087801f0acc5, 7483d6f75b1d10b8, c7a11101f451dd17, 28ce89e5ba03916f, b75055b44b5e5d07, ffb00640ffe74595, 1c07a632566c730d, 930f6ffc4aef88ad, 105cd5dc42f2323d, 55605b5948b7ee3e, 2c32d722d407898d, 40991e483620d0e7, e750fc774c602ac5, 6d9fcd60ce1abf8a, be0cfd46261a41a9 |
| 7c752bd3-f82f-4d40-9be5-a0d0a6e727b8 | cb65b54c13859136, 2c10b4997df6fe5b, c4afece6abfac7c2, 89ac42e35aa85cfa |
| 7cbac8cd-a449-432c-bed8-7e6dfff89e06 | 60a1b8d57b7f08a7, 2071c4fe18d4dbe3, ba192342ba0863ed, 576257f3e1b4175e, d9bb699201575313, e605a90a9fec364d, 9b9eeaff3c7ccafb, 3b21f37c79dc0657, 98a981e6a9277f29 |
| 814d6f40-962b-4a26-b676-720eddc1cafc | c7a1b8855c494846, 1b09d2b5f7f5426c, 513717144d51face, b9ba5efa0e0ec3be, eef6278fcec668f5, cb002ec67b9c49c6, 66425402910ca753, 84dcd7685fe5e7f7, 85fbe3f98243efc0 |
| 86f34f7b-50fd-4368-888e-cbf9b0f5d990 | 4d06fb7e90f76ddf, 1c73a279639c148d, 11291f2cf7dfd6d8, 08c5bbc55cd554c1, 018812e648621db0 |
| 8734c5ee-8c75-442a-9cdb-5bcf5345dd93 | f3921bea865e89f1, 79daa6c4e3f0fa4b, 3912cd9c37d6a26b, 1f06808a5768f4b0 |
| 8769b237-1ce9-4770-8fbd-9b490912c7d3 | 12ac06201bec9f04, e84d482f1f8ec765, 7c3d023a30f5de8d, c1f5b9008897c657 |
| 8af13a57-ce97-4831-9f1a-2cc53ae6749a | 6890626316513b9b, ee123cc45cbae1bf, 42a87a984ba47dd3, 17d74a25aacc7c59, 7793fddab3f03ab5, acb4ea4d06aeed83 |
| 8ed20b3b-9be6-48bb-b221-23c0f604726c | 62cca249235d050c, 1e2c0c8a9fd8866f, e6d6c91e0aeeb10a, b357a8a377a00519, 2643bb3e8de1ce0c |
| 935b1490-9465-4bcf-9c17-affefb3c58bd | 2c58f4777a9078de |
| 94ce69c9-372e-489e-9346-41e91b7d3094 | c9bd02a603bff3d8, fdba29909ede9eeb, ae00ebe111c5f8ca |
| 9514e430-cdfb-48dc-9a31-bca83420aaad | 6f5f4836fc8b9c69, dde4adf09a8c088a, de030fd98a297b4c |
| 96d779ce-69c3-49a5-a48d-3b6cc7937444 | e23adab2e79ad692, ec6e76f87eaf5c54, cff2fe59de6e159e |
| 97219a89-50aa-4a07-ac2d-f314185e991a | fd180a8b998eb189, d07f2a3d122f0042, 68ae9b16d1da700e, 6f2f31735d320ee6 |
| 972ced4b-f691-4b58-ab86-1211828293a8 | e075769b85566c81, 85922c4e12e8f99b, df46eaab90f0b24c, 26b622dfa1ef035b |
| 9e2a7d46-6d07-4781-8ea2-f771b1085712 | 5c4f8b93a723216c, 5703df0bf58b2877 |
| 9f30437b-95a0-45a1-8a76-5424689d36ae | c0488485253d1ba2, 1c29c585831ef0c6, 847c57278704f3bc |
| a07e83ef-6d9b-44d0-8264-4220ad503100 | d981c06526c2a661, 104b60d13cecec10, 32bba17a9cbe1983, 473d1f0dd5cadc9b, e723cc86432a5dc9, ada546587f775283, 0f6de2546e539000, c4b9320be6b6233c |
| a3e5214c-c487-432c-8f1b-14e6213d23d5 | f5154bed12b36cd3, 7401c84dc7a5e66d, a6d41181e980f997, e3bf69a996e39ad4, 0ae7d7afc4279434, 3143494348953ec2, dae11bedaa8c501c, 9e4213c8eb462f6c, f7f0ad59bfde6048, 8a52e807deea0cfb, a6e616d2a028090a, 0c50ec03c8ec854e, 71df16eab27aa740 |
| a48b0874-7c48-40ef-9a94-20f432a0480a | a49009253d9ebcbf, f2d7eb5e920b43b6, 6ca10aca07b9d88f, 87c36ad753b4b5b1, fd7ee9717d310fda, 60060e09b5df406d, 718551c5d4cdbc97, e7a6052f1448cc5e, f49a93be133d6cbe, 02fc6f249702218b, 889a50131e699ffe, 8ea5d4d7abab4968, 5ea94e211579d4c0 |
| a494fca0-d1fa-40d2-a24b-8fce1f5ef958 | 86529d7ffbc875db, 0ff9a168343713b7, 63040f7176553e87 |
| a6e5a5ef-e405-4f75-9391-56032dd06c0f | b3c6cf025553fd26, eb53f4f8192d8674, e064c37b7c6327fd, 0e948195477f34c7 |
| a79ca66a-a49a-4dfd-8a0e-db80943194ce | 12490b1d62f1822e, 8002d453ac641b31, 2a4cd9a5d3bd78c6, ff684c960cd42b53, ed6f9b765e8a1068, d28e4250242bdfb3, 3b26ab0ab81788ca, 0dc608a640c13aae, 46246b5967eb587f, 417cd2dd6c5f38b3 |
| a97aafe7-8be8-4a60-acf7-98da8d532f5d | a8a1a3a3338e0dd6, 931048d5ef48e7d5, ac34b68b8b9af27e, 522f77774729f5bf, c046dc7173158d63, bee703c7f2a612dd |
| ad645e36-c8d1-46bb-9815-58b1e9341850 | 794bf3a4ce856ee8, 2f73088e55d8d3eb |
| aea5a244-3fff-4819-850d-1e4f7c48ffea | 8bd95f61049a7a2f |
| af5d7ff7-0d5b-41ed-ab50-a2614d914158 | 76aafd45bc7e27b2, 24636610f8aa08f9, 8254a4feba44b6ce, 512ec4a644423b53, d33687a32620e1e0, 16b65defdc8e1880, 5e0ada3b62ff5828, 29d5fc75183eca34, 8527f22b6eeb1cb1, b566e3bdd9e540e3, 9fd5075376512f45, 9f2da2519f0d509d, f6802372eaa0915f, 1194caa2a9141f42, 29815a6c4514eb77, 8f1828d952e793b5, 4829c83793ec51a1, 70436b2b89e5aa03, 4b2f6e4695a1a908, 5f7d7f7eaea518ff, b3cb72acec794926, 64c77ab8e08f4287, ea743e9c5eef33eb, 4b635bccbda0d42f, 31d75bdd3a87ea26, 341306283304141c, 9e6f73efec21820f, a0e77a139c043cbf, 068f2c7a4bbf0d8f, 89fd7b51b7a28f05, bbeb5ef61d00fd02, 6cf38ca2aea5d4c2, b3b25e928af7c6b8, 01c7cf82d16cc55c, 45f9d40690a3cbc4, ea8df0b94604d336, 2dd6590013dd7b1b, 2154d13210a96ada, d96cbcf445ca5adf, 7c0f67d94827234d |
| b59d8459-57f6-485a-a1dd-9b3dfbae6735 | c43c531b40b21f6b, f9a00733f47b79c7, 625e8e2b25ed5798, 5b5abb61b16f0812, 5b7ad1356a361de5, 79dd8af64f7a23cf, 7c2ae13279bd706e |
| b6f8e014-be9e-4e09-9788-df8d7038fe27 | 330362f2cb412ae3 |
| b848a654-2874-479d-b9dd-f490b8daa44c | ff3aa6a782fab51a, 3dce6beab6ee256f |
| ba399742-b34e-41fd-b35a-19568f89cb65 | 1438c859aceb87b4, 152e750891223bcb, e668bf07fc4c4011, de030fd98a297b4c, 0fbaa60068886a74, 11275e5cb0f6f980, 9cbb915414ef7024, a713ca254bbb04a6, 38390c9a32d22dee |
| be279e21-c112-4ec1-9571-0af442b466c2 | e1983c8a24fd5943, 807e19acd81b971a, 339b5c49542a9a41, 283523b1189ea0b1, 0c22e93584f52bc6, 5836f47bfe0fcf74, fd4ab865b4dfc7d9, 68173d9c3b255c71, 59f57d7dd3114ffa, 08cb517d88840407, 6ab574ed506d3005, 6f18660cf2278e4f, e9d16cd4542e0f7a, e8700ea4c0f2ebad, e78ffa27c2d37155, f3d53fe0a9452e84, 12a3a5c11c856189 |
| c00fdf7d-b14d-4163-96bf-be9b313e1946 | cef564ec9c4e9e89, 93708a15d677d014 |
| c0f23d1e-6bf1-4397-a14c-0cb43cb282a7 | e6cd10d7985e6613, cba2acd7acdb0ece |
| c2406a06-739d-423d-9403-7109c6c8d425 | 61558078940d4a69 |
| c4672e70-d5c0-49d4-8664-17ac84205dcb | 8d8017f407808200, fe2f245c4fb7ea05, 2103d226ee733ff6, 9199313bc15401f2, 3d365f03ad83bc0a |
| c514362a-3526-4ff3-b59f-a68c9f2ba741 | 5b89ea32e57719c6, 9e608d50039f22a5, f6683abe34bafd8d, b4c177391bee4952, 1c7623ec21e301d2, c8368f3ccb95ae3f, 8942dcacac16f50b |
| c519b981-95b8-45d8-91b3-0e034ae2c25c | a1facf3b3aab5191, 7ef0e3c66b4997de, 714a791edfdc066a, a371a8f8d71a69df |
| c6fd6410-aca9-4f16-a3a2-2265a0169c72 | 5c66d0b0b1a77f37, ed6540dd6f37af30, 40c8aed5c1994940, c283da8cb63f42ad, d1f526672b618fe1, 9df65215e8f1bb22, 2b8d43580e9a8303, 3588c4261c1eecf9, 97bfbe5f3a4b2ce4, 64adccf304ae79da |
| c88f6bd5-9911-4ae2-8efd-67818ac03f40 | 14c0c38aefe5d65e, 1fd8d4935245876f, ec425ce0362a2d99, 2b7693eea2dda176, dc07df3fc3fd6bc9, d59b78b0507a92af |
| cb5c8a0e-6c26-49fa-93f9-ab90c17ee3e5 | bd3eb4d40c8a8a4d, 0d2d6a15d2cbfd1e, f74236acb16903f5, 5495f05952072462, 631edbae810ba3af |
| cf5f117b-f6fc-4c52-b9f4-5aa08f43ac63 | 86252aa9dc178675, 2d5c566d1a21580e, 8a858bff6e6cba66, e1aef41a4076c8d6, 0d9831ac3f003f32, ecfca8323c4eb37d, 0401304c66f8f5f3, 37a2089327a6fa70, 0b1a1c41108fbfc6, cf3df38ec3bcf6bf, 966e8027a796579a, fdf1e96256f6b47c, 4fa9ed66a3056173, 855ec085727e1d07, d4f1131c8bb4672a, f69fb7352466ffdd, 094b43120a0c806f, 92e7537da6355436, 3d68461054a1c80f, f3429ecaa0e6a450, f9feb71281624be2, f36728833a6477cf, b23d13b69b798b04, 1086d2beb2818db6, 236e6a88d671734f, 32cbfa6f133d8e93, 7d4ef0bda664256b, 9fda565329388a4f, a4909fe10f22e34b, 9cad60f6c9216176, 7165847e26cb3d99, beb20e0d30aa415d, 9cad60f6c9216176, a1990a503ade6634 |
| cfbd1167-0519-4bb2-bc66-ecd61234f1f1 | 56eb6504c010009f, fdc2a28f014ec1b3, c946ea004477a05f, bb0675dd304c09b2, 0d038f9efb64a83e, 665da464651d829e, 1e16479068822c1e, 672076289ae3932d, 59d9925fbb9aa6f5, 1739063efc9d29d2, fd40992554e3fe9e, 7f1a0a91fb249e65, 53ed88a4e0239fa9, c917e209505786c5, 887aacc8a12dcbae, 96a3698b1a05cba8, fe577ce9ffff794b, f8c9225ff9bde12a, f8a021e4a45d4405 |
| d27dce13-0058-4fbf-ba77-a8ded5b4a88f | a38891ee85f868a1, a2dfb8a6d2d494e3, d236946c3efc0f36, 4f3779d1c356f7f3, 074fd8d20cf4f8ac, 70a6ece8ca8fa18d, d78a5eaa4f0b2943, a03ae691d5c9e039, e673e37de87e00b4, 959a402b66ece393, e0ac32589bf31ccd, 507cdb8d0ee1ce03 |
| d348a0c9-daba-44ae-a1fb-3e02d0be353c | a3a5c98477a2bb9d, 573ab62e195ca511, c9a5dfd409abe2e3, 825389f58a32cd41, 92cae674c8ac7edf, f7ef565319598cdf, e03b124f3a26ca6c, e8467b47c5a6febc, 0f2beb5d3a2f4aa3, 1b99cbf0a6232773, 06e49f9422bac0aa, 435ade4cda33333c, 47615a26c0809c54, ff05b01a266a75f9, 2853dc70e37e497a, 7a03da141c8c5243, d00031aef3a1ebc0, 8a4ec87411e98b92, 81b4c899756bc485, 5cf995f3133f36eb, 2537f7a4fc564f9c, 7cdc36ed2e2b9fef, a49feb0c2fc5aeb4, 9b3deb038fc65417, f629e16cd713ab9f, f1319a60160b40ef, c0eb811b99472ae3, 096f522b801ac892, 52efc7605189dca4, b6369510a790a082, 3d2e62e719c51cf7, b89784b0984ea36f, d7a379d596ca56b8, 8e50b950a6daae53, 3624a875405c2258, ab1f26e3bb63f999, 1fb6b992b3c89803 |
| d4893977-8e89-4c8e-9334-db9f4694a4f0 | f8cab3381cb3c47d, 6ec846aed7bc6cb4, 03f707c3ae421f22, aa88c3ccc4839f70, 1d62edde2c9204ea, 63e9e1c93c35e2b7, 393349d4d43499ec, fa68767dddf5196a, 15c67c7c4d047ec0 |
| d77c8466-6a23-420b-9f28-72fc04ca576f | 3f1228b3324bf67b, 42e0eb28e89b5409, 861c974dd3cae5f9, 80fc3212178110bc, 397d536d60fd4aa1, 564d3b848fdf7880, 500033daf5c6187c, 826bb05e79ac9ad2, 24de525b4f87f365, c26642e2753079b9 |
| d85bb733-baa2-42f0-b933-67ac22cd014d | b1e153f241d7c7fd, a0893c4860649840, 9e1e97b68123a5d5 |
| d9f4bf03-d676-4d2c-96df-ca89d9514fd3 | a4fc5e6761182b8d, 80f5f40e6e5b2e75, 87fcdc3963047423, 880a54ec5ed0109e, 879f4060a3966646, 8b41021206a86858, 4f275cb681bfecdf, ecec67c5f452cda3, 0512d0f2011ba218, dc7406f1aa1d8d60, 2700a928b98d33af, e23fbcf4d8b2c3d0, c4cb698560dec5d3, 24b24aebe2d2b4b8, c94eebf0d6fc840f |
| dd186031-f488-4069-8b07-626faf0dabb0 | c735f5c9203657a7, db3f0b5aa5b6636a, 206b19e563968099, 66d1f272afdb3041, 4b3599707af27208 |
| dfc4db0d-e4cd-4633-8744-06b71b6ff39f | 7e01ac98e2e8d71b, 4b62c4691ca2be25 |
| e3130d6a-624d-4ce5-acf6-8c7b73af2320 | ba0bdf5b1771b635, cb22e76d57a57705, 6f9db4b5e5450526, ea1190ec0fcb8e60, d7e0df7d8ec9a404, 5455b5467505729f, 2254bd15ab0c16d0, 5842dced27d68810 |
| e39359ca-b8cc-4ce4-861c-baab5065f9f1 | a60ab55e197b8a92, b45be2e912642bc0, 575ac77bb2098d67, 9e8bda7c7994b7a2, df700f67930614cd |
| e47a0305-4e9f-4505-a502-ede58a205a12 | 8a1f3a0a567c677e, 919002d36bb8f4c5, b4f67a425aaa935b, ce0d04ea80fd4968, 6ec81dac1c0477fa, 0bb110cc9f3938fd, 3bd0207ab867bcf4 |
| e5fad38f-af04-436e-b961-e4fbd94daf81 | c392b84aa2108825, a719a87dc5b2fc33, 7a3e5f2b76fed8e3, d2c9bc2028128b74, f59575162c3202e9 |
| e7780eec-6c37-4c41-a1b5-934745bfd82f | 21edca20fa95c597, 147884b690d6ab09, 04ddebf147cf3459, 81b201b5b22944b6, f6522c8d530ffdb2, 507e9c39e27be953, 26686d3a80d53c60, 61b4c2d274fad8c9, 4272b9a01a641979, 1b2e7cfc35603a38, b0cce6e6a21496d8 |
| eb36abd2-9c26-44d0-a2d1-0561c072293a | d48999c3c4bb2772, 6861f9e939c92f07, a2553d06259c5a04, 852492464ed7f909, 0f999c892692620e |
| f144ec69-1c71-43f3-adff-639e5146bd9d | 188a93b941dd70ba, 48976aaaf0f29c58, 91e0c1eb368be3cb, 197ff4b80f55b001, 1077931a921229e6, 1fac494b625bc5a8, 70b099d3b636869b |
| f1cb9c26-bbf9-48e8-a8af-a151eac577b4 | b1cc36991076a9ac, fcdcae931f47aea8, 1d476bf99ce14e3e, 7aac51b7dcfe8d96, e8431e8150ad4181, b760cd9226b0d2af, f8db27d806ea86eb, 75bc50e5c9753b73, b7f37358c07c28b8 |
| f23b4a5a-7e94-48ab-ab66-545138da10c4 | 761d84b71a5c10e7, 03f7e75142eb7eaa, c0530c33351927a5, 9ffbadd87e90b41e, c88f62a7b451ea48, af11298f0e58c63e, 7be5e764d2249b33, 4f46ba2aefa98d37, 5e0ada3b62ff5828, 9c0b98b15c3c30ca, 0bd19a38058a4902, 7e507fd7a0f5aa62 |
| f44b75e2-e34a-4490-8d8f-d22c1b3ed8f9 | 2ef6aaeaa2b75d46, d5fda3d68799efcb |
| f4f58172-249d-44c1-b452-e9615e57d2cb | fdbf855e783affd4, 06d2a88898c73a15, 57aaa8cf5b06e31b, 2042225b99d03c72, 80afd1cb1c3bdbdb, 1b933c74e53022e4, 97b9b4f8ad19a631, b3738b1db5d043c4, 2dba7687508e72fd |
| f56a188f-1dd7-484e-a447-14ea9e04c5b2 | 66ccfd1bb29680a4, b4f8921d9cc6e7f0 |
| f72f140e-726a-4041-a17d-c901656231b4 | 08e8215736240117 |
| f8cc7500-954f-4a9a-9286-5a60558663f4 | c5ee4b31ee0c77c9 |
| fcc40858-97d8-442b-a32a-a0febad4597f | 6f537e2b193c87c5, bb1675be49111f8a |
| fced64a2-fffe-4fa1-9622-bfb32aed88a8 | b64506ade3103478, 4428a0e5d46bd244, ddeb7e28c61b5550, 2b2b477bccce5145, 4bfc81a215e71b61, ab4451c808260eb9, 572ebe0a9f58dc65, 36fd284a83d5bdff, 6d8a4b57a0de5715, 6a7c454e396decf0, b64d159701516d6e, 2892d3de31fc713e, f3a3ab8cdfc9e20a, 20add1dc2c32a74f, beb4cfd2c22da2b8, 264c7a37f29d1fff, d03fce4ced8961c1, 67c64e8fec5103b2, 4e6e5c9e7b683805, f5622741523c642a, ec0f6e9ab42710ec, ce6c783754c143ec |
| ffcfc8ce-8bb6-4f1e-aa55-6554aa077b65 | 24fa72ec20ecbb03, 3f2e90bcede39587, 64f7cff72e99fe88, 79c33c451439bc7e, 1a7cf15492ed2d9a, 1a979977cc135f0a, fbc46b9c242ea080, 1ef8f49f1ba4e974, 1d40b10c9ee92c33, a6b1bd147eb41ac4, cb2378026ad696c3, 600b6c0daf78c1b5, d004e456744986c4, b7be0988b3e12932, a10d5d85a0b60660, 3048c874822c996f, 77a28f9fd9f3432e, ea743e9c5eef33eb |

### dpsStrings (281 entries, 611 strings)

| key | strings |
|---|---|
| 002057c1-d3b8-4204-8174-711170632d50 | 2065/06/21:08:47:04 |
| 00c76022-d55c-4335-bb34-410d7855b7fe | 2101/05/19:17:28:00 |
| 00fb20e1-3591-403e-bbd8-245b5b30aeb1 | 2019/10/04:17:19:54, 2019/10/06:20:22:46, 2019/10/07:19:27:30, 2019/10/31:21:32:32, 2019/11/01:17:59:39, 2019/11/06:23:38:27, 2019/11/08:23:33:58, 2019/11/22:20:21:37, 2019/11/24:18:42:59, 2020/03/17:20:34:34, 2020/05/29:06:27:30, 2020/07/22:23:28:56, 2047/05/13:05:54:00 |
| 0150f989-0fe6-4985-a9d3-9bae43166a1b | 2022/05/24:20:40:07 |
| 019d457a-f73e-418f-b9ae-140e4f344fc1 | 2019/09/17:23:02:39 |
| 0280ae74-f774-49ff-a337-63e13a64ec6e | 2019/04/12:22:00:27 |
| 02e71fca-c905-422e-9809-197e640cf9e6 | 2070/06/12:10:58:41 |
| 04ec1e1e-42d3-4161-a4df-3141a11f707a | 2018/08/28:00:51:43, 2018/07/22:19:54:10, 2018/07/21:22:48:53 |
| 0616dd77-3724-4e13-935f-8c3f2215b491 | 2018/02/20:01:21:06 |
| 06bc3330-4ee4-4f93-9555-eb47c4148680 | 2020/04/06:22:19:24 |
| 094fce42-ab5e-4d73-b49c-5b1c1c6e1e9e | 2021/06/06:19:01:40 |
| 0b184e5f-cfc3-41da-af62-85185c10de54 | 2021/05/25:15:19:02 |
| 0cf703b2-bafc-465f-8602-1e726ff98811 | 2019/08/28:09:51:54 |
| 0d251fb1-ca0c-4efc-974a-2c1c10a7cbc7 | 2019/12/13:19:47:33 |
| 0d78cae7-e867-4cf2-a99d-68cfc496ff4e | 2021/04/05:22:42:45 |
| 0e4127a5-870a-4b0c-9f19-09412276032c | 2019/04/15:16:58:13, 2019/04/15:16:50:23, 2019/04/17:16:03:29 |
| 10521a65-459e-4003-8bd2-c3bf415e137b | 2015/12/31:17:11:03 |
| 1100f72d-7561-408c-94db-376121ccfde3 | 2022/05/18:16:53:45 |
| 1125a425-9363-4450-bc03-7239df2ad0ff | 2024/04/29:11:37:35, 2024/04/30:10:10:51 |
| 118a3485-916f-4e73-a5a5-4a8f1463fae5 | 2018/12/26:10:43:13 |
| 11a77d39-0268-4456-ab2d-bb07be627321 | 2020/02/18:06:14:39 |
| 12153cdd-cee2-4ae5-b30c-f65f9ad28831 | 2059/06/03:04:57:15 |
| 125f8be0-b965-449f-9896-8176a5be7d5b | 2018/11/19:14:36:14 |
| 129c1fa1-aed6-40a9-bac0-638f0eac74f7 | 2046/03/21:18:22:28 |
| 14679517-7583-4e16-a9b8-bdf927ec2a2a | 2019/04/16:17:39:09 |
| 151e44a2-097c-47d8-82b1-f7e7eaf372c4 | 2019/07/27:03:53:43, 2019/05/04:00:00:16, 2019/02/02:22:13:22 |
| 1580eba9-8903-484e-ba59-a52dfb8a2124 | 2019/06/29:20:04:09 |
| 1649398c-82ac-4dc5-ad7e-bfd25e53f68c | 2021/04/03:03:22:49 |
| 1733787f-6a87-4850-b729-c45c3ca72570 | 2062/04/19:20:26:30 |
| 18718490-f8f8-4cac-a1e0-a39d0f7f275a | 2019/04/15:12:11:37 |
| 18a10968-a407-4712-914b-9f3da99cc5ce | 2091/08/01:01:16:09 |
| 1a612aa0-5823-4fc5-8835-b2825d15327a | 2020/02/04:11:50:07 |
| 1b72fb29-cfd5-4212-aa7b-786e27ca6a4c | 2019/06/29:22:00:28, 2019/10/12:04:46:42, 2019/10/12:04:46:42, 2020/01/22:08:09:26, 2020/06/16:03:13:43, 2020/06/22:10:32:38 |
| 1b810538-5dfd-4784-8279-3a8cafe206ca | 2074/09/19:13:53:18 |
| 1baa31c7-e046-400e-afa9-e31dbc6871c4 | 2016/09/03:17:05:25 |
| 1e59ef08-f190-443d-b501-60df23a66089 | 2022/07/23:09:34:36 |
| 1e8845c4-d561-456d-86a6-0f86aeac9319 | 2018/04/30:22:07:35 |
| 1e885215-8e85-4b80-a547-d5272e8c224b | 2022/04/20:00:08:17 |
| 1f53cefe-a779-439f-8f31-5afaa1d0ef61 | 2018/09/09:13:38:56 |
| 20104630-2013-43c0-abc8-53121f8c3ce7 | 2018/07/07:17:40:56 |
| 2041c410-064c-448a-a952-a6a6d558f727 | 2019/08/19:19:01:21 |
| 220a987b-f4c8-4a41-9ef8-404fd7d75c37 | 2017/11/19:17:14:16, 2018/04/28:15:32:22, 2019/05/12:18:09:20, 2019/05/12:17:52:09, 2019/05/12:17:51:39, 2019/05/12:17:30:38, 2018/07/13:17:44:10, 2017/06/09:21:39:27, 2019/05/12:17:52:42 |
| 22480f73-94ad-4f9c-aa59-ace48c676669 | 2021/04/13:17:07:45 |
| 22e34b6b-8514-43b3-9c88-5289cc2e3fc2 | 2020/06/09:23:23:34 |
| 22e98ae9-a1ff-4531-bb45-d129ba12d31f | 2021/03/16:09:52:22 |
| 23d1ec5b-dd73-4be8-bb98-aeb427544472 | 2022/05/15:22:09:52 |
| 2553e325-c287-4b3d-9971-f9677d1b3ab4 | 2053/04/14:18:48:46 |
| 25f58d48-1172-4ca3-aa6d-f8bbb1b67178 | 2020/05/01:21:31:01 |
| 2660ab3e-109f-42fc-a178-224347992326 | 2018/11/19:06:08:56 |
| 2779d779-7fea-44c2-be20-8cd88a11a429 | 2087/05/19:06:02:50 |
| 289b6223-26c3-40c3-91bb-9f7da15bb3d0 | 2019/04/06:11:59:39, 2019/08/06:21:19:28 |
| 292d35fe-70b8-4dc8-9a4b-13e1cd07d1c3 | 2025/12/12:12:35:40, 2025/08/14:14:29:20, 2025/12/12:12:33:05 |
| 29774a9c-ffc1-471b-b26f-f5a9a05ab42e | 2054/07/03:22:40:42 |
| 29806cbc-fb21-4767-a590-8525cbfae9c8 | 2017/11/18:12:47:33, 2016/09/22:18:37:52 |
| 2a02c5d2-8449-4996-881a-4460a174d4ef | 2095/02/04:10:23:25 |
| 2ea7be1b-55ac-4646-bf6e-37685bafbf4b | 2021/03/06:10:58:30, 2020/11/08:02:58:35 |
| 305db006-9f1d-41a0-84e4-61792f39876b | 2073/04/03:09:18:25 |
| 30e6c2fb-982f-4b5c-917e-b2d57993579f | 2018/08/22:07:49:38 |
| 31412f5e-b335-4e02-9626-b3d6218474b9 | 2020/05/30:11:22:28 |
| 31d8a1de-bdc8-46a9-9af5-33de003422ff | 2014/08/02:11:33:12 |
| 326d54ae-cf53-4c23-9cc1-415f46f8135d | 2018/12/09:17:58:13 |
| 33756e1c-330b-42bf-b8e8-2766c0159882 | 2052/08/06:10:20:07, 2019/07/17:17:03:37, 2021/01/03:20:06:38, 2105/12/24:23:22:57, 2052/12/16:07:44:27 |
| 34dc439d-cbf1-4489-a6d2-7e268ea25630 | 2022/07/01:09:55:02 |
| 35220b57-38ef-45c7-855c-d28c1d7092c3 | 2103/11/11:07:39:06 |
| 354e71a8-96ce-41f3-910c-e5d4fa9848d9 | 2017/12/23:20:26:05 |
| 358f9cde-2b51-46c8-a837-d3bfd289710a | 2101/10/22:03:01:28 |
| 35d16858-e20c-4e63-9977-a556381c25bd | 2020/08/17:20:36:44 |
| 3730b42a-6d81-4fb6-be9c-acb03bcaf408 | 2019/04/18:16:14:30, 2069/11/13:21:49:24 |
| 37b200db-07c1-4fdf-91ca-27f6ceac992d | 2019/03/08:20:08:59 |
| 38bbd986-cef7-41d3-8796-d2fd090e448c | 2014/08/02:11:33:12 |
| 3961eaee-d39f-44e1-b2f8-0d3f02408c37 | 2099/02/10:05:46:57 |
| 3a52874e-d0fe-4642-888b-d6e3922539a8 | 2018/04/05:16:00:31 |
| 3b05ce04-3077-473b-8f8e-21d5f6cc0947 | 2040/04/24:01:07:39 |
| 3c57fef7-05b1-48b0-84b2-f924be32d9b9 | 2086/06/10:01:00:46 |
| 3c7a3389-2c69-4ef2-b15b-0f91b76a62a0 | 2012/02/14:16:12:40, 2016/04/07:19:35:35 |
| 3e70d97b-0bf7-4e6b-b36f-1e71047068f7 | 2019/10/24:04:22:08, 2019/10/02:05:05:38, 2019/10/09:07:51:32 |
| 3f7c4c65-7beb-4c44-a05f-e4b75c1c96fd | 2021/01/13:09:45:06 |
| 400f3352-2963-4cc9-ab2b-e57f9d96725a | 2055/09/12:14:47:04 |
| 40619c21-0ea4-423f-891d-94d571621adb | 2068/10/08:10:26:19 |
| 40aa9c89-63c2-40c1-9588-f5e87717f92d | 2020/01/26:16:17:47 |
| 41523793-689e-4054-b413-f7450802a776 | 2022/05/05:02:47:18 |
| 41ac7a1a-55bd-4de4-a45f-465c2570121f | 2017/02/13:00:44:51 |
| 42461625-bae9-4323-8aa5-b5f56d555fb8 | 2024/07/16:19:10:15 |
| 43c885e6-4305-4cbf-b432-1dc166943ec5 | 2016/05/30:16:33:32 |
| 444473ff-c46a-404b-bb6d-728d4627aab0 | 2039/11/04:19:22:48 |
| 46a7c305-2c0e-4451-a42e-61d94967c820 | 2021/03/19:22:46:14 |
| 487ab6bf-cb1e-427b-b6f5-70b932b0cb53 | 2022/01/22:15:18:01 |
| 48a2e349-d368-458d-9083-2793878d68bd | 2022/04/19:18:39:31 |
| 4b16f7f3-c75a-41bb-8e58-6e443170c0db | 2021/11/06:20:06:14, 2008/05/12:01:20:55, 2020/08/24:15:03:39, 2021/10/01:22:20:54, 2091/03/01:12:09:36, 2022/04/21:20:25:14, 2022/08/20:18:02:06, 2019/03/14:20:01:24, 2010/10/13:15:15:12, 2020/10/20:19:05:38, 2013/07/20:17:35:28, 2065/06/11:16:23:15, 2021/03/06:10:58:30, 2095/02/04:10:23:25, 2014/08/02:11:33:12, 2050/10/29:14:13:57, 2013/09/24:10:14:04, 2015/11/11:11:05:03, 2021/05/27:23:49:54, 2054/04/04:02:28:40, 2049/01/19:09:42:40, 2015/12/19:14:53:39, 2051/04/24:21:49:35, 2015/12/20:02:58:54, 2015/12/20:04:03:26, 2015/12/20:15:31:32, 2015/12/27:05:38:55, 2016/02/25:00:55:14, 2016/03/26:15:46:09, 2016/03/27:01:17:22, 2016/04/05:06:36:16, 2016/04/18:16:56:55, 2016/05/08:20:17:30, 2016/05/20:05:44:59, 2016/05/22:01:31:04, 2016/05/23:22:35:40, 2016/06/14:15:35:10, 2016/08/02:10:49:29, 2016/08/11:19:52:40, 2016/08/24:13:40:38, 2016/10/22:11:20:15, 2016/11/19:04:32:02, 2017/03/04:23:36:18, 2017/05/22:13:59:31, 2017/06/01:13:26:40, 2017/09/01:15:03:10, 2017/11/03:05:37:35, 2017/11/19:03:44:10, 2018/02/10:23:33:01, 2018/02/20:03:38:27, 2018/02/21:17:32:20, 2018/03/17:11:43:49, 2018/05/20:10:29:42, 2018/05/22:00:29:17, 2018/05/28:04:06:55, 2018/06/02:05:26:04, 2018/06/13:02:10:58, 2018/07/24:11:25:08, 2018/08/07:11:46:02, 2018/08/22:07:49:38, 2018/08/26:22:10:17, 2018/09/02:13:56:05, 2018/09/04:14:38:49, 2018/09/04:14:42:13, 2018/09/05:14:35:11, 2018/09/08:23:26:20, 2018/09/09:11:44:45, 2018/09/17:14:15:26, 2018/09/19:20:21:20, 2018/10/05:18:33:46, 2018/10/10:19:00:42, 2018/10/13:03:15:45, 2018/11/24:17:18:59, 2018/11/27:10:45:39, 2018/11/29:13:16:14, 2018/12/23:12:20:12, 2019/01/08:21:07:07, 2019/01/17:17:12:03, 2019/01/25:14:30:50, 2019/01/25:14:39:53, 2019/02/09:18:14:33, 2020/08/08:12:28:18, 2019/02/19:13:51:32, 2019/02/26:18:05:08, 2019/02/26:18:05:31, 2019/03/04:13:58:36, 2019/03/05:08:08:05, 2019/03/08:23:49:57, 2019/03/26:06:19:43, 2019/04/04:16:27:31, 2019/04/14:13:46:17, 2019/04/17:09:25:29, 2019/04/24:16:38:12, 2019/05/06:16:05:41, 2019/05/16:23:12:04, 2019/11/24:04:50:27, 2019/06/11:17:15:04, 2019/06/23:13:41:51, 2019/07/09:14:20:49, 2019/07/24:11:42:52, 2019/07/29:15:51:29, 2019/09/29:16:44:27, 2019/10/03:14:49:31, 2019/10/13:16:08:29, 2019/12/14:16:51:11, 2019/22/01:17:09:30, 2020/02/07:01:19:23, 2020/03/13:21:50:07, 2020/06/27:22:52:16, 2021/04/11:11:58:38, 2022/06/14:17:18:50, 2022/07/06:10:14:00, 2022/07/24:00:26:51, 2038/10/31:20:59:50, 2021/04/14:01:04:14, 2042/02/07:12:09:51, 2043/03/08:13:05:36, 2048/03/13:19:13:31, 2048/07/18:20:37:00, 2051/02/09:05:58:10, 2054/04/03:00:29:59, 2055/03/08:00:35:40, 2059/01/17:19:37:02, 2065/06/23:01:31:09, 2083/12/05:08:54:36, 2088/05/02:08:41:52, 2093/11/01:06:07:36, 2095/05/08:01:21:11, 2104/08/05:07:07:24, 2021/04/01:00:05:50, 2105/04/25:15:38:10, 2021/01/15:05:15:08, 2101/05/19:17:28:00, 2020/07/22:23:28:56, 2054/07/03:22:40:42, 2020/09/28:01:46:49, 2017/11/18:12:47:33, 2020/06/23:21:14:50, 2021/07/16:00:09:35, 2021/03/06:10:58:30, 2023/05/19:21:09:00, 2022/08/27:18:56:58, 2023/04/04:15:22:10, 2023/03/05:03:22:07, 2020/09/28:01:46:49, 2022/12/23:06:12:21, 2024/06/23:10:35:55, 2053/01/22:14:36:44, 2023/06/09:22:25:14, 2023/04/24:16:29:18, 2024/04/24:14:19:45, 2025/02/08:20:38:06, 2013/10/17:03:28:53, 2024/09/09:17:05:19, 2024/07/04:19:24:11 |
| 4c6ab501-0fbc-4069-af2d-526c6935acc6 | 2011/12/23:10:59:31 |
| 4cee3cbc-c440-43a4-92e9-32c154f892d9 | 2017/11/25:21:41:34 |
| 4e1f8d71-6de2-4859-90b4-e3be844d4c8f | 2021/10/14:17:56:25, 2021/10/31:03:40:46 |
| 4f0b5b86-b976-4e6c-be3d-c900b262139b | 2020/04/28:02:53:40 |
| 501ee8a0-b45d-47ae-9fb6-062cadf2abff | 2075/11/30:19:16:01!0! |
| 516da3a5-89d1-4733-ae01-9576a1d4284e | 2008/06/02:02:49:05 |
| 523a1edf-1665-4e0b-a59e-ccb81cd3c262 | 2024/08/19:14:05:52 |
| 52a3528b-012e-491c-9320-8a53ebf7914b | 2022/02/19:22:03:15 |
| 52afff71-4e51-4384-acc8-d1d30781be5b | 2065/06/12:16:32:49 |
| 54213f04-7750-4b97-8c7a-fa368e117888 | 2019/06/09:15:43:38, 2019/06/17:16:50:22, 2019/06/18:23:03:52 |
| 55f29df4-2969-4c54-874c-2ca7b3a98140 | 2020/10/29:16:48:14 |
| 56eebaf9-87a0-417b-b76a-61fe3153002e | 2021/05/20:05:51:06 |
| 589a1d7a-6aec-48d4-9178-6d00c61d195f | 2048/04/16:12:59:07 |
| 59f3703b-73cd-414f-bf08-bffee4903c54 | 2013/01/31:04:50:37, 2013/01/02:22:55:29, 2019/09/14:22:06:03, 2018/08/01:02:02:33, 2018/08/23:05:23:49 |
| 5a326e26-afbf-4298-8977-d12febed4a89 | 2020/02/02:18:48:40, 2020/02/09:00:55:22, 2020/02/13:06:37:22, 2020/02/21:15:49:58, 2020/02/22:05:58:43, 2020/02/22:07:12:31, 2020/02/22:18:37:28, 2020/02/23:19:38:33, 2020/02/24:06:33:40, 2020/02/24:15:18:47, 2020/05/26:03:27:09, 2020/06/23:09:45:05 |
| 5cd345c6-23f4-4ff6-a88e-58fdefc96c2e | 2020/07/15:08:12:13 |
| 5d066218-8209-4f46-a17c-92a1fc9aa967 | 2018/01/13:17:09:54 |
| 5d53588b-316b-4868-9acd-68a5bcba5b76 | 2021/01/15:05:15:08 |
| 5d893d08-bd0d-4b2c-aafc-74b9cf735020 | 2018/07/24:11:25:57 |
| 5e40a0d8-5c31-46d3-823e-fb042e50d281 | 2019/09/29:10:31:32 |
| 5e4848d2-4482-4b32-bed3-b3466a5cf478 | 2018/10/21:19:34:21 |
| 5ed2af67-15b1-4846-a392-4b2000532c4e | 2016/01/24:01:39:0 |
| 60041a10-d156-45f8-b05f-db7f99ab4343 | 2039/10/17:04:03:34 |
| 6024c85c-3c9a-4cdf-8ba1-cb736929a820 | 2017/09/16;06:30:23 |
| 61833acb-961b-4d78-bae7-5e0f5079f007 | 2018/09/02:13:56:05 |
| 61d111ca-ef9d-4f10-b927-4cd63937ad46 | 2042/02/07:12:09:51 |
| 61ec051c-6baa-4129-a504-0cea505aea14 | 2022/07/15:05:18:49 |
| 62208637-8ecf-44f0-b51b-eefc57c1c41f | 2020/10/21:06:47:57 |
| 6331d143-0d05-4f8c-a57b-e4a5875be0ba | 1970/01/01:00:00:00!75905b, 1970/01/01:00:00:00!719ef9, 1970/01/01:00:00:00!75ddc4, 1970/01/01:00:00:00!75c94d, 1970/01/01:00:00:00!7604a0, 1970/01/01:00:00:00!715a59, 1970/01/01:00:00:00!717a31, 1970/01/01:00:00:00!742473, 1970/01/01:00:00:00!750dcb, 1970/01/01:00:00:00!72690e, 1970/01/01:00:00:00!72fb48, 1970/01/01:00:00:00!76c6c8, 1970/01/01:00:00:00!745602, !75319d!, !77bc4b!, !78e1e7!, !781045!, !7726c5!, !7988f7!, !7847e0!, !740cab!, !79c87b!, !784689! |
| 6382bf75-da3f-4bfa-bea6-819983d65cc5 | 2022/07/31:09:04:16 |
| 654a9d5c-6387-47bb-a593-d949a58a6f98 | 2017/06/02:18:06:18 |
| 655004fc-6e9c-45e5-8377-a968ac9d8d44 | 2022/07/28:21:20:03 |
| 655a4614-eee1-4542-8d39-d39fc609c0fa | 2018/10/01:19:16:16 |
| 65dd7607-af95-4e70-9fb9-55f123237b7a | 2099/06/28:14:57:00 |
| 67cfd290-6b77-442e-b8b9-ce01764f166a | 2017/08/25:23:45:12 |
| 6862a099-81e9-48df-b9bf-24d46deaf759 | 2021/03/20:05:22:17 |
| 688a1026-4306-48c6-b81d-4d58c8859d28 | 2047/01/11:22:35:09 |
| 698eeb69-5a6c-47a4-840a-1daed169dd04 | 2019/07/05:07:17:50 |
| 6b9036d5-932d-4813-8f61-4f13374ea683 | 2085/08/16:07:17:23 |
| 6cac6f34-8c50-4f90-be76-90910a27978b | 2017/07/11:00:20:34 |
| 6cb068ea-d9c6-4cd8-b2b7-222cf2e0e069 | 2083/09/17:08:33:11 |
| 6cca435e-9d0b-428c-90ec-fe93ca974e29 | 2018/06/03:16:54:00 |
| 6fae9145-c0d5-40c9-9785-81b922b41196 | 2019/09/12:20:50:57 |
| 7086ade1-7dac-486b-9039-5b1f80c8a388 | 2021/12/28:20:32:24 |
| 71001e00-615d-4814-a1eb-951d2aeea8b5 | 2018/11/09:01:13:38 |
| 7116ff35-af16-4f44-8e4e-eb4e627174ec | 2041/03/09:04:59:00 |
| 71902f20-5bd7-4a80-910b-10d3f06d328f | 2020/04/19:14:54:10, 2020/04/03:17:34:47, 2020/04/17:11:30:16 |
| 73430f9a-16df-4858-9a2c-5a41b7c83b9b | 2085/03/14:07:59:52 |
| 736bf0da-1cc1-4aa9-a72b-63d2c85a2ae1 | 2072/11/10:16:42:55 |
| 73cafb99-bce4-4937-b9e2-a7643d63ce0b | 2019/08/22:00:24:57 |
| 74dbd8f8-f555-4431-9f0d-740fa3ff1b8d | 2018/06/22:12:00:11 |
| 766b267a-54ae-48f6-ad88-0e46f180fbc9 | 2020/08/24:18:50:06 |
| 77291d51-6523-4718-9619-75d6c9cbf180 | 2019/10/31:00:46:43 |
| 779627b3-1812-4f51-b2e1-a025084cf75e | 2101/02/21:23:12:17 |
| 7b62fe01-2e01-4822-a9a4-d3cb250d12f9 | 1970/11/21:14:52:08 |
| 7bcccb65-c9c5-4056-b15d-826f1936f5e5 | 2014/12/03:15:20:01 |
| 7c1eb02c-3cbb-4ba7-9bb8-b4669254a51a | 2061/10/26:03:51:38 |
| 7f6a88c8-4b19-4443-a3a0-c1e4a3c4e336 | 2018/02/16:00:48:40, 2018/02/15:14:53:23, 2018/02/15:15:04:07, 2018/01/05:00:39:17, 2018/01/16:18:21:27, 2018/01/25:03:07:49 |
| 7f6edc24-9579-4078-b77a-8e0b73c0226b | 2017/10/09:18:25:54, 2092/07/03:17:57:45 |
| 80930fa1-2b4e-43de-b243-70705835104e | 2022/08/09:17:20:14 |
| 80aaa483-1218-4fa6-a049-6779c8884b59 | 2080/07/23:10:38:00 |
| 81b25644-10e5-44e1-ad3b-abeba47786fa | 2063/06/29:15:54:00 |
| 85771aef-7340-4e85-8f0e-72c02fcaad87 | 2020/03/31:13:33:31 |
| 85b94be0-52e8-4bb9-8dbf-a31d6d22440d | 2022/08/29:11:52:18 |
| 8631444c-9b9a-43ea-a430-606384aa346d | 2019/02/19:13:51:32, 2019/03/08:23:49:57, 2019/01/25:14:30:50, 2019/01/08:21:07:07 |
| 86df824a-98b1-4024-8978-2430bda2a822 | 2018/11/03:02:34:55 |
| 89bfb428-b25b-4cf2-b4e2-ff625e71aec8 | 2021/06/06:19:01:40 |
| 89c95f1e-ae04-4b17-8483-581f1cf7610a | 2047/02/15:06:20:14 |
| 8d17fe54-cdec-4fb2-b4ad-3ad91bf22555 | 2020/12/03:21:09:20 |
| 8d5777e6-be82-4243-ae9c-f187e57aa37e | 2022/05/13:11:27:28 |
| 8e4644b8-dd55-4735-a4e3-8ac46b680232 | 2041/10/08:08:07:41 |
| 8f722b4e-a6f2-4625-a79e-2506183af95a | 2017/06/10:11:04:24 |
| 8f9a2b46-b320-4d11-a974-4bed45d7a96e | 2019/05/29:12:59:33, 2019/05/21:12:03:55 |
| 9006ab63-6a65-4c92-aa80-376e7b1abaad | 2021/05/07:15:12:16 |
| 9225ef3b-e2ac-40d8-912e-2906ae9df720 | 2019/05/03:00:50:14, 2018/11/09:23:12:52, 2019/03/25:23:54:09 |
| 9246168c-d8f2-4fad-af88-6cd0c4d957e8 | 2013/10/16:17:26:21 |
| 9262eab8-bce0-4fc1-aac1-c649f399e282 | 2049/06/25:06:15:53 |
| 92b4f662-3905-4c9c-8ea7-4133a18dcbd9 | 2015/11/17:13:12:02, 2015/08/05:22:23:04 |
| 935e8a64-e0e8-44f9-a9a9-8af616ff38b2 | 2018/08/07:11:46:02 |
| 93b779db-4410-4558-a3ee-a351af7d0ab0 | 2018/08/01:17:37:45, 2019/01/10:11:16:00 |
| 93fa4c5e-79a2-4e0e-bbc3-135da5adfddb | 2018/05/27:02:18:10 |
| 94a718d9-9f76-47f8-93b7-f6315f20a945 | 2025/02/12:17:53:38 |
| 97ad7cae-5cfe-44ca-8fc8-c8fbfccd7325 | 2058/06/03:06:41:10 |
| 9b083b2d-a445-452b-ab0d-229c0626bcf5 | 2060/04/18:13:40:50 |
| 9b9cca97-a863-4fc5-9b0f-6313c1d39287 | 2053/02/09:07:36:27, 2058/11/12:01:33:08, 2048/01/24:10:47:39, 2068/09/21:04:41:53, 2077/12/06:06:28:12, 2048/02/18:23:55:10, 2086/06/10:01:00:46, 2093/11/26:07:00:11, 2045/08/19:08:23:18, 2048/02/18:23:55:10 |
| 9c9889a1-4d9e-4ad6-a4ed-7401c38a2d3a | 2063/10/14:21:19:05 |
| 9df2b949-322a-4306-a132-e29e3ca3d03c | 2017/11/19:17:14:16, 2018/04/28:15:32:22, 2019/05/12:18:09:20, 2019/05/12:17:52:09, 2019/05/12:17:51:39, 2019/05/12:17:30:38, 2018/07/13:17:44:10, 2017/06/09:21:39:27, 2019/05/12:17:52:42 |
| 9e1e948f-66ad-4bf6-8223-19bcdc9686da | 2017/10/08:19:20:26 |
| 9e780d87-f3a9-4763-992b-cbd64bfff52c | 2019/02/03:00:20:25 |
| 9ec96c4f-da06-4e03-bf59-6b4e62f472f2 | 2088/02/06:17:05:04 |
| 9fae1858-6b4e-4256-9503-22c7dcf8453a | 2021/04/01:00:05:50 |
| a0e104b4-da92-42b7-9262-add5c3e6a101 | 2020/09/13:06:43:19 |
| a3eeb387-5c7b-4d10-8764-ce9994103b9e | 2024/08/10:09:32:26 |
| a4870d44-2ed7-4a9b-a002-319c5c11497e | Clicker.exe!1970/01 |
| a586a7e0-39b9-4fb4-a5ba-22f69f65735e | 2073/05/19:20:28:04 |
| a58c5909-3a48-46cb-9089-64d520248d31 | 2019/01/31:20:14:46 |
| a70477ba-9fc7-402d-9987-98901560411c | 2022/07/17:06:16:16 |
| a89046dc-9b4b-4412-9fea-f2f2f067dee2 | 2019/03/12:10:57:34, 2019/03/12:10:57:07 |
| aa30371c-46d7-4b94-aa86-b8593fccca5e | 2072/03/15:05:03:01 |
| aab92f8c-7fd0-447f-860d-37dc8883df8b | 2021/07/29:05:56:39 |
| abe2d99f-9485-473c-97b0-1d1fa7f30d1b | 2092/07/29:23:20:19 |
| ac124179-d9a7-49ab-a4cc-c67ef08778f7 | 2017/01/26:11:38:20 |
| ad715c24-8635-4f4b-be3b-9e4f04efa55d | 2021/03/23:12:46:25 |
| ade92927-f43c-4d7b-9738-7fddf627ef17 | 2018/09/23:12:59:44, 2019/02/03:07:48:55, 2091/09/16:06:33:22, 2093/11/01:06:07:36, 2093/11/01:07:07:36 |
| ae88846e-3246-4de9-b7c8-e35e51755d25 | 2018/06/09:06:47:44 |
| aff3072e-4bce-44e0-8981-5da81d48c73d | 2021/12/21:12:01:51 |
| b3746db2-f4e4-494e-95ec-3ad71d69948b | 2020/07/04:22:47:49 |
| b42aee41-089a-4ca4-b5d8-c8dc801838e7 | 2021/05/14:13:20:22 |
| b47181fb-f556-45ec-96b1-820fc1bb8de8 | 2103/09/19:02:01:47 |
| b48c143b-69e1-44b0-a1d1-862bf38f004b | 2018/01/24:09:23:57 |
| b4f006fa-85a1-4b95-9b7f-f7a86d14177a | 2022/06/14:17:18:50 |
| b56481fa-dd75-4e1d-82d4-e92f6aa229d5 | 1971/01/28:15:49:06 |
| b6d12e2a-3be2-4e63-aa43-deb937165d8b | 2018/04/07:02:36:19 |
| b6de0dc5-24b5-4b40-bddd-87cc1d75b87c | 2022/10/16:04:19:09 |
| b83985c0-6b83-4549-be56-fdc20d9eb97c | 2019/08/14:14:09:06, 2019/08/19:02:23:36, 2019/09/05:21:42:19, 2019/10/06:07:26:28, 2019/10/23:03:20:32 |
| b8517196-9d91-4d19-bbc8-88f89cbb2ab3 | 2019/07/25:11:07:17, 2019/08/13:17:36:54, 2019/08/03:19:04:12, 2019/08/13:17:56:41, 2019/08/15:05:10:58, 2082/03/13:22:47:58, 2019/08/15:05:10:58, 2019/08/02:17:04:52, 2019/08/15:03:44:06, 2019/07/11:05:11:52, 2019/07/25:17:41:42, 2019/09/24:15:29:27, 2019/09/24:14:26:21, 2020/02/06:14:25:48 |
| b93eb9e8-3cba-465e-bf5e-b0fbb0b9cb5f | 2018/06/07:09:19:51 |
| b9884946-23ae-405e-9763-5133d68ec01c | 2023/08/13:17:15:11 |
| bb4ce068-d147-4a56-91b1-8c92904ef9be | 2022/03/27:18:48:08 |
| bb80e820-c2a7-4497-84e4-809f057e399f | 2018/05/05:19:29:38, 2019/03/14:17:46:40, 2019/09/28:13:42:53 |
| bbb94d00-88da-42e6-bbd7-4bf324c29296 | 2019/05/12:19:42:01 |
| bd37ad34-e2bc-4619-8ed9-f00ee6e1b5f8 | 2021/03/28:11:02:50, 2021/07/16:13:08:45 |
| bfb9c9d2-ab31-4135-8364-ca6fb9f71c4a | 2020/08/08:12:28:18 |
| bfbd5d4f-374b-4125-8310-7b3c3f09d04a | 2098/10/23:12:51:10, 2021/10/15:19:37:52, 2021/10/17:12:24:08, 2021/03/06:09:27:18 |
| c0b1bede-d75b-428a-9fc0-6d4cb0d4674a | 2019/03/03:22:06:42 |
| c115de29-1ae7-4166-a6ed-8a1e76f22f49 | 2021/11/11:13:55:04 |
| c2efad4a-45d9-4af4-b0c1-803a31eeb9fe | 2019/12/14:16:51:11 |
| c31fef4e-2f88-4f0c-851a-82077b17417b | 2017/11/02:07:46:04 |
| c435176b-c169-4fc5-8dae-19951027ecf4 | 2019/04/29:18:45:25 |
| c562e092-5b77-4608-b135-8d7965a66dfb | 2019/07/13:22:10:49 |
| c6dff84a-2283-4231-a468-cfa5b153034d | 2017/03/21:16:53:34 |
| c726e7d5-32db-494b-8a65-e2ff0ab843d3 | 2020/11/28:13:02:45 |
| c76d6ad7-37cc-40be-b92d-e91b6ecd11fa | 2023/01/24:05:31:29, 2022/01/31:18:14:04, 2024/04/28:19:22:22 |
| c8043942-21a1-4366-b7f1-a091ea81d9d4 | 2020/06/24:13:14:48, 2020/06/23:21:14:50 |
| c8f032ae-4c57-4d42-be94-4551f2a53200 | 2022/06/27:22:55:06 |
| c931b632-3744-445a-b6bb-5341905d7a2e | 2022/08/14:18:37:29 |
| c9ee18aa-9515-49a3-90ef-75247804663d | 2029/12/13:09:14:12, 2029/12/13:09:14:12 |
| cbdb70cd-8422-44c7-bdaa-2ed764a34ee7 | 2017/11/23:17:49:12 |
| cc163483-e415-48a6-a6a2-46f9397cee65 | 2019/01/14:22:30:13 |
| cc5186c8-afca-45f6-881e-22ff139e056b | 2091/09/20:13:26:18 |
| cd74d42c-8bc4-48e8-9cad-172d925e64aa | 2018/08/29:00:14:14 |
| cf233fb3-48ce-4b10-af53-0cceafca0d92 | 2090/07/25:10:24:22, 2070/03/23:07:14:09, 2042/05/29:09:33:43, 2093/10/10:16:14:32 |
| cf875120-dbd6-47d4-9d6d-5808c7f937fb | 2019/04/14:13:46:17 |
| d01fd908-ceeb-4643-a494-53436db5f9ca | 2017/07/16:01:17:57, 2016/01/16:06:28:01, 2052/06/09:23:26:37, 2020/06/03:20:14:12 |
| d13b2f27-67e4-47ca-8594-ca08faacef5a | 2022/06/02:16:56:05 |
| d1fa5bd8-1d5f-4517-b333-79b2a965d9ad | 2019/08/08:12:21:09 |
| d26a5004-c84e-4bf0-a6e6-b96aed0966c6 | 2021/11/19:05:21:07 |
| d2e1cfe9-acc0-4ccc-8c5c-82888f0f7d5a | 2022/02/12:17:18:54 |
| d3039887-5566-4bc5-a996-d643dd0c6faa | 2024/04/24:02:55:04 |
| d3eab824-6530-4b66-ae55-4dd6ff129e95 | 2022/01/07:07:56:00 |
| d520b1a7-3074-438f-982b-92aad689b55b | 2019/04/12:17:45:17 |
| d678853b-bce5-41de-b712-5338bdfabe8e | 2056/05/25:06:57:41 |
| d8b6af14-d7de-4b8c-bdc0-35cf6c11f8ce | 2022/07/16:22:27:55 |
| d8e28cbe-927c-450a-872a-049db8565b3f | 2071/02/11:08:23:33 |
| d9d959d4-29ac-40ac-b473-fbb1e3b5e05f | 2022/01/07:07:56:00 |
| da2d33a9-0d0e-437f-a697-fbf4a82d7fe8 | 2021/03/03:13:04:39 |
| dbf0c469-407f-40ed-89ef-f1a2164f1f74 | 2017/03/16:18:32:23 |
| df6cac61-7a48-4535-a5d7-de70dff4f257 | 2018/07/14:01:17:49, 2018/05/02:23:20:18, 2018/07/14:01:08:55 |
| dfc99a64-5bba-44d8-bd05-d8946556c580 | 2056/07/11:05:26:07 |
| e0dcc642-4394-4e75-8c4b-41ab31f8264f | 2059/03/21:22:25:22 |
| e1637e45-e2f9-4f04-bd8d-3ebbf6b756de | 2087/07/29:17:55:28 |
| e1980bc5-a7f0-4061-ad06-73c1cef6c345 | 2017/10/10:22:19:31, 2017/10/13:16:07:41 |
| e2a6c125-676c-499f-b9ce-98d4e7dc6be6 | 2020/03/31:13:33:31 |
| e2fd1a7e-b3ed-4a09-91d6-18e7e8608bb5 | 2021/01/06:21:03:51 |
| e5a13210-2313-4fb7-b60f-7083eef6fa46 | 2016/03/27:01:17:22 |
| e78983d4-927b-4201-b920-7f3d409b2e75 | 2018/09/19:00:19:15 |
| e7b2d291-2867-47fd-becd-c82fe1d4bd5e | 2017/06/01:13:26:40, 2017/05/31:21:36:14, 2018/02/21:17:49:50, 2017/06/01:13:20:56, 2017/05/31:21:40:56 |
| e808ba8d-4b91-4686-a4ed-62344cd58d89 | 2017/06/27:02:48:00 |
| e881dca0-eb38-4449-ae29-9933227faa4e | 2022/06/21:20:13:46 |
| e88d2b82-2467-4529-bfd9-c237de3ae3ab | 2025/02/19:19:19:52 |
| e88fc1ca-2ccc-4e78-9b48-6724a403729c | 2090/02/25:11:03:41 |
| e9d1157c-a023-4d7d-863b-e18d20249df2 | 2018/11/08:21:27:56 |
| eb9197b5-1e70-4596-9f86-9f7e5b14feb9 | 2019/08/28:08:48:48 |
| ec1fe2be-2ebf-423d-af68-39c88b00389c | 2022/07/01:20:46:47 |
| ec73f6cc-c6ff-4b63-80aa-2791b126c15f | 2020/05/22:12:10:58 |
| edb2cdf5-6da6-4575-a36e-b24844dc71d7 | 2038/08/05:03:52:34, 2076/06/25:20:17:37, 2038/04/02:11:04:39 |
| f290eefe-cd6b-4233-82e0-9cff58655a71 | 2071/12/26:06:19:21 |
| f2cce10d-2503-422d-892a-5bba504eaa46 | 2018/09/05:14:35:11, 2019/08/06:09:29:08, 2019/08/05:09:16:40 |
| f2dc67bf-960a-428b-8731-e8b844f70719 | 2018/10/05:16:48:51 |
| f5230425-206c-498d-85a2-638d649d5023 | 2020/06/01:15:17:45, 2020/06/23:09:45 |
| f55fbf4e-e503-4815-be13-d205f6ed0649 | 2018/10/10:15:33:01 |
| f6926643-d13d-4b9f-bef2-f13c25765b49 | 2049/09/04:09:02:35 |
| f73bf6d7-c331-47ce-88b4-8870bd1e8292 | 2018/09/03:01:51:27 |
| f778cbf2-e2d0-4907-80ef-e782dab0eebd | 2022/06/22:21:06:50 |
| f783ae2e-6d3a-4f4f-bda2-2bac41003f76 | 2023/06/15:10:18:12 |
| f8fe0670-c070-46e1-9b07-41764f7f1760 | 2024/03/26:17:08:07 |
| f915a715-989f-4ee3-9699-d6a08df9376b | 2048/10/03:10:35:59, 2018/12/29:20:42:34, 2018/10/04:04:03:12, 2019/08/21:18:16:11, 2019/04/17:13:55:05, 2018/11/09:23:12:52, 2018/02/08:02:14:32, 2019/01/14:02:48:08, 2066/12/31:16:19:19 |
| fc3b4705-8225-46f1-97ab-8d155a3c461d | 2024-04-28 20:22:22 |
| fc43b805-7742-4fd2-873a-7bd536fc5d22 | 2016/01/24:01:39:00 |
| fc849199-b6d4-45cb-8792-4c75599fb43f | 2021/07/16:00:09:35 |
| feaee873-ecf1-4e95-ac04-fcb1c4088a06 | 2021/06/20:15:21:22 |
| ff518bf3-1f9b-4e53-b9f2-aa0029dc6d45 | 2061/10/27:00:27:16 |
