# EAC Kernel Analysis

這個 repo 整理了 **Easy Anti-Cheat (EAC)** 核心驅動與使用者模式元件的逆向分析筆記，同時收錄一份補充用的 **Echo Tool** 規則分析與 **EA Javelin** 對照筆記。

內容設計成兩種讀法：如果你剛接觸反作弊逆向，可以先讀新手導讀建立觀念；需要查具體的 RVA、IOCTL、OID、GUID、API 或封包欄位時，再進對應的技術章節查表。

僅供安全研究與教育用途。本 repo 不提供作弊程式、漏洞利用或繞過手法。

---

## 新手從這裡開始

1. [eac_beginner_report_zh_tw.md](eac_beginner_report_zh_tw.md)：用白話講清楚 EAC 怎麼運作、核心層與使用者層分別在看什麼、不同樣本為什麼長得不一樣。
2. [eos_sys_beginner_walkthrough_zh_tw.md](eos_sys_beginner_walkthrough_zh_tw.md)：新版 `EasyAntiCheat_EOS.sys` 靜態重驗證的白話導讀。
3. [eac_tiers_and_community_signal_zh_tw.md](eac_tiers_and_community_signal_zh_tw.md)：為什麼「裝了 EAC 不等於有開」、常見說法與實際證據的對照。

---

## 新增重點報告（2026 更新）

| 檔案 | 內容重點 |
|---|---|
| [eac_tpm_usage_zh_tw.md](eac_tpm_usage_zh_tw.md) | 執行 Rust 時攔截到的 TPM 呼叫流程：`IOCTL 0x0022C00C` 封包格式、`tbs.sys`/`tpm.sys` byte 0 改寫、SRK 與 `0x810EAC00` 雙重讀取一致性檢查、`TPM2_GetCapability` 存在性檢查 |
| [eac_crypto_protocol_zh_tw.md](eac_crypto_protocol_zh_tw.md) | `EasyAntiCheat_EOS.sys` 密碼學與 IOCTL 分析：AES-256-CBC 金鑰還原、ECDSA-P256 驗章、`EAC::SelectHashAlgorithm`、44-byte `0x0022E023` challenge-response、816-byte `0x0022E017` 明文憑證指紋通道 |
| [hwid_and_manual_map_h1_zh_tw.md](hwid_and_manual_map_h1_zh_tw.md) | `h1.sys`（46.18 MB -> `h1_devirt.sys` 3.78 MB）反虛擬化結果：9 大類 HWID 蒐集面、7 層手動映射偵測、合法 pool tag 過濾表、10 條核心 AOB 特徵碼、49 個重建 import |
| [eac_hwid_and_traces_zh_tw.md](eac_hwid_and_traces_zh_tw.md) | 偵測項目總表（注入、驅動、Hypervisor、DMA、通訊管道、執行頻率）、19 項 HWID 識別碼與交叉驗證規則、`FUN_140149b2d` 伺服器比對流程、本機與 OS 鑑識痕跡、TLV 回報欄位 |
| [eos_driver_probes_and_sites_zh_tw.md](eos_driver_probes_and_sites_zh_tw.md) | Fortnite `eos.sys`（C317）平台與 CPU 探針附錄：PCI `offset 0x04` 全 1 判斷、ACPI 表格、HPET/APIC、CPUID 時序、TF/BTF/`MOV SS`、synthetic MSR、VMREAD、替代 CR3 實驗與 LVT PMI 屏蔽、`win32kbase.sys + 0x28E058` 暫時 callback slot、完整呼叫點 RVA 表 |
| [echo-detections/README.md](echo-detections/README.md) | **非 EAC 補充**：Echo Tool (`v7.6.8`) 4 層偵測規則文件（1,089 條簽章規則索引、55 條內建 YARA、9 個反混淆 JS 偵測腳本、17 條自訂 YARA、83 個 YARA-X 規則字串表） |

---

## 完整文件索引

### 核心架構與早期靜態分析

| 檔案 | 涵蓋內容 |
|---|---|
| [detection_methods.md](detection_methods.md) | `EPROCESS` 掃描、VAD tree、handle 檢查、SSDT hook 偵測、反 VM |
| [ioctl_and_driver_tracking.md](ioctl_and_driver_tracking.md) | Ring-3 與 Ring-0 IOCTL 通訊、加密函式分派機制、driver 黑名單 |
| [crypto_and_obfuscation.md](crypto_and_obfuscation.md) | P-256 ECC 實作、NTT 運算、SHA/MD5 套件、字串與函式混淆手法 |
| [telemetry.md](telemetry.md) | 184-byte 遙測封包逐欄位分析、XOR 混淆層、傳輸流程 |
| [spoofer_detection.md](spoofer_detection.md) | 六個 HWID 來源、跨來源一致性驗證、韌體層偵測 |
| [function_map.md](function_map.md) | 200+ 個 IDA 標注函式的位址對照表 |
| [usermode_eac_app.md](usermode_eac_app.md) | Ring-3 EAC 服務：啟動流程、heartbeat、反除錯、後端認證 |
| [external_cheat_detection.md](external_cheat_detection.md) | 記憶體讀取器偵測、DMA 缺口、overlay 偵測、handle 掃描 |
| [internal_cheats_and_injectors.md](internal_cheats_and_injectors.md) | 各種 DLL 注入技術及對應的 EAC 偵測方式 |
| [usermode_techniques.md](usermode_techniques.md) | 不依賴核心驅動的純 Ring-3 操作技術分析 |
| [vulnerabilities_and_gaps.md](vulnerabilities_and_gaps.md) | 各子系統偵測缺口與限制整理 |

### EOS Driver 追蹤與樣本重驗證

| 檔案 | 涵蓋內容 |
|---|---|
| [startup_runtime_analysis.md](startup_runtime_analysis.md) | `EasyAntiCheat_EOS.sys` 啟動階段 runtime 觀察與可信度判讀 |
| [eos_sys_2026_05_static_revalidation.md](eos_sys_2026_05_static_revalidation.md) | 較新 `EasyAntiCheat_EOS.sys` 樣本靜態重驗證（校正 import、section 角色與殼層次差異） |
| [eos_sys_beginner_walkthrough_zh_tw.md](eos_sys_beginner_walkthrough_zh_tw.md) | 上述靜態重驗證的初學者導讀 |
| [eos_driver_analysis_zh_tw.md](eos_driver_analysis_zh_tw.md) | Fortnite 版 `eos.sys` 模擬執行時研究（生命週期、worker 樹、硬體身分、XXTEA 紀錄、ETW 遙測、覆蓋率與證據邊界） |
| [eos_driver_probes_and_sites_zh_tw.md](eos_driver_probes_and_sites_zh_tw.md) | 上述研究的完整平台探針、CPU 檢查與 API 呼叫點 RVA 附錄 |

### 支線、跨產品對照與補充

| 檔案 / 資料夾 | 涵蓋內容 |
|---|---|
| [apex_dump.md](apex_dump.md) | Apex PE dump 與 offset 萃取工具筆記（與 EAC 本體分析分開） |
| [eac_vs_javelin_zh_tw.md](eac_vs_javelin_zh_tw.md) | EAC / EOS 與 EA Javelin（EAAC）的保護模型與分析難度對照 |
| [echo-detections/README.md](echo-detections/README.md) | Echo Tool (`v7.6.8`) 偵測規則與分析文件（非 EAC） |
| `battleye-analysis/`（repo 根目錄） | BattlEye 核心驅動 `BEDaisy.sys` 與 `BEClient_x64.dll` 分析筆記 |
| `akros-analysis/`（repo 根目錄） | Akros Anti-Cheat (`akros.ac`) 核心驅動 `driver.sys` 3.0.0.0 分析筆記 |
| [CHANGELOG.md](CHANGELOG.md) | 更新紀錄 |

---

## EAC 整體架構

EAC 橫跨三個層級：雲端後端、使用者模式程式（Ring-3）與核心驅動（Ring-0）。

```text
+------------------------------------------------------+
|            EAC 雲端後端 (Epic 伺服器)                 |
|  - 接收加密與壓縮的遙測報告                           |
|  - 下發 check_bitmask 與特徵更新                      |
|  - 執行跨來源比對與帳號/HWID 封禁                     |
+--------------------------+---------------------------+
                           | HTTPS + ECC 簽名 / TLS TLV
+--------------------------v---------------------------+
|       使用者模式 EAC 程序 (Ring-3)                    |
|  EasyAntiCheat.exe / EasyAntiCheat_EOS.exe           |
|  - 啟動與監管遊戲行程、驗證檔案完整性                 |
|  - 透過 IOCTL 與核心驅動通訊                          |
|  - 維持 heartbeat 與上傳遙測                          |
+--------------------------+---------------------------+
                           | DeviceIoControl (IOCTL)
+--------------------------v---------------------------+
|       核心驅動 (Ring-0: EasyAntiCheat_EOS.sys)        |
|  - Process / Thread / Handle / Image callbacks       |
|  - VAD tree、記憶體頁面與 Pool 掃描                  |
|  - 模組/驅動列舉 (PsLoadedModuleList / PiDDB)        |
|  - 硬體身分蒐集 (SMBIOS / Disk / MAC / PCI / TPM)    |
|  - CPU / Hypervisor 探針與完整性檢查               |
|  - 加密分派、XXTEA/ECC/NTT 密碼學與壓縮              |
+------------------------------------------------------+
```

---

## 早期主樣本基本資訊（靜態基準）

| 屬性 | 值 |
|---|---|
| 檔案類型 | PE32+ Windows Kernel Mode Driver (`.sys`) |
| 架構 | AMD64 (x86-64) |
| 載入基址 | `0xFFFFF807C1E10000` |
| `DriverEntry` | `0xFFFFF807C1F8B8F0` |
| 映射大小 | 約 8 MB |
| 編譯器 | MSVC |
| 除錯符號 | 移除（無 PDB、無具名 export） |
| Import table | 早期樣本不存在（API 經由加密分派解析）；較新 `2026-03-11` EOS 樣本與 `h1_devirt.sys` 則有極小或已重建的 import table |
| 呼叫慣例 | `__fastcall` |
| 程式碼簽名 | Microsoft Authenticode / WHQL |
| 特殊位址參考 | `0xFFFFF78000000014`（`KUSER_SHARED_DATA.TickCountLow` / `SystemTime`） |

---

## 閱讀前要記住的事

1. **不同遊戲、不同 build 差異很大。** 早期樣本幾乎沒有 import table，2026-03 的 EOS 樣本有極小 import table，Fortnite `eos.sys`（約 44.6 MB）與 `h1.sys`（約 48.4 MB）則有龐大的 VM 保護區段。位址和常數不能跨版本硬套。
2. **「有這條程式碼分支」不等於「每次執行都有跑到」。** 尤其是反虛擬化探針（例如替代頁表根實驗）與模擬環境下的觀察，都要對照報告裡標明的證據狀態。
3. **本 repo 區分不同產品。** `apex_dump.md` 是遊戲資料結構萃取，不是 EAC 本體；`echo-detections/` 是使用者端鑑識掃描工具，也不是 EAC。
