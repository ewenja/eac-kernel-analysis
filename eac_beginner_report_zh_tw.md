# EAC 新手導讀：它到底在檢查什麼

這份筆記寫給第一次接觸 **Easy Anti-Cheat (EAC)** 的讀者。目標是用白話把整套系統的邏輯講清楚，同時不省略核心名詞和具體機制。看完這篇，你再去翻各章節的表格和位址就不會迷路。

---

## 1. 先建立正確的直覺

很多初學者以為反作弊就是「一直掃記憶體，看到作弊特徵就封號」。EAC 的做法不是這樣，它把很多層普通檢查疊在一起：

1. **防堵**：先讓別的程式很難碰遊戲（例如用 `ObRegisterCallbacks` 把 handle 權限拔掉）。
2. **蒐證**：持續記錄系統狀態、驅動名單、硬體身分、行程行為與異常訊號。
3. **交叉比對與回報**：把資料壓縮加密後送到伺服器，由伺服器決定哪些項目要檢查（`check_bitmask`）、哪些組合構成違規。

所以它不是靠單一絕招，而是靠多層訊號疊加。

---

## 2. 兩層權限：Ring-3 與 Ring-0

Windows 把執行權限分成使用者模式（Ring-3）和核心模式（Ring-0）。

- **Ring-3（`EasyAntiCheat.exe` / `EasyAntiCheat_EOS.exe`）**：負責啟動遊戲、檢查檔案、維持 heartbeat、接收後端指令並傳送遙測。一般程式都跑在這一層，所以容易被 hook 或干擾。
- **Ring-0（`EasyAntiCheat.sys` / `EasyAntiCheat_EOS.sys`）**：跟 Windows 核心同一層權限。它可以註冊全系統的 callback、直接讀 `EPROCESS`、檢查 VAD tree、掃描 `PsLoadedModuleList` 與 `PiDDB`、讀取韌體表和 TPM。使用者模式的 hook 攔不到它。

詳細架構圖在 [README.md](README.md)，使用者模式細節在 [usermode_eac_app.md](usermode_eac_app.md)。

---

## 3. 為什麼逆向 EAC 這麼麻煩

如果你第一次把 `.sys` 檔拖進 IDA，通常會遇到四個障礙：

1. **Import table 被藏起來**：早期主樣本幾乎沒有 import table，呼叫 Windows API 前要先經過加密分派表解析。較新的 `2026-03-11` EOS 樣本則保留了極小 import（如 `FltRegisterFilter`、`__chkstk`），詳見 [eos_sys_2026_05_static_revalidation.md](eos_sys_2026_05_static_revalidation.md)。
2. **字串加密與混淆**：驅動名稱、路徑、常數常在執行時用滾動 XOR 或算術重建。
3. **龐大的虛擬化區段（VM）**：在 `h1.sys`（46.18 MB）裡，`seg006` 區段占了絕大部分體積，把 416 個核心 API 指標藏在 `eac_decrypt_import_powmod` 後面；反虛擬化移除 `seg006` 後，檔案縮減 91.8% 到 3.78 MB（見 [hwid_and_manual_map_h1_zh_tw.md](hwid_and_manual_map_h1_zh_tw.md)）。
4. **靜態檔案不等於執行時樣貌**：有些資料要等驅動真正跑起來、初始化完畢、甚至收到模擬回應後才會展開。這也是為什麼本 repo 同時收錄靜態分析、反虛擬化結果和模擬執行時追蹤（[eos_driver_analysis_zh_tw.md](eos_driver_analysis_zh_tw.md)）。

---

## 4. EAC 檢查的六個主要方向

### 4.1 誰在碰遊戲（Process、Handle 與 Overlay）

- 透過 `ObRegisterCallbacks` 攔截 `NtOpenProcess`、`NtOpenThread`、`NtDuplicateObject`，剝奪 `VM_READ`、`VM_WRITE`、`VM_OPERATION`、`SET_CONTEXT`、`GET_CONTEXT`、`SUSPEND_RESUME` 等權限。
- 直接讀取 `EPROCESS`、走訪 handle table、檢查異常的父子行程關係。
- 檢查視窗屬性與 overlay 行為。
- 細節：[detection_methods.md](detection_methods.md)、[external_cheat_detection.md](external_cheat_detection.md)。

### 4.2 遊戲記憶體裡有沒有不該出現的東西

- 遍歷 **VAD tree**（Virtual Address Descriptor），找可執行但沒有對應檔案的私有記憶體（`PAGE_EXECUTE_READWRITE` / `VadNone`）。
- 檢查已載入模組的磁碟 vs 記憶體 PE header 與區段雜湊（抓取 module stomping 或 inline hook）。
- 用 SIMD（SSE2/AVX/AVX2/AVX-512）掃描特徵與 AOB。
- 針對 `LoadLibrary`、Reflective DLL、APC 注入、Thread hijack、Process hollowing 等手法分別對應不同的 notify routine。
- 細節：[internal_cheats_and_injectors.md](internal_cheats_and_injectors.md)、[eac_hwid_and_traces_zh_tw.md](eac_hwid_and_traces_zh_tw.md)。

### 4.3 核心裡有沒有可疑驅動或手動映射程式碼

正常的 Windows 驅動會出現在 `PsLoadedModuleList` 裡，也有 `.pdata` 展開資訊。手動映射（manual map）就是繞過系統載入器把程式碼塞進核心記憶體。EAC 靠多層檢查對付它：

- **簽章與黑名單**：`SeRegisterImageVerificationCallback` 在載入前檢查簽章；比對 SHA-1 黑名單（42 筆已知 BYOVD）與模組名稱；掃描 `PiDDB` 歷史載入紀錄。
- **堆疊回溯（Stack walking）**：使用 `RtlLookupFunctionEntry` 驗證執行緒返回位址是否落在合法模組內。（註：`h1.sys` 有直接觀察到呼叫 `RtlLookupFunctionEntry`，而 Fortnite `eos.sys` 主追蹤 run C317 內則未見到呼叫紀錄，顯示不同 build 或觸發條件會有差異。）
- **Pool 掃描**：檢查 `PoolBigPageTable` 與 `NonPagedPool` 中沒有檔案背書的可執行配置與殘留 PE header。
- **Driver / IRP 完整性**：檢查 `\Driver\disk`、`\Driver\pci`、`\Driver\cdrom`、`Beep.sys` 等物件的 `MajorFunction` 是否被替換。
- 細節：[hwid_and_manual_map_h1_zh_tw.md](hwid_and_manual_map_h1_zh_tw.md)、[ioctl_and_driver_tracking.md](ioctl_and_driver_tracking.md)。

### 4.4 你是不是在虛擬機或 Hypervisor 裡

- 檢查 `CPUID` leaf `0x1` bit 31、`0x40000000` 廠商字串、`NtQuerySystemInformation(0xC5)`。
- 跑 `RDTSC` 搭配 `CPUID` 的基準時序對照迴圈。
- 測試 `TF`/`BTF`/`MOV SS` 搭配 `CPUID` 的單步例外行為、`RDMSR` 掃描 `0x40000000..0x400000FF`、`VMREAD` 行為。
- 在 `eos.sys` 原始程式碼中還有一段替代 CR3 頁表根實驗，前後會暫時屏蔽 Local APIC 的 LVT PMI（xAPIC offset `0x340` / x2APIC MSR `0x834` bit 16）。
- 完整指令與 RVA：[eos_driver_probes_and_sites_zh_tw.md](eos_driver_probes_and_sites_zh_tw.md)。

### 4.5 硬體身分（HWID）與 TPM

磁碟序號、MAC、SMBIOS 序號都可以分別偽裝，所以 EAC 把重心放在**跨來源一致性**與**難以偽造的硬體層**：

- **SMBIOS / 磁碟 / 網卡 / 螢幕 / PCI**：蒐集 Type 1/2/3/4/17、MBR 簽章、SCSI/SMART 序號、永久 MAC（`OID_802_3_PERMANENT_ADDRESS`）、螢幕 EDID、PCI 設定空間。並且驗證 SMBIOS `CsIc`/`CrIc` 標籤、以及不同 API 讀到的序號是否一致。
- **TPM 2.0**：執行 Rust 時攔截到的流程包含 `Tbsi_GetDeviceInfo`（`0x0022C01C`）兩次、`TPM2_ReadPublic(0x81000001)` 讀 SRK、背靠背兩次 `TPM2_ReadPublic(0x810EAC00)` 驗證一致性，再用 `TPM2_GetCapability(TPM_CAP_HANDLES, 0x810EAC00, 1)` 檢查該永久 handle 是否存在。細節見 [eac_tpm_usage_zh_tw.md](eac_tpm_usage_zh_tw.md)。
- **Server 端比對**：在 `FUN_140149b2d` 中，伺服器下發 `check_bitmask`，驅動解密封禁值做不分大小寫比對（`& 0xDF`），確認後立即把解密緩衝區歸零。細節見 [eac_hwid_and_traces_zh_tw.md](eac_hwid_and_traces_zh_tw.md)、[spoofer_detection.md](spoofer_detection.md)。

### 4.6 遙測與系統痕跡

- 核心蒐集到的結果會經過編碼、加密（例如 `eos.sys` 中觀察到的 XXTEA 紀錄、早期樣本中的 ECC/NTT 與 Zstd/Huffman、以及回報時的 PRNG stream cipher + Oodle + TLS TLV）送到後端。
- 執行期間也會在 Windows 留下常見痕跡：EAC 服務機碼、Prefetch、Amcache、ShimCache、SRUM、BAM/DAM、Event Log；若觸發 `INT 0x29` / bugcheck `0xEAC`，還會產生 `MEMORY.DMP` 或 `Minidump`。
- 細節：[telemetry.md](telemetry.md)、[crypto_and_obfuscation.md](crypto_and_obfuscation.md)、[eac_hwid_and_traces_zh_tw.md](eac_hwid_and_traces_zh_tw.md)。

---

## 5. 初學者最容易踩的三個誤區

1. **以為某款遊戲沒擋到 = EAC 沒這功能。** 不同遊戲的設定與啟用狀態不同，有時甚至裝了檔案但服務根本沒啟動。先看 [eac_tiers_and_community_signal_zh_tw.md](eac_tiers_and_community_signal_zh_tw.md)。
2. **把單一樣本的位址或常數當成永久真相。** EAC 每次更新 build 都會改變 RVA、混淆參數，甚至連 import table 有無都會變。
3. **混用「靜態存在」、「模擬觀察到」與「真機必然觸發」。** 看到一段程式碼存在，不代表它在每次遊戲執行時都會走到。

---

## 6. 補充閱讀：非 EAC 的偵測工具怎麼做

這個 repo 另外收錄了 [echo-detections/README.md](echo-detections/README.md)（Echo Tool `v7.6.8` 的規則分析）。它不是核心常駐反作弊，而是使用者端的掃描工具，透過簽章規則 JSON、YARA、YARA-X 與 JS 腳本去比對行程字串、DPS 紀錄和檔案特徵。拿來跟 EAC 並排閱讀，更容易看懂不同類型的反作弊各自在解決什麼問題。
