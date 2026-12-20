# EAC EOS：偵測項目總表、HWID 識別碼與系統殘留痕跡

這篇把另一組完整的 EAC EOS 觀察資料整理成三部分：**會偵測哪些行為**、**蒐集哪些硬體識別碼（HWID）與交叉驗證規則**、**在 Windows 系統上留下哪些痕跡與回報資料**。

寫給初學者的讀法：不用一次背完所有 API 名稱，先看表格的「是否偵測」和「怎麼抓」兩欄建立直覺，需要的時候再回來查詳細常數與位址。

---

## 一、常見偵測類型與對應核心機制

### 1.1 DLL / 程式碼注入類型

| 注入手法 | 偵測狀態 | 偵測方式 |
|---|---|---|
| `LoadLibrary` | 是 | `PsSetLoadImageNotifyRoutine`、模組黑名單 |
| Manual map（MDL / 實體記憶體） | 部分 | 堆疊回溯抓到來自未映射記憶體的 callback |
| Reflective DLL | 是 | 記憶體內容掃描、`PsLoadedModuleList` 無條目 |
| APC 注入 | 是 | Thread notify callback、APC 投遞時的堆疊回溯 |
| Thread hijack / `SetThreadContext` | 是 | Handle stripping 阻擋 `SetThreadContext`、執行緒起始位址驗證 |
| Process hollowing | 是 | Process creation notify、父行程關係檢查 |
| Module stomping | 部分 | PE hash 不一致（磁碟 vs 記憶體指紋）、區段啟發式檢查 |
| DLL sideloading | 是 | Image load notify 對每個載入映像檔計算雜湊 |
| 配置記憶體內的 shellcode | 是 | 堆疊回溯（返回位址不在任何已載入模組內） |
| `NtCreateSection` 型注入 | 是 | Image load notify 觸發 |
| Atom bombing | 部分 | 記憶體內容掃描可能抓到 payload |
| ThreadlessInject / PoolParty | 部分 | 若 payload 碰到被監控區域，記憶體掃描可能偵測 |

### 1.2 核心驅動類型

| 驅動類型 | 偵測狀態 | 偵測方式 |
|---|---|---|
| 未簽章驅動（`NtLoadDriver`） | 是 | `SeRegisterImageVerificationCallback` 在執行前拒絕 |
| 測試簽章驅動 | 是 | BCD testsigning 檢查與憑證鏈驗證 |
| 已知 BYOVD（`RTCore64`、`dbk64`、Dell DBUtil、Intel NAL、GIGABYTE） | 是 | 加密 SHA-1 黑名單（42 筆）、名稱黑名單（4,674 次比對） |
| 未知且具合法 WHQL 簽章的 BYOVD | 否 | 通過憑證鏈檢查且不在黑名單內 |
| Cheat Engine 核心驅動（`dbk64.sys`） | 是 | 硬編碼於模組黑名單 |
| 手動映射驅動 | 部分 | 堆疊回溯抓未映射位址呼叫、`PsLoadedModuleList` 無條目 |
| 含開發路徑 PDB 的驅動 | 是 | 約 30 組加密路徑樣式比對 |
| 憑證已撤銷的驅動 | 是 | 憑證鏈驗證、CRL 檢查 |

### 1.3 Hypervisor 與虛擬化偵測

| 技術 | 偵測狀態 | 偵測方式 |
|---|---|---|
| CPUID leaf `0x1` bit 31（HV present） | 是 | 直接檢查（bit 設為 1 代表 hypervisor 運作中） |
| 自訂 HV 廠商字串 | 是 | 讀取 CPUID `0x40000000`，未知廠商會被標記 |
| CPUID 功能過濾 | 是 | 跨 leaf 一致性檢查，缺漏特徵代表有過濾 |
| MSR hooking（`LSTAR`、`SYSENTER_EIP`） | 是 | 在 `CLI`/`STI` 下做 read-modify-write，回讀不符代表被攔截 |
| EPT page splitting（執行 vs 讀取分離） | 部分 | `INVLPG` 強制 TLB miss，重新 page walk 可揭露分離 |
| TSC 操控 | 是 | `RDTSC` 搭配 `CPUID` 校正的四重檢查、`WRMSR` + `RDPMC` 時序 |
| Hyper-V 映像檔竄改（`hvix64`/`hvax64`） | 是 | 磁碟 vs 記憶體雜湊比對 |
| Type-1 hypervisor | 部分 | MSR 探針與 RDTSC 時序，但無磁碟二進位檔可比對雜湊 |
| VBS / HVCI 狀態變更 | 是 | `VslGetSecurePciEnabled` 檢查 |
| HV 共享頁面異常 | 是 | `NtQuerySystemInformation(0xC5)`，異常位址樣式 |
| ACPI 表格竄改 | 是 | 從 4 處呼叫 `HalAcpiGetTableEx`，檢查 `SLIC`、`MADT`、`FADT` |

### 1.4 DMA 與韌體層偵測

| 技術 | 偵測狀態 | 偵測方式 |
|---|---|---|
| PCILeech 預設 FPGA（Xilinx ID） | 是 | PCI 設定空間掃描（512 次 `HalGetBusDataByOffset` + port `0xCF8`/`0xCFC` I/O） |
| 偽造 Vendor/Device ID 的客製 FPGA | 否 | 外觀與合法 PCI 裝置相同 |
| Thunderbolt DMA 介面卡 | 部分 | 記錄 PCI 裝置存在 |
| IOMMU bypass | 部分 | VBS 狀態檢查確認 IOMMU 是否啟用 |
| 異常 BAR 設定的 DMA 裝置 | 是 | 遍歷 PCI bus/device/function 拓樸 |
| 修改過的 UEFI 韌體 | 是 | SMBIOS 與 CPUID 交叉驗證、ACPI 表格探針 |
| Bootkit（修改 MBR/VBR） | 是 | TPM PCR 不一致、Secure Boot 鏈驗證 |
| UEFI bootkit（韌體 DXE） | 是 | TPM PCR[0-7] 不一致、韌體表解析 |
| Early-launch 驅動注入 | 是 | TPM PCR[11] 不一致 |
| 啟用 BCD test-signing | 是 | Registry BCD 項目檢查 |
| 竄改磁碟上的 `ntoskrnl`/`securekernel` | 是 | 磁碟 vs 記憶體映像雜湊比對 |

### 1.5 EAC 監控的呼叫與自身使用的核心工具

**被監控（防止作弊呼叫）：**
`NtOpenProcess`、`NtOpenThread`、`NtDuplicateObject`（皆透過 `ObRegisterCallbacks` 剝奪 `VM_READ`/`VM_WRITE`/`VM_OPERATION`/`SET_CONTEXT`/`GET_CONTEXT`/`SUSPEND_RESUME`）、`NtWriteVirtualMemory`、`NtAllocateVirtualMemory`、`NtProtectVirtualMemory`、`PsCreateSystemThread`、`NtCreateThreadEx`、`NtSetContextThread`、`NtLoadDriver`/`ZwLoadDriver`、`MmLoadSystemImage`。

**EAC 註冊的核心 Callback：**
`ObRegisterCallbacks`、`PsSetCreateProcessNotifyRoutine(Ex)`、`PsSetCreateThreadNotifyRoutine`、`PsSetLoadImageNotifyRoutine`、`SeRegisterImageVerificationCallback`、`FltRegisterFilter`、`KeRegisterNmiCallback`、`DbgSetDebugPrintCallback`、自訂 WinTrust provider。

**EAC 主動呼叫的核心 API（偵測用途）：**

| API | 用途 |
|---|---|
| `RtlWalkFrameChain` | 堆疊框架擷取（callback 中 1% 取樣） |
| `RtlVirtualUnwind` + `RtlLookupFunctionEntry` | 逐框架驗證返回位址 |
| `MmCopyVirtualMemory` / `MmCopyMemory` | 讀取遊戲記憶體頁與安全核心讀取 |
| `PsLookupProcessByProcessId` | PID 解析（每輪掃描 512 筆） |
| `PsLookupThreadByThreadId` | TID 解析（每週期 1,000+ 筆） |
| `PsGetProcessImageFileName` | 行程名稱黑名單比對 |
| `SeQueryInformationToken` | Token 權限、使用者 SID、AppContainer SID |
| `ObReferenceObjectByName` | 具名物件查詢（如 `\Driver\disk`） |
| `CiValidateFileObject` | 磁碟簽章檔與行程映像檔比對 |
| `HalGetBusDataByOffset` | PCI 設定空間讀取（512 次） |
| `HalAcpiGetTableEx` | ACPI 表格讀取（4 處） |
| `IoWMIOpenBlock` + `IoWMIQueryAllData` | WMI / SMBIOS 讀取 |
| `FltReadFile` | 透過 minifilter 讀檔 |
| `RtlCompareString` | 模組名稱黑名單（4,674 次呼叫） |
| `NtQuerySystemInformation(0x05)` | 完整行程清單 |
| `NtQuerySystemInformation(0x0B)` | 所有已載入模組（64 次呼叫） |
| `NtQuerySystemInformation(0x10)` | 全系統開啟的 handles |
| `NtQuerySystemInformation(0x67)` | SMBIOS / ACPI 韌體表 |
| `NtQuerySystemInformation(0xC5)` | Hypervisor 共享頁面 |

### 1.6 記憶體掃描、除錯器偵測與通訊管道偵測

**記憶體掃描方式：** `MmCopyVirtualMemory` 4096-byte 分頁 SHA-256、SIMD 內容掃描（SSE2/AVX/AVX2/AVX-512，每週期 16-64 bytes）、AOB 特徵碼掃描、磁碟 vs 記憶體 PE header 逐欄比對、各區段雜湊（排除 `.rsrc`/`.reloc`）、區段屬性檢查（標記 W+X）、marker-bounded XOR 解碼雜湊、import/export 指標歸屬檢查、硬體 CRC32C 檢查、spinlock 記憶體監控點、CR3 頁表遍歷。

**工具與反除錯檢查：**
- 黑名單與行程名掃描：Cheat Engine（`dbk64.sys` + 行程）、x64dbg、ReClass.NET、Process Hacker / System Informer、IDA Pro。
- 核心除錯器（WinDbg）：`KdDebuggerEnabled`、`INT 1`/`INT 3` SEH 陷阱。
- Frida / DBI：`RDTSC` 時序偵測。
- 額外時序通道：`RDTSC`+`CPUID` 四重比對、`WRMSR`+`RDPMC`、`KUSER_SHARED_DATA` 時戳。

**通訊管道偵測：**

| 通訊方式 | 偵測狀態 | 說明 |
|---|---|---|
| 具名裝置物件（Named device object） | 是 | 列舉 `\Device\` 目錄 |
| 具名共享記憶體（Named section） | 是 | Handle table 掃描 |
| 具名管道（Named pipe） | 是 | 列舉 `\Device\NamedPipe\` |
| 未具名裝置物件 | 部分 | `IoEnumerateDeviceObjectList` |
| 未具名共享記憶體（kernel handle） | 部分 | 非純核心獨占時仍可能在 handle 表出現 |
| MDL 共享頁面 | 否 | 無 handle、無 section 物件 |
| 實體記憶體映射 | 否 | 無 handle、無 section、無物件 |
| WNF state data | 否 | 未見到 EAC 掃描 WNF |
| PCI BAR 暫存器通訊 | 否 | 在作業系統物件模型之外 |
| 驅動間直接函式呼叫 | 是 | 堆疊回溯 |

**各項目執行頻率：** 堆疊回溯（callback 內 1%）、`ObRegisterCallbacks`（全系統每次 handle 操作）、行程掃描（連續，512 PID/pass）、執行緒列舉（連續，1000+ TID/cycle）、記憶體完整性（週期性）、模組黑名單（10+ 完整遍歷 `PsLoadedModuleList`）、PCI 設定掃描（初始化 + 週期性 512 次讀取）、匯出表走訪（FLTMGR 10K+、hal 4.4K、cng 2.9K、CI 571）、minifilter（每次檔案 I/O）、RDTSC 時序（初始化）、程式碼自檢（週期性）、憑證庫掃描（約 1000 次 `NtQueryValueKey`、約 550 次 `NtOpenKey`）。

---

## 二、HWID 識別碼與交叉驗證規則

### 2.1 蒐集的硬體識別碼總表

| 識別碼 | 來源 | 格式字串 | 位址 | 優先權 |
|---|---|---|---|---|
| SMBIOS UUID | Type 1 System Info | `%016llx-%016llx` | `0x140300AEA` | CRITICAL |
| SMBIOS System Serial | Type 1 System Info | 128-bit ID 一部分 | `0x140300B30` | CRITICAL |
| SMBIOS Board Serial | Type 2 Baseboard | 128-bit ID 一部分 | - | CRITICAL |
| SMBIOS Enclosure Serial | Type 3 Enclosure | 指紋一部分 | - | - |
| 記憶體序號 | Type 17 Memory Device | 指紋一部分 | - | MEDIUM |
| Processor ID | Type 4 / CPUID Leaf 1 EAX | 指紋一部分 | - | MEDIUM |
| Processor Brand String | CPUID `0x80000002-4` | 48 字元字串 | - | MEDIUM |
| MBR Disk Signature | MBR sector 0 offset `0x1B8` | `MBR:%08x` | `0x140300B1E` | HIGH |
| SCSI LUN | SCSI inquiry | `:lun=%llx` | `0x140300B0A` | - |
| Disk Serial | SCSI inquiry / SMART | 指紋一部分 | - | HIGH |
| Partition Index | 分割表 | `Part:%u` | `0x140300BFC` | LOW |
| MAC Address（永久） | NDIS permanent | `%02x:%02x:%02x:%02x:%02x:%02x` | `0x140300BC0` | HIGH |
| IPv4 Address | 介面卡設定 | `%u.%u.%u.%u` | `0x140300C18` | LOW（DHCP 會變） |
| 光碟機 | 裝置列舉 | `CD:%u` | `0x140300C0C` | - |
| TPM Endorsement Key | `Tbsi_Context_Create` -> `Tbsip_Submit_Command` | hash | - | 硬體綁定，軟體難以偽造 |
| TPM PCR Values | TCG 2.0 event log | PCR[0-14] | - | 硬體封存 |
| PCI Device IDs | `HalGetBusDataByOffset` + port `0xCF8`/`0xCFC` | vendor:device 配對 | - | MEDIUM（DMA 情境） |
| CPUID Feature Flags | Leaves `0x1`, `0x7` | bitmask | `DAT_14030a240` | - |
| CPUID Vendor String | Leaf `0x0` | 12 字元 | - | - |

**解析的 SMBIOS 表格類型：** Type 0（BIOS）、Type 1（系統製造商／產品／序號／UUID）、Type 2（主機板）、Type 3（機殼）、Type 4（處理器 ID 與時脈）、Type 11（OEM 字串）、Type 17（DIMM 序號與料號）、Type 127（結尾標記）。
蒐集介面為 `IoWMIOpenBlock(MSSmBios_RawSMBiosTables)` + `IoWMIQueryAllData` + `NtQuerySystemInformation(0x67)`，並且會驗證韌體表中的 `CsIc` / `CrIc` 標籤標記（遺失或無效會被視為異常）。

**已知標記的 PCI 裝置：**

| Vendor | Device | 裝置 |
|---|---|---|
| `0x15AD` | `0x0405` | VMware SVGA |
| `0x15AD` | `0x0740` | VMware vmxnet3 |
| `0x15AD` | `0x07B0` | VMware PVSCSI |
| `0x1AF4` | `0x1000-0x107F` | VirtIO (KVM/QEMU) |
| `0x1414` | `0x5353` | Hyper-V video |
| `0x1B36` | `*` | QEMU |
| Xilinx default | - | PCILeech / Screamer FPGA |

### 2.2 伺服器端比對流程（`FUN_140149b2d`）

1. 讀取當下實際硬體數值。
2. 伺服器下發 `check_bitmask`，決定這一輪要檢查哪些識別碼。
3. 以每筆條目獨立的 PRNG XOR key schedule 解密預期封禁值。
4. 進行不分大小寫比對（`& 0xDF` mask）。
5. 命中後設定 `BAN_FLAG`，並經由兩階段驗證（主比對 -> 次要查詢 -> 確認）降低誤判。
6. 比對完成後立即把解密緩衝區歸零。

### 2.3 跨來源一致性檢查

只改單一識別碼會被判定前後矛盾，常見檢查規則包含：
- SMBIOS Type 4 處理器資料必須與 CPUID 一致。
- SMBIOS 製造商必須與 ACPI OEM 表格一致。
- MAC 前三碼（OUI）必須屬於真實廠商。
- 磁碟序號格式必須符合對應控制器類型。
- 透過 `IOCTL_STORAGE_QUERY_PROPERTY`、SMART 與 SCSI inquiry 讀到的磁碟序號必須一致。
- SMBIOS 韌體表必須通過 `CsIc` / `CrIc` 標籤驗證。

---

## 三、系統殘留痕跡與伺服器回報內容

### 3.1 Registry 痕跡

| 路徑 | 記錄內容 |
|---|---|
| `HKLM\SYSTEM\CCS\Services\EasyAntiCheat_EOS` | 驅動服務機碼與偵測紀錄 |
| `HKLM\SYSTEM\CCS\Services\EasyAntiCheat_EOS\*` | 個別行程偵測結果數值 |
| `HKLM\SYSTEM\CCS\Services\EasyAntiCheat` | 舊版非 EOS 服務機碼 |
| `HKLM\SYSTEM\CCS\Enum\*` | PnP 驅動列舉紀錄 |
| `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat` | 設定與安裝資訊 |
| `HKLM\SYSTEM\CCS\Control\WMI\Security` | WMI 存取稽核軌跡 |
| `HKCU\SOFTWARE\EpicGames\*` | 啟動器狀態與快取 |

### 3.2 檔案系統與 Windows OS 鑑識痕跡

- **EAC 相關目錄：** `C:\Program Files (x86)\EasyAntiCheat\`、`C:\Program Files (x86)\EasyAntiCheat_EOS\`、`%APPDATA%\EasyAntiCheat\`、`%LOCALAPPDATA%\EasyAntiCheat\`、`%ProgramData%\EasyAntiCheat\`、`%SystemRoot%\System32\drivers\EasyAntiCheat*.sys`、各遊戲目錄下的 `EasyAntiCheat\`。
- **憑證庫存取時間戳：** `ROOT`、`AuthRoot`、`TrustedAppRoot`、`FlightRoot`（位於 `HKLM\SOFTWARE\Microsoft\SystemCertificates\<Store>\Certificates\`）。
- **核心物件與 callback：** `\Device\EasyAntiCheat_EOS`、`\DosDevices\EasyAntiCheat_EOS`、`\EasyAntiCheat_EOS\*` 與各項 callback 在正常卸載時都會清除；若觸發 `0xEAC` bugcheck 則需重開機清除。
- **TEB 旗標：** `TEB.SystemReserved1[0xf]`，屬單次執行階段資訊，卸載時清除。
- **OS 層級執行痕跡：** `%SystemRoot%\Prefetch\EASYANTICHEAT*.pf`、`Amcache.hve`、`ShimCache`（`AppCompatCache`）、`SRUDB.dat`、`BAM/DAM`、`UserAssist`（ROT13）、Jump Lists、`USN Journal`、Windows Event Logs（`System.evtx` 等）。
- **當機紀錄（若觸發 `INT 0x29` / bugcheck `0xEAC`，樣本內共 174 處）：** `MEMORY.DMP`、`Minidump\*.dmp`、`%ProgramData%\Microsoft\Windows\WER\`、Event Log 中的 BugCheck 事件。
- **網路快取：** DNS 快取、ARP 快取、防火牆紀錄。

### 3.3 伺服器端保留資料與 TLV 回報欄位

伺服器端保存的資料（本機無法刪除）包含：複合 HWID 指紋、偵測遙測紀錄、加密封禁資料庫、Epic/EOS 帳號與 HWID 關聯、遊戲 ID 與偵測設定檔、TPM attestation（PCR 與開機鏈量測）、連線 IP 紀錄。

偵測觸發時透過 PRNG stream cipher 加密、Oodle 壓縮，經 TLS 送往 `*.easy.ac` 的 TLV 欄位包含：
- 偵測類型代碼
- 證據虛擬位址
- 行程名稱與 PID
- 模組 SHA-256 雜湊
- 堆疊返回位址追蹤
- HWID 複合指紋
- 時戳（`KUSER_SHARED_DATA`）
- Game ID
- 開機環境資訊
