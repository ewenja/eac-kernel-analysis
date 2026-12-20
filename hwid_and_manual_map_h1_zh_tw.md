# EAC EOS (`h1.sys`)：HWID 蒐集與手動映射驅動偵測完整整理

這篇整理另一份 EasyAntiCheat EOS 核心驅動樣本 **`h1.sys`** 的靜態分析與 Unicorn 反虛擬化（devirtualization）結果。

先幫初學者交代背景：EAC 的驅動很大一部分邏輯被包在一個自訂虛擬機器區段（`seg006`）裡，直接打開 IDA 只會看到一堆跳來跳去的 handler。分析者把 `seg006` 反虛擬化、清除無效分支並重建 import table 後，得到乾淨的 `h1_devirt.sys`，才能看清裡面的 9 大類硬體身分蒐集面與 7 層手動映射（manual-map）偵測機制。

---

## 樣本與反虛擬化數據

| 項目 | 數值 |
|---|---|
| 原始樣本 | `h1.sys` |
| 原始大小 | `48,421,888` bytes (`46.18 MB`) |
| 反虛擬化後檔案 | `h1_devirt.sys` |
| 清理後大小 | `3,963,904` bytes (`3.78 MB`) |
| 體積縮減比例 | `91.8%` |
| Rebase 基址 | `0x0` |
| 原始載入基址 | `0xfffff80767800000` |
| Image 大小 | `0x2e33000` |
| 移除區段 | `seg006`（完整移除） |
| IDA 美化腳本 | `h1_devirt_ida.py` |
| 反虛擬化函式數 | `1,833` |
| `.pdata` 執行時函式條目 | `3,363` |
| 折疊的 VM 指令數 | `7,920,684` |
| 移除的不透明分支述詞 | `62,629` |
| 乾淨返回路徑 | `590` |
| 已驗證 PE imports | `49` |
| 解密的執行時字串 | `177` |
| 套用的 `DIR64` relocation | `6,468` |
| 參考的 `ntoskrnl` 基址 | `0xfffff8033f400000` |

### 證據狀態定義

| 狀態 | 意思 |
|---|---|
| **Measured** | 位址、字串、指令、IOCTL、OID、GUID 或 API 在二進位檔或執行時直接觀察到 |
| **Decrypted** | 透過 `seg006` 反虛擬化或 Unicorn 模擬還原出來 |
| **Inferred** | 根據已觀察機制推導，不當成字面常數 |
| **Unknown** | 仍在 VM 保護碼內，尚未於執行時還原 |

**範圍限制：** 仍加密在 `seg006` 內、尚未完整還原的項目包括：額外 registry 路徑、完整的 TPM 命令序列、以 affine 或 MBA 算術建構的額外 32-bit 常數，以及沒有以明文出現的字串與 IOCTL。

---

## 一、9 大硬體與系統身分蒐集面

### 1.1 TPM 2.0 與 Measured Boot

**TBS API：**

| 符號 | 解析位址 | 用途 |
|---|---|---|
| `tbs.sys!Tbsi_Context_Create` | `0xfffff803443b8690` | 建立 TPM Base Services context 以送出原生 TPM 2.0 命令 |
| `tbs.sys!Tbsi_Get_OwnerAuth` | `0xfffff803443b8920` | 查詢 TPM owner / endorsement hierarchy 授權資訊 |

**TPM EK 憑證儲存路徑：**

```text
\Registry\Machine\System\CurrentControlSet\Services\TPM\WMI\
Endorsement\EKCertStore\Certificates\
```

共有 9 個虛擬化函式存取該路徑：

| 反虛擬化函式名稱 | Rebased `.devirt` 位址 | 原始 `seg006` 位址 | Thunk |
|---|---:|---:|---:|
| `devirt_TPM_EK_208C72` | `0x3bc060` | `0x4177cd` | `0x208c72` |
| `devirt_sub_7DCF4` | `0x3bc0a0` | `0x417991` | `0x7dcf4` |
| `devirt_sub_9AD30` | `0x3bc0d0` | `0x418823` | `0x9ad30` |
| `devirt_sub_AE6EB` | `0x3bc130` | `0x419198` | `0xae6eb` |
| `devirt_sub_88BD8` | `0x3bc1e0` | `0x41a9bd` | `0x88bd8` |
| `devirt_sub_628C8` | `0x3bc290` | `0x41bdac` | `0x628c8` |
| `devirt_sub_278346` | `0x3bc3a0` | `0x41e2f8` | `0x278346` |
| `devirt_OfflineUniqueID_677C0` | `0x3bc720` | `0x4266e1` | `0x677c0` |
| `devirt_sub_CF159` | `0x3bc780` | `0x42793f` | `0xcf159` |

`devirt_OfflineUniqueID_677C0` 同時也會讀取 `OfflineUniqueIDRandomSeed`。

**Measured Boot 紀錄路徑：**

```text
\SystemRoot\Logs\MeasuredBoot\
```

對應函式為 `devirt_TPM_MeasuredBoot_1D4A75`（`.devirt` `0x3bfb90`、原始 `seg006` `0x4817de`、thunk `0x1d4a75`），用於讀取 TCG measured boot 資料，包含 PCR 量測值與開機時期韌體／硬體紀錄。

### 1.2 UEFI 與 NVRAM

| 識別項目 | 函式 | `.devirt` 位址 | 原始 `seg006` 位址 | 說明 |
|---|---|---:|---:|---|
| `BootOrder` | `devirt_UEFI_BootVars_ABF2E` | `0x3bad30` | `0x3f1ccc` | UEFI 開機順序條目 |
| `BootCurrent` | `devirt_UEFI_BootVars_AABA8` | `0x3bbc20` | `0x40fb90` | 目前作用中的開機條目 |
| `Boot%04X` | `devirt_UEFI_BootVars_AB9F3` | `0x3ba870` | `0x3e7f15` | 逐一列舉 EFI 載入選項 |

新手小知識：EFI 載入選項裡面常常藏著硬體資訊，包括 GPT 磁碟 GUID、分割區、PCI/NVMe/SATA 路徑、LUN 值以及 MBR 簽章。

EFI 裝置路徑格式化函式：`eac_format_efi_device_path` / `sub_A8E56`（範圍 `0xa8e56..0xaa8f9`）。

| 模板 RVA | 格式字串 / 內容 | 對應識別碼 |
|---:|---|---|
| `0x34ed22` | `%016llx-%016llx` | GPT/分割區 GUID 或 EUI-64 |
| `0x34ed42` | `:lun=%llx` | SCSI/NVMe logical unit number |
| `0x34ed56` | `MBR:%08x` | MBR 磁碟簽章 |
| `0x34ed68` | 16-byte hardware-address 模板 | 硬體位址、IPv6、WWN 或 GUID |
| `0x34edf8` | `%02x:%02x:%02x:%02x:%02x:%02x` | Ethernet MAC |
| `0x34ee34` | `Part:%u` | 分割區編號 |
| `0x34ee44` | `CD:%u` | 光碟機索引 |
| `0x34ee50` | `%u.%u.%u.%u` | IPv4 位址 |

### 1.3 儲存裝置、磁碟、磁區與光碟機

**核心物件路徑：**

| 路徑 | 函式位址 | 用途 |
|---|---|---|
| `\Driver\disk` | `0x3ba7f3`, `0x3dcda5`, `0x44255f` | 直接透過 `disk.sys` 列舉磁碟裝置物件 |
| `\Driver\cdrom` | `0x45ba97` | 列舉光碟機裝置物件 |
| `\Device\HarddiskVolume%u` | `0x449d20` | 依序開啟邏輯磁碟磁區 |
| `\\?\GLOBALROOT` | `0x4afdb9` | 開啟原始 NT namespace 磁區或裝置路徑 |

**IOCTL 與 FSCTL 常數：**

| 常數 | API 名稱 | 觀察用途 | RVA 證據 |
|---:|---|---|---|
| `0x002D1400` | `IOCTL_STORAGE_QUERY_PROPERTY` | 取得廠商、型號、韌體版本、序號與協定屬性 | `0x1f321c4` |
| `0x0004D008` | `IOCTL_SCSI_MINIPORT` | 直接送給 SCSI/NVMe miniport，取得 identify/SMART 序號 | `0x2bfe9e` |
| `0x00070000` | `IOCTL_DISK_GET_DRIVE_GEOMETRY` | 磁柱、磁軌、磁區與每磁區 byte 數 | `0x17dfb8` |
| `0x00560000` | `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` | 邏輯磁區對應實體磁碟 | `0x3370b6` |
| `0x00090064` | `FSCTL_GET_NTFS_VOLUME_DATA` | NTFS 磁區序號、MFT LCN、叢集與磁區 metadata | `0x352f78..0x353018` |
| `0x002D5000` | `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` | 儲存 dataset / 裝置屬性查詢 | `0x304447` |

### 1.4 GPU、顯示卡與螢幕 EDID

**GPU 介面卡 registry：**

```text
\Registry\Machine\System\CurrentControlSet\Control\Class\
{4d36e968-e325-11ce-bfc1-08002be10318}\0000
```

讀取欄位 `DriverDesc`（位址 `0x450ba9`），內含檢查 Microsoft Basic Display Adapter（用來輔助偵測 VM）。

**螢幕 EDID registry：**

```text
\Registry\Machine\System\CurrentControlSet\Enum\DISPLAY
```

位址 `0x3ee5a5`，讀取 `Device Parameters\EDID`（內含製造商 ID、產品碼與螢幕序號）。
介面 GUID：`GUID_DEVINTERFACE_MONITOR` = `e6f07b5f-ee97-4a90-b076-33f57bf4eaa7`（RVA `0x3256dc`）。

### 1.5 網路卡與 MAC 位址

- Registry 欄位：`NetCfgInstanceId`（位址 `0x47bd8d`），用來把 NDIS miniport 跟 TCP/IP 設定檔對應起來。
- PnP 介面 GUID：`GUID_DEVINTERFACE_NET` = `cac88484-7515-4c03-82e6-71a87abac361`（RVA `0x324704`）。
- Callback 註冊：`sub_9D1B2`（`0x9d238` -> `sub_2776A5`）與 `sub_9DF50`（`0x9dfe5` -> `sub_2776F6`）。

**NDIS OID 與格式化函式：**

| 識別碼 | 數值 / 位址 | 說明 |
|---|---:|---|
| `OID_802_3_PERMANENT_ADDRESS` | `0x01010101` | 寫死在網卡上的原始 MAC |
| `OID_GEN_VENDOR_ID` | `0x00010106`, `0x2c0738` | 3-byte IEEE OUI 廠商代碼 |
| MAC formatter | `0x34edf8` | 6-byte MAC |
| IPv4 formatter | `0x34ee50` | IPv4 位址 |
| IPv6 / hardware formatter | `0x34ed68` | 16-byte 硬體位址或 IPv6 |

### 1.6 PCI 匯流排、直接 Port I/O 與實體記憶體

- 核心列舉路徑：`\Driver\pci`（`0x3ef43b`），直接列舉 PCI bus device objects。
- 直接存取 PCI 設定空間（混淆後寫入 `0x0CF8`，從 `0x0CFC` 讀取）：
  - `sub_244496`（`0x244496..0x244704`）
  - `sub_244704`（`0x244704..0x2449d3`）
  - 位址格式為 `0x80000000 | BDF | register`，執行 `out` 前會先經過混淆算術。
- 原生 port I/O helper：

```text
insb   0x28ba30
insw   0x28ba40
insd   0x28ba60
outsb  0x28bce0
outsw  0x28bcf0
outsd  0x28bd10
```

- 實體記憶體資源表：`\Registry\Machine\Hardware\ResourceMap\System Resources\Physical Memory\`
  - `devirt_PhysMem_ResourceMap_203F51`（`.devirt` `0x3bb110`、原始 `seg006` `0x3f97d5`）
  - `devirt_sub_1E200E`（`.devirt` `0x3bb070`、原始 `seg006` `0x3f8367`）

### 1.7 SMBIOS 與 WMI

- SMBIOS 韌體表簽章：`'RSMB'` / `0x52534D42`（RVA `0x3245a4`）。常見表格類型：Type 0（BIOS）、Type 1（系統 UUID 與序號）、Type 2（主機板序號／產品）、Type 3（機殼序號）、Type 4（處理器身分）、Type 17（記憶體條序號與料號）。
- WMI 限制路徑：`\Registry\Machine\System\CurrentControlSet\Control\WMI\Restrictions`，由 `devirt_WMI_Restrictions_95D88`（`.devirt` `0x3bc9f0`、原始 `seg006` `0x42b429`）讀取。

### 1.8 CPU、Hypervisor、系統表與時序探針

**CPUID：**
- 原生檢查函式：`sub_2A21F0`（`0x2a21f0`）、`sub_2A22C0`（`0x2a22c0`）。
- 廠商字串：`GenuineIntel`、`AuthenticAMD`。
- 已確認的 leaf：`0`、`1`、`7`（另有動態計算的 leaf）。
- `XGETBV` 位置：`0x2a2233`、`0x2a23e6`。
- 指令數統計：`.text` 區段 `20` 個、`seg006` 區段 `89` 個。
- 虛擬化 CPUID 廠商檢查函式：
  - `devirt_CPUID_Vendor_216BC2`（`.devirt` `0x3b9220`、原始 `0x3bd5f6`）
  - `devirt_CPUID_Vendor_2730E`（`.devirt` `0x3beae0`、原始 `0x4646df`）
  - `devirt_CPUID_Vendor_31A6E`（`.devirt` `0x3c25d0`、原始 `0x4ce174`）

**RDMSR：**
- 原生指令數：`10`；`seg006` 指令數：`91`。
- `.text` 範例位址：`0x026250`、`0x064557`、`0x064574`、`0x064597`、`0x129e77`、`0x18ba18`、`0x18bb12`、`0x18bb40`、`0x2173bb`。

**中央硬體指令分派器：`eac_hw_insn_dispatcher` / `sub_12856C`（`0x12856c..0x12c783`）：**

| 指令 / 類別 | 位址 |
|---|---:|
| `CPUID` | `0x12b0ec` |
| `RDMSR` | `0x129e77` |
| `WRMSR` | `0x128a3e` |
| `RDTSC` | `0x129fa9` |
| `RDTSCP` | `0x129e18` |
| `SIDT` | `0x129ec8` |
| `SGDT` | `0x12a242` |
| `WBINVD` | `0x128aa0` |

額外系統暫存器 helper：`SLDT`（`0x28ad30`）、`SMSW`（`0x28ad40`）、`STR`（`0x28ad50`）。

**時序指令數統計：**

| 位置 | `RDTSC` | `RDTSCP` |
|---|---:|---:|
| `.text` | `24` | `1` |
| `seg006` | `552` | `12` |

### 1.9 Windows 作業系統、Code Integrity、密碼學與核心環境

| 項目 | 位址 / 證據 |
|---|---|
| 離線硬體唯一識別碼種子 | `OfflineUniqueIDRandomSeed`（`0x4266e1`） |
| Windows 產品路徑 | `\Registry\Machine\Software\Microsoft\Windows\CurrentVersion`（`0x47198d`） |
| 快取 OS build 標籤 | `10.0.19041.7181_64_B61ECFD9` |
| 共享系統時間 | `KUSER_SHARED_DATA->SystemTime`（`0xfffff78000000014`，引用處 `0x45a76c`） |
| 自訂核心簽章者原則 | `CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners`（`0x3b9ab2`） |
| Code Integrity 函式庫 | `ci.dll!CiInitialize`（`0x4a87d3`） |
| 系統憑證庫 | `%s\SOFTWARE\Microsoft\SystemCertificates\%s\Certificates\`（`0x34f01a`） |
| CNG primitive provider | `Microsoft Primitive Provider / ObjectLength`（`0x3c9097`） |
| Prefetch 路徑 | `\SystemRoot\Prefetch\`（`0x48efc5`） |
| 核心除錯驅動 / 裝置 | `\Device\kldbgdrv`（`0x485e38`）、`\Device\WFP`（`0x485a30`）、`Beep.sys`（`0x40bf81`, `0x49c5e6`） |

---

## 二、7 層手動映射（Manual-Map）核心驅動偵測

新手說明：正常載入的 Windows 驅動會出現在 `PsLoadedModuleList` 裡，也會有完整的 `.pdata` 展開資訊。手動映射（manual map）就是繞過系統載入器，直接把驅動程式碼塞進核心記憶體裡執行，所以「名單上找不到它」。以下 7 層就是用來抓這種藏在記憶體裡的程式碼。

| # | 偵測層 | 核心機制 |
|---:|---|---|
| 1 | 核心堆疊回溯（Kernel stack walking） | `RtlLookupFunctionEntry`、`.pdata` unwind 驗證、檢查返回位址與 RIP 是否屬於已載入模組 |
| 2 | 逐核心 DPC/NMI 檢查 | `KeSignalCallDpcSynchronize`、`KeSignalCallDpcDone`、`KeGetCurrentProcessorNumberEx`、逐核心中斷狀態 |
| 3 | 系統執行緒與隱藏執行緒列舉 | `PsLookupThreadByThreadId`、`PsLookupProcessByProcessId`、`KeStackAttachProcess`、系統執行緒起始位址與 notify routine 檢查 |
| 4 | 核心 Pool 與可執行配置掃描 | Pool/tag 過濾、`PoolBigPageTable`、`NonPagedPool`、可執行配置與殘留 PE header 檢查 |
| 5 | Driver/Device 物件與 IRP hook 完整性 | 直接檢查 `\Driver\*` 與 `Beep.sys`、`MajorFunction` / IRP 分派表與 code-cave patch |
| 6 | CI 與核心 callback hook 檢查 | Code Integrity 狀態、除錯器旗標、bug-check callback、crash-dump hook |
| 7 | 硬體效能計數器與鑑識痕跡 | PMU/LBR 計數器、retpoline 檢查、Prefetch 分析 |

### 2.1 核心堆疊回溯

- 觀察呼叫：`ntoskrnl.exe!RtlLookupFunctionEntry`（位址 `0x4b52c6`），函式群為 `EAC::StackWalk::UnwindStackFrame_*`。
- 標記條件：返回位址不在任何合法已載入模組內、RIP 不在 `PsLoadedModuleList` 內、或位址缺乏有效的 `.pdata` unwind 資訊。

### 2.2 逐核心 DPC/NMI 檢查

- API：`KeSignalCallDpcSynchronize`（`0x412e95`）、`KeSignalCallDpcDone`（`0x4c0970`）、`KeGetCurrentProcessorNumberEx`（`0x48bde5`）。
- AOB 證據：`.text` `0x324e48`（`mov rdx, gs:[0x20]; add rdx, 0x3140`）、`.text` `0x30d190`（`HalStopProfileInterrupt+0x1b8e`）。

### 2.3 系統執行緒與隱藏執行緒列舉

- API：`PsLookupThreadByThreadId`、`PsGetThreadId`、`PsGetThreadProcess`、`PsLookupProcessByProcessId`、`KeStackAttachProcess`、`PsTerminateSystemThread`。
- AOB：`0x32aa70` -> `ntoskrnl!PsCreateSystemThreadEx+0x354`；`0x32aad8` -> `ntoskrnl!PsSetLegoNotifyRoutine+0x7b8`（`PsSw` tag）。

### 2.4 核心 Pool 掃描與合法 Pool Tag 過濾表

合法 pool tag 過濾表（`.rdata` `0x327220`）：

```text
ClfC, ClfI, ClfO, Clfs
CM11, CM12, CM13, CM14, CM15, CM16, CM17, CM18,
CM19, CM20, CM21, CM22, CM23, CM24, CM25, CM26,
CM27, CM28, CM29, CM30, CM31, CM32
CMAl, CMCa, CMSb, CMSc
Cont, Dcdd, Devi, EtwB, UdMI, Uref
UsbC, WDIs, Wdog, WfpC
```

相關配置 API 與 AOB：`MmFreeContiguousMemory`、`ExAllocatePoolWithTag`、AOB `0x312a90`、`0x344698`、`0x3446e0`，用來檢查 `PoolBigPageTable` / `NonPagedPool` 中沒有檔案背書的可執行記憶體與殘留 PE header。

### 2.5 Driver/Device 物件與 IRP Hook 完整性

檢查對象：`\Driver\disk`（`0x3ba7f3`, `0x3dcda5`, `0x44255f`）、`\Driver\pci`（`0x3ef43b`）、`\Driver\cdrom`（`0x45ba97`）、`\Driver\`（`0x406fe8`）、`Beep.sys`（`0x40bf81`, `0x49c5e6`）。
標記行為：`MajorFunction` 指標被替換、`IRP_MJ_DEVICE_CONTROL` 被劫持、以及指向手動映射記憶體的 `.text` code-cave patch。

### 2.6 Code Integrity、除錯器與 Crash-Hook 檢查

| 檢查項目 | 位址 / AOB 證據 |
|---|---|
| `KdDebuggerEnabled` / `KdPitchDebugger` | PAGEKD AOB `0x30d168`（`ntoskrnl!ExAllocatePool3+0xfb8`） |
| 除錯器鎖 | `.text` AOB `0x30d110`（`KdReleaseDebuggerLock+0x824`） |
| Bug-check callback | `.text` AOB `0x3342a0`（`KeDeregisterBugCheckCallback+0x75`） |
| Crash-dump 驅動 | `.text` AOB `0x3342d0`（`IoLoadCrashDumpDriver+0x86b`） |
| CI trusted-origin claim | PAGE AOB `0x3446b8`（`CI.dll!CiSetTrustedOriginClaimId+0x16a75`） |
| CI 初始化 | `ci.dll!CiInitialize`（`0x4a87d3`） |
| 核心簽章者原則 | `CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners`（`0x3b9ab2`） |

### 2.7 硬體計數器與鑑識痕跡

- 硬體計數器設定：AOB `0x329fe0`（`ntoskrnl!KeSetHardwareCounterConfiguration+0x58`），支援 PMU/LBR 分支追蹤。
- Retpoline 檢查位置：`0x48ab63`、`0x48b856`、`0x48bde5`、`0x48c058`、`0x48d627`、`0x48e67c`、`0x48efc5`。
- Prefetch 痕跡檢查：`\SystemRoot\Prefetch\`（`0x48efc5`）。

---

## 三、關鍵核心 AOB 特徵碼清單

| RVA | 區段 | 長度 | 解析目標 |
|---:|---|---:|---|
| `0x30d110` | `.text` | `32` | `ntoskrnl!KdReleaseDebuggerLock+0x824` |
| `0x30d168` | `PAGEKD` | `9` | `ntoskrnl!ExAllocatePool3+0xfb8` |
| `0x30d190` | `.text` | `19` | `ntoskrnl!HalStopProfileInterrupt+0x1b8e` |
| `0x324e48` | `.text` | `17` | `ntoskrnl!RtlDeleteHashTable+0x90` |
| `0x329fe0` | `PAGE` | `24` | `ntoskrnl!KeSetHardwareCounterConfiguration+0x58` |
| `0x32aa70` | `PAGE` | `23` | `ntoskrnl!PsCreateSystemThreadEx+0x354` |
| `0x32aad8` | `PAGE` | `15` | `ntoskrnl!PsSetLegoNotifyRoutine+0x7b8` |
| `0x3342a0` | `.text` | `9` | `ntoskrnl!KeDeregisterBugCheckCallback+0x75` |
| `0x3342d0` | `.text` | `13` | `ntoskrnl!IoLoadCrashDumpDriver+0x86b` |
| `0x3446b8` | `PAGE` | `6` | `CI.dll!CiSetTrustedOriginClaimId+0x16a75` |

---

## 四、黑名單與裝置檢查

| 項目 | 位址 | 說明 |
|---|---:|---|
| `\Device\kldbgdrv` / `kldbgdrv` | `0x485e38` | 核心除錯／記憶體存取驅動（LiveKD / BYOVD 類型） |
| `\Device\iubesks` | `0x466a8c` | 被標記或監控的核心裝置物件 |
| `Beep.sys` | `0x40bf81`, `0x49c5e6` | 常見 IRP / code-cave hook 目標 |
| `\Device\WFP` | `0x485a30` | Windows Filtering Platform 裝置檢查 |

使用者可見提示字串：`Please close %s`、`Game Security Violation Detected`（位址 `0x436853`、`0x3d04eb`）。

憑證與簽章檢查字串：`Authenticode`、`Wintrust`、`Softpub`、`ROOT`、`AuthRoot`、`FlightRoot`、`TrustedAppRoot`、`CA`、`ci.dll!CiInitialize`、`CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners`。

---

## 五、重建的 49 個核心 Import（`.eimp`）

```text
FLTMGR.SYS!FltRegisterFilter
ntoskrnl.exe!ExAcquireFastMutex
ntoskrnl.exe!ExAcquirePushLockExclusiveEx
ntoskrnl.exe!ExAcquireResourceExclusiveLite
ntoskrnl.exe!ExAcquireSpinLockExclusive
ntoskrnl.exe!ExAllocatePoolWithTag
ntoskrnl.exe!ExFreePoolWithTag
ntoskrnl.exe!ExGetPreviousMode
ntoskrnl.exe!ExReleasePushLockExclusiveEx
ntoskrnl.exe!IoAcquireRemoveLockEx
ntoskrnl.exe!IoReleaseRemoveLockEx
ntoskrnl.exe!IofCompleteRequest
ntoskrnl.exe!KeEnterCriticalRegion
ntoskrnl.exe!KeGetCurrentProcessorNumberEx
ntoskrnl.exe!KeInitializeEvent
ntoskrnl.exe!KeLeaveCriticalRegion
ntoskrnl.exe!KeQuerySystemTimePrecise
ntoskrnl.exe!KeQueryTimeIncrement
ntoskrnl.exe!KeReadStateSemaphore
ntoskrnl.exe!KeReleaseGuardedMutex
ntoskrnl.exe!KeResetEvent
ntoskrnl.exe!KeRevertToUserAffinityThreadEx
ntoskrnl.exe!KeSetEvent
ntoskrnl.exe!KeSignalCallDpcDone
ntoskrnl.exe!KeSignalCallDpcSynchronize
ntoskrnl.exe!KeStackAttachProcess
ntoskrnl.exe!KeUnstackDetachProcess
ntoskrnl.exe!KeWaitForSingleObject
ntoskrnl.exe!MmFreeContiguousMemory
ntoskrnl.exe!MmUnmapLockedPages
ntoskrnl.exe!MmUnmapVideoDisplay
ntoskrnl.exe!ObOpenObjectByPointer
ntoskrnl.exe!PsDereferenceSiloContext
ntoskrnl.exe!PsGetCurrentProcess
ntoskrnl.exe!PsGetCurrentThreadProcessId
ntoskrnl.exe!PsGetProcessExitProcessCalled
ntoskrnl.exe!PsGetProcessId
ntoskrnl.exe!PsGetProcessPeb
ntoskrnl.exe!PsLookupProcessByProcessId
ntoskrnl.exe!PsLookupThreadByThreadId
ntoskrnl.exe!PsReleaseProcessExitSynchronization
ntoskrnl.exe!RtlGetDefaultCodePage
ntoskrnl.exe!RtlLookupFunctionEntry
ntoskrnl.exe!RtlMultiByteToUnicodeN
ntoskrnl.exe!__C_specific_handler
ntoskrnl.exe!_vsnprintf
ntoskrnl.exe!_vsnwprintf
tbs.sys!Tbsi_Context_Create
tbs.sys!Tbsi_Get_OwnerAuth
```

---

## 六、仍在 VM 保護內、尚未完全還原的項目

執行時驅動把 416 個核心 API 指標藏在 `eac_decrypt_import_powmod` / `sub_BD49C` 後面（由 42.4 MB 的 `seg006` VM 呼叫）。以下項目的確切字面值仍在 VM 保護中，目前標記為尚未解析：

- `MachineGuid`
- `SystemBiosVersion`
- `DigitalProductId`
- `MountedDevices`
- `Enum\PCI`
- `Enum\USB`
- `Enum\SCSI`
- `Enum\DISPLAY`
- TPM `TPM2_ReadPublic` 的完整命令細節（其他樣本的實測紀錄見 [eac_tpm_usage_zh_tw.md](eac_tpm_usage_zh_tw.md)）
- 額外動態建構的 IOCTL 常數與 registry 路徑
