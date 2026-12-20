# EOS Driver 平台探針、CPU 檢查與 API 呼叫點參考

這篇是 [eos_driver_analysis_zh_tw.md](eos_driver_analysis_zh_tw.md) 的完整技術附錄，整理自同一份 Fortnite 版 `eos.sys`（SHA-256 `020d5da6b881408ced33be09b92dc45e12e641b8b3c91f3a327429e5027fef74`）的追蹤紀錄（除另有標註外，統計數來自 C317）。

新手建議讀法：每一小節開頭都有一句白話說明「這段在查什麼」，後面的 RVA、組語和計數保留原樣方便對照。

---

## 一、PCI、ACPI 與實體記憶體存取

### 1.1 PCI 列舉（512 次 `HalGetBusDataByOffset`）

驅動在 C317 裡透過兩個 worker 執行緒把 PCI 匯流排掃了一輪（各 256 次，共 512 次）：
- 32 次回傳 4 bytes；480 次無裝置。
- 第一筆成功回應：`86 80 53 9B`（Vendor `8086`、Device `9B53`）。
- 呼叫橋接位址：`0x0038F630..0x0038F644`。

```text
0038F630  mov rsp, r12
0038F633  call 0x36217F
0038F638  lea rsp, [rsp+1C0h]
0038F640  call qword ptr [rsp+8]
0038F644  lea rsp, [rsp-1C0h]
```

### 1.2 PCI 設定空間讀取（272 次 `HalpPCIConfig`）

Worker 404 另外發起 272 次 `HalpPCIConfig` 讀取（全部為讀取，無寫入）：
- 2 次完整 256-byte header
- Offset `0x0E`（header type）、`0x34`（capability-list pointer）、`0x04` 附近
- `0x100+` 延伸設定空間存取嘗試
- 模擬身分：`8086:9B53`、`8086:1901`
- 結果：260 次不存在的虛擬函式、8 次已設定 header 讀取、4 次未建模延伸尾端存取。

### 1.3 `offset 0x04` 的全 1（`0xFFFFFFFFFFFFFFFF`）檢查

短時間診斷 run C388（事件 19735199-19735202）擷取到 `seg 0 / bus 0 / slot 0` offset `0x04` 回傳 `00 00 00 00 05 00 00 06` 後的處理邏輯：

```text
021E4450  mov r13, qword ptr [rbx+48h]
021E4496  cmp r13, -1
021E449A  lea r13, [rsp+28h]
021E449F  cmove rbp, r13
021E44CB  cmovne r11, qword ptr [r15]
021E4505  cmovne rax, qword ptr [rsp+8]
021E450B  add rsp, 30h
021E450F  pop rbp
021E4510  jmp rax
```

白話說明：這段把讀回來的 8 bytes 拿去跟 `-1`（`FFFFFFFFFFFFFFFF`）比對。實測只有全 1 時會走向 `0x39EE09`，其餘數值走 `0x3E65AF`。它是「裝置回應是否無效」的哨兵判斷，不是比對 Vendor/Device ID，也尚未直接等同於 DMA/IOMMU 偵測結論。

### 1.4 ACPI 表格請求（共 12 次）

`DMAR` x3、`IVRS` x2、`APIC` x3、`WAET` x2、`HPET` x1、`DSDT` x1。
其中 `DMAR` 與 `IVRS` 讓驅動能讀取 DMA remapping / IOMMU 設定（但此追蹤尚未還原最終判定）。快照內實際提供 `APIC` 與 `HPET`。

### 1.5 HPET、Local APIC 與 Physical Alias

- HPET：實體位址 `0xFED00000`，事件 `890738`，RVA `0x26F1926`（`mov rax, qword ptr [rax]`），讀值 `0x0429B17F8086A201`。
- Local APIC：實體位址 `0xFEE000F0`，事件 `8570269`，RVA `0x730208`（`mov ecx, dword ptr [r12]`），讀值 `0x1FF`。
- Physical alias 計數（C317）：MMIO 觀察 `6,118`（`fixture=none` 占 `6,116`）、I/O-space mapping `2,298` / unmap `2,298`、physical-copy `9,056`。多數 MMIO 分類紀錄其實是透過 coherent physical alias 讀到的普通記憶體，不是硬體暫存器。

---

## 二、反虛擬化與 CPU 探針（22,527 筆篩選事件）

### 2.1 Hypervisor CPUID Leaf 與系統查詢

- CPUID leaf `0x40000000`：事件 `892191`（RVA `0x3D590A`）、事件 `19699243`（RVA `0x3E0190`）。
- CPUID leaf `0x40000100`：事件 `19699248`（RVA `0x3FD702`）。
- 模擬環境回傳：`EAX=0x1004`、`EBX=0x1324`、`ECX=0x64`、`EDX=0`；時序迴圈裡的 leaf 1 回傳 `ECX=0x7FFAFBFF`（bit 31 未設）。即便如此，驅動仍繼續執行後續探針。
- `NtQuerySystemInformation(197)`（`SystemHypervisorSharedPageInformation`）：事件 `42622`，回傳 `user_va=0`、`virtual_hypervisor_present=0`。

### 2.2 CPUID 時序對照迴圈（RVA `0x179CDC`）

驅動先跑 100 次「`RDTSC` -> `CPUID` -> `RDTSC`」，再跑 100 次「`RDTSC` -> `RDTSC`」當基準線。
在模擬環境中，虛擬時鐘在 `CPUID` 後強制加至少 150 tick、兩次讀取間至少加 1 tick，因此 C317 看到 `CPUID` 累加 `15,000` vs 基準線 `100`（這是模擬器時鐘策略，不能當作真機 150 倍變慢）。

### 2.3 TF / BTF / MOV SS 例外探針

這四種組合用來檢查 hypervisor 或除錯器在 `CPUID` 後的單步例外（`#DB` / `STATUS_SINGLE_STEP`）投遞位置是否符合 CPU 硬體規格：
- TF + CPUID：`STATUS_SINGLE_STEP` @ `0x237C08`
- TF + MOV SS + CPUID：`STATUS_SINGLE_STEP` @ `0x237BD8`
- BTF + CPUID：`STATUS_SINGLE_STEP` @ `0x237C10`
- BTF + MOV SS + CPUID：`STATUS_SINGLE_STEP` @ `0x237BE1`
- 統一處理常式：`0x439280`（TF mask `0x100`，`IA32_DEBUGCTL` 測試值 `0` 與 `2`）。

### 2.4 Synthetic MSR 掃描與 VMREAD 探針

- **Synthetic MSR 掃描：** 依序用 `RDMSR` 讀取 `0x40000000` 到 `0x400000FF` 共 256 個 MSR（RVA `0x38BF09`）。成功與 fault 都會匯合到同一條回傳路徑（`0x38BF1E`），以 `rbx=0/1` 區分是否發生例外。
- **VMREAD 探針（RVA `0x237C26`）：** 正常執行會回傳 `0`（成功）、`1`（`VMfailValid`）或 `2`（`VMfailInvalid`）；C317 裡因為 VMX 未啟用，觸發 `#UD` 進入 EOS handler。

### 2.5 CR3 重載與替代頁表根（Alternate Page-Table Root）實驗

驅動內含兩段同值 `mov rax, cr3; mov cr3, rax`（`0x35CFF3`、`0x35D1EE`），以及一段更積極的頁表實驗（trampoline `0x1B8EE1` -> `0x35AA30` -> `0x14CBAD` 寫入替代 CR3 -> `0x58FCA` 還原原始 CR3）：
- 使用遮罩：`0x0000FFFFFFFFF000`（bits 12-47）、`0xFFFF000000000FFF`（其餘位元）。
- 把兩個 4 KiB 緩衝區填滿 `0xFF`，在修改後的映射下依序執行 `RDTSC` -> `CPUID(eax=0, ecx=0)` -> `SIDT` -> `SGDT` -> `RDTSC`（RVA `0x35FB5F..0x35FB8F`），完成後還原頁表並恢復 CR3。
- **在該實驗前後，驅動會暫時屏蔽 Local APIC 的效能監控中斷（LVT PMI）並在結束後還原：**
  - xAPIC 模式：讀 `[base+0x340]`（`0x14D242`），設 bit 16 `0x10000`（`0x35B587`），還原時清 bit 16 `0xFFFEFFFF`（`0x8BF73`）。
  - x2APIC 模式：`RDMSR 0x834`（`IA32_X2APIC_LVT_PMI`，`0x35D2CB`），設 bit 16 後 `WRMSR`（`0x3612AF`），還原時清 bit 16 後 `WRMSR`（`0x35F935`）。
  - 只有「原本未屏蔽」時才會屏蔽並於事後還原；原本已屏蔽則維持原狀。
- **證據邊界：** C317 的 666 次 `CPUID` 事件中未執行到 `0x35FB6C`，574 次 MSR 事件也未存取 `0x830`/`0x834`。此路徑來自原始位元組重建與受控測試，不代表在主追蹤 run 中有觸發，也無法證實所謂「NMI storm」說法。

### 2.6 Debug Register、RTM、PMU、XCR 與 Intel PT

- **Debug registers（C317）：** 讀取 `2,252` 次（穩態 `2,181`）、寫入 `243` 次（穩態 `228`），範例指令 `0x404652`（`mov rax, dr7`）、`0x366D09`（`mov dr0, rax`）。另有 `310` 次例外觸發與處理。
- **RTM（`XBEGIN`/`XEND`，RVA `0x237B90` / `0x237B9A`）：** C317 紀錄 `XBEGIN` `4,520` 次、`XEND` `4,520` 次、單次返回探針 `4,516` 次、映射返回觀察 `2,258` 次。
- **PMU 最小取樣：** 設定 `IA32_PERFEVTSEL0 = 0x4200C0`，以 `RDPMC`（`0x224759`）保留較小計數值。
- **XCR 與 RDTSC（C317）：** `XGETBV` `5` 次、`XSETBV` `4` 次、`XCR0 = 0x7`、`RDTSC` `4,545` 次。
- **Intel Processor Trace：** 寫入 `IA32_RTIT_CTL = 0x2105`（開啟 OS、ToPA、BranchEn；不含 user-mode 追蹤），bridge 位於 `0x4110C8..0x4110FD`。

---

## 三、Stack Walking 證據與 `win32kbase.sys` 暫時 Callback Slot

- **Stack walking（C317）：** 核心呼叫清單中 `RtlVirtualUnwind`、`RtlWalkFrameChain`、`RtlCaptureStackBackTrace`、`RtlLookupFunctionEntry`、`RtlCaptureContext` 的呼叫數均為 **0**。紀錄中的 `unwind_step: 5` 與 `cross_frame_unwind: 5` 來自模擬器的例外分派器。（註：其他樣本如 `h1.sys` 確實有直接呼叫 `RtlLookupFunctionEntry`，因此不能推論所有 EAC build 都不做 stack walking。）
- **暫時 `win32kbase.sys` callback slot：** 驅動把 `eos.sys + 0x237A00` 寫入 `win32kbase.sys + 0x28E058`（指令 `0x294984A: mov qword ptr [r10], r11`），並在約 `0.5000021` 虛擬秒後寫回原本的 `0`。在對應的 Windows 映像裡，`LeaveCrit` 會檢查該欄位非零並透過 CFG 呼叫它，但追蹤紀錄中尚未見到實際經由 `LeaveCrit` 觸發。

---

## 四、關鍵資料蒐集呼叫點（RVA 速查）

| 代號 | 用途 | 關鍵 RVA |
|---|---|---|
| R1 / R2 | `NtQueryValueKey` 讀取與計算大小 | `0x3D16D6..0x3D16F2`, `0x3E0B16..0x3E0B22` |
| R3 | 部分 registry 路徑讀取 | `0x19BB64..0x19BB81` |
| POL1-POL6 | boot environment / `NtQueryLicenseValue` / Secure Boot / DMA guard / IUM / enlightenment | `0x099230`, `0x42928C`, `0x3FEB24`, `0x3C68AB`, `0x432EE8`, `0x3776CE` |
| F1-F4 | SMBIOS、`BootCurrent`、`Boot0000`、`OfflineUniqueIDRandomSeed` | `0x3B3462`, `0x3849EA`, `0x406428`, `0x380D56` |
| D1 | `WmiMonitorID` | `0x3AECD7` |
| S1-S3 | Storage 請求建構、分派與快取 `STORAGE_DEVICE_DESCRIPTOR` 序號讀取 | `0x02062E`, `0x020733`, `0x13FC197` / `0x2A2D97F` / `0x262957E` |
| T1 / T2 | TPM bridge 與送出 | `0x42B730`, `0x06E393` |
| N1 | `GetIfTable2` | `0x3D5B06` |
| G1 | 共用 `MmCopyMemory` wrapper（GPU 物件與 16-byte 參考值） | `0x00DA69..0x00DA7A` |
| G2 | 共用紀錄加密與 linked list 附加（NVIDIA 紀錄與 PiDDB 紀錄） | `0x68C7FD`, `0x68F45B`, `0x38AF14`, `0x235112B`, `0x18166F1`, `0x232C4F5` |
| C1 | CPUID 廠商與簽章 | `0x24F0DA..0x24F0EE` |
| P1 / P2 | PCI 查詢 | `0x38F630`, `0x41DC7E` |
| H1 / A1 | HPET 與 Local APIC 讀取 | `0x26F1926`, `0x730208` |
| U1 | `ExUuidCreate` | `0x3FB4D5` |
| ETW1 | Consumer callback 解碼與分派（呼叫 `EOS+0x8B88A`） | `0x21A0AB..0x21A0CE` |
| PST1 / IPI1 | `KeCapturePersistentThreadState` / `KeIpiGenericCall` | `0x3F8993`, `0x429527` |
| DDB1 / DDB2 | `PiDDBLock` 取得與釋放 | `0x3B31DE`, `0x3A30BD` |
| DRV1-DRV3 | Loader 檢查、`PsSetLoadImageNotifyRoutine`、`SeRegisterImageVerificationCallback` | `0x06FDCD..0x06FE86`, `0x403801`, `0x107AD6` |
| CIW1 | 寫入 `CI\DebugFlags = 0x10` | `0x419FD8` |
| STR1-STR4 | 候選 key 重建、驅動名稱字組解碼、`RtlCompareString` wrapper、行程前綴不分大小寫比對（`SIL = 0xDF`） | `0x130350`, `0x130713`, `0x0D14F5`, `0x12FFD0` |

---

## 五、目前已確認的整體能力總覽

- **機器與開機身分：** `MachineGuid`、`ComputerHardwareId`、SMBIOS/registry/韌體來源、boot environment/firmware type、Secure Boot、Code Integrity、Windows build/QFE、custom kernel signer policy、boot variables、`OfflineUniqueIDRandomSeed`、ATA/SMART 身分、快取 `STORAGE_DEVICE_DESCRIPTOR` 序號、螢幕身分、TPM 公鑰資料、MAC/介面身分、version-1 UUID node（作為 ETW session ID）、GPU 物件與 16-byte 參考值、CPU 廠商與簽章。
- **平台特徵：** PCI vendor/device 列舉與設定空間讀取、PCI `offset 0x04` 全 1 判斷、`DMAR`/`IVRS`/`APIC`/`WAET`/`HPET`/`DSDT`、HPET/APIC 狀態、DMA guard、IUM、enlightenment 資訊、physical alias 與 physical copy。
- **核心驅動發現：** 系統模組更新、`\Driver` 列舉、`PsLoadedModuleResource`、`PiDDBLock` 與 `PiDDB` 遍歷（20 筆門檻）、loader `SectionPointer` 與 `FILE_OBJECT` 路徑、診斷碼 3/4/5、big-pool 與 pool-tag 清單、CI 與 hotpatch 狀態、image-load 與 image-verification callbacks、`RtlPcToFileHeader`、加密字串解碼與前綴比對。
- **紀錄保存：** Byte-wise XOR、45 筆 pool-tag 輪換、XXTEA（PiDDB 64 words / 6 rounds；NVIDIA UUID 16 words / 9 rounds）、mutex 保護的共用串列、明文清除、`DriverUnload` 釋放。
- **行程與映像檢查：** 大量行程／執行緒／handle 快照、PEB/原生與 WoW64 loader 遍歷、PE header 驗證、已卸載 DLL 歷史、import 名稱、working set、PPL 狀態、token integrity/groups/privileges、`DbgUiRemoteBreakin` 首 byte `0xE9` 檢查、Administrators SID（bit 21）、`NtOpenProcess` transfer byte 檢查、憑證名稱與 SHA-1。
- **遙測與事件處理：** 5 個 trace session 與 5 個即時 consumer、Threat Intelligence 訂閱（22 個解碼 keyword）、opcode `25` 分流、IPv4 收發 payload 與 loopback/PID 4 比對、PID 與目的埠計數表。
- **信任與原則：** `CI\DebugFlags` 寫入、初始化／卸載診斷值、minifilter 設定、`SystemCertificates`、`AuthRoot EncodedCtl`、Catalog RPC、Windows trust-provider stage tables。
- **執行環境探針：** Hypervisor CPUID leaves、Windows hypervisor 查詢、CPUID 時序基準比對、TF/BTF/`MOV SS`、synthetic MSR sweep、`VMREAD`、debug register、架構例外、RTM、mapped-return、PMU、XCR、`RDTSC`、Intel PT、CR3 重載與替代頁表根實驗、APIC LVT PMI 屏蔽、跨處理器 IPI、`KeCapturePersistentThreadState`。
