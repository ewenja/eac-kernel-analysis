# BEDaisy.sys 核心驅動偵測與回報機制（CodeDefender build）

這篇整理 **BattlEye** 核心驅動 `BEDaisy.sys`（約 40 MB 的 CodeDefender build）裡面的回報編號 `0x00` 至 `0x21`，以及較新 EFT 版本（2026-12）額外觀察到的 `0x22` 至 `0x25`。

寫給初學者的讀法：BattlEye 的核心檢查可以想成「一張一張固定格式的異常通報單」，每種異常有一個 Report ID。下面先說明通報單怎麼送出去，再逐一拆解每個 ID 在查什麼、附上重構的 C 結構與虛擬碼方便對照。

---

## 一、BEDaisy 怎麼輸出回報

核心層本身不直接做對外網路連線或網路層 AES 加密，而是透過兩種本機佇列把資料交給 `BEService.exe`：

1. **明文 linked list**：部分偵測結果直接寫進由 `KMUTEX` 保護的 `BeReportNode_t` 串列。
2. **1040-byte（`0x410`）編碼緩衝區**：另一部分寫進 `0x410` bytes 的緩衝區，執行時標頭為：
   ```text
   14 00 00 00 D9 EC EA DA <ReportId ^ 0x68>
   ```
   實際使用長度 `used_len` 放在 `+0x400`。
3. **交接給 `BEService.exe`**：`BEService.exe` 透過對 `\Device\BattlEye` 發起 IRP read，把排隊的回報讀回使用者模式，再負責加密與上傳到後端伺服器。

---

## 二、Report ID 總索引（`0x00` 至 `0x25`）

| ID | 檢查項目 |
|---|---|
| `0x00` | `BEDaisy` 自身 `MajorFunction` 分派表完整性 |
| `0x01` | 系統執行緒（PID 4）起始位址檢查 |
| `0x02` | Callback 功能自我測試（`ObRegisterCallbacks`） |
| `0x03` | 受保護遊戲行程內的新執行緒建立檢查 |
| `0x04` | `PsLookupThreadByThreadId` hook 檢查 |
| `0x05` | 各驅動程式 `MajorFunction` 分派 hook 掃描 |
| `0x06` / `0x07` / `0x11` | 核心 callback（hook、未背書位址範圍、prologue dump） |
| `0x08` | `\Device\PhysicalMemory` 參照數檢查 |
| `0x09` | 關鍵 `ntoskrnl.exe` 函式完整性 |
| `0x0A` | 驅動物件開啟探針（`ObOpenObjectByName`） |
| `0x0B` | 核心模組磁碟 vs 記憶體 `.text` 比對 |
| `0x0C` / `0x0D` | `dxgkrnl!DxgCoreInterface` 範圍與 hook 檢查 |
| `0x0E` | Special Kernel APC 堆疊回溯（PID 4） |
| `0x0F` | 隱藏驅動與孤立裝置物件（orphaned device）檢查 |
| `0x10` | 此 build 未出現（可能已停用或移除） |
| `0x12` | `BEDaisy` 自身 `.text` 完整性檢查 |
| `0x13` | 各核心模組 IAT 指標掃描 |
| `0x14` / `0x15` / `0x18` / `0x19` / `0x21` | Win32k 與 CSRSS 轉發表格檢查 |
| `0x16` | 單次觸發間接呼叫（`FF 15`）hook 檢查 |
| `0x17` | InfinityHook / 核心指標區段屬性檢查 |
| `0x1A` | PCI 裝置直接掃描（DMA 偵測） |
| `0x1B` 至 `0x1E` | `HalDispatchTable` 與 `HalPrivateDispatchTable` 檢查 |
| `0x1F` 至 `0x20` | `FltMgrMsg` 物件 callback 檢查 |
| `0x22` 至 `0x25` | 較新 EFT build（2026-12）補充的伺服器驅動檢查 |

---

## 三、逐項拆解與重構程式碼（`0x00` 至 `0x21`）

### `[0x00]` `BEDaisy` 分派表完整性

確認沒有人竄改 `BEDaisy` 自己的 `MajorFunction` 指標（`IRP_MJ_CREATE`、`IRP_MJ_CLOSE`、`IRP_MJ_READ`、`IRP_MJ_WRITE` 等）。走訪 `\Driver\BEDaisy`，檢查每個指標是否落在 `BEDaisy` 的 `DriverStart .. DriverStart + DriverSize` 或已追蹤模組列表 `g_TrackedModules` 內。若超出範圍，就用 `RtlUnicodeStringToAnsiString` 轉檔名、用 `MmIsAddressValid` 確認可讀後 dump 64 bytes，送出 97-byte 回報至 1040B 緩衝區（header tag `0x68`）。

```c
#pragma pack(push, 1)
struct BeReport00_t {
    uint8_t   ReportId;      // 0x00
    char      DriverName[1]; // 可變長度 ANSI 名稱 (無結尾 null)
    uint8_t   MajorIndex;    // IRP_MJ_*
    uintptr_t HandlerAddr;   // 被覆寫的 MajorFunction 指標
    uint8_t   CodeDump[64];  // HandlerAddr 開頭 64 bytes
};
#pragma pack(pop)

void CheckBedaisyDispatch(PDRIVER_OBJECT DriverObj) {
    uintptr_t DrvStart = (uintptr_t)DriverObj->DriverStart;
    uintptr_t DrvEnd   = DrvStart + DriverObj->DriverSize;

    for (uint8_t idx = 0; idx <= IRP_MJ_MAXIMUM_FUNCTION; idx++) {
        uintptr_t Handler = (uintptr_t)DriverObj->MajorFunction[idx];
        if (!Handler)
            continue;
        if (Handler >= DrvStart && Handler < DrvEnd)
            continue;
        if (IsInTrackedKernelModules(Handler))
            continue;

        ANSI_STRING AnsiName = { 0 };
        NTSTATUS st = RtlUnicodeStringToAnsiString(&AnsiName, &DriverObj->DriverName, FALSE);

        uint8_t Dump[64] = { 0 };
        if (MmIsAddressValid((PVOID)Handler))
            memcpy(Dump, (PVOID)Handler, 64);

        EmitReport00(0x00, &AnsiName, idx, Handler, Dump, NT_SUCCESS(st) ? AnsiName.Length : 0);
    }
}
```

### `[0x01]` 系統執行緒起始位址（PID 4）

尋找藏在 `System`（PID 4）底下的未背書核心執行緒。因為只查 `SystemProcessInformation` 可能被斷鏈隱藏，所以它分成兩輪：

- 第一輪：呼叫 `ZwQuerySystemInformation(SystemProcessInformation)`，檢查每個 PID 4 執行緒的 `StartAddress`。
- 第二輪：暴力掃描 TID（`0, 4, 8, ..., 16384 * 4`，共跑 3 輪），透過 `PsLookupThreadByThreadId` 找出未列在列表裡的執行緒。

對於每個 PID 4 執行緒，它用 `ObOpenObjectByPointer` 開啟 handle，查詢 `ThreadQuerySetWin32StartAddress` 與 `ThreadTimes`。若起始位址不在已追蹤模組內且可讀，就 dump 64 bytes 與時間戳（明文 91 bytes；進入 1040B 緩衝區後 `used_len = 99`，tag `0x69`）。若起始位址在合法模組內，則進一步交給 `[0x0E]` 做 APC 堆疊回溯。

```c
#pragma pack(push, 1)
struct BeReport01_t {
    uint8_t  ReportId;      // 0x01
    uint64_t StartAddress;  // Win32StartAddress / Thread StartAddress
    uint8_t  CodeDump[64];  // StartAddress 開頭 64 bytes
    uint64_t RunningTime;   // KUSER_SHARED_DATA.SystemTime - CreateTime
    uint16_t CountdownId;   // 從尾端倒數的執行緒索引
    uint64_t CreateTime;    // 執行緒建立時間
}; // 明文 91 bytes -> 1040B 緩衝區 used_len 99 bytes
#pragma pack(pop)
```

```c
void CheckSystemThreads(void) {
    HANDLE SystemPid = PsGetProcessId(PsInitialSystemProcess); // 4
    ULONG  Len = 0;

    if (ZwQuerySystemInformation(SystemProcessInformation, &Len, 0, &Len) != STATUS_INFO_LENGTH_MISMATCH)
        return;

    PSYSTEM_PROCESS_INFORMATION SysInfo = ExAllocatePoolWithTag(PagedPool, Len + 0x400, 'BE..');
    if (!SysInfo)
        return;

    if (NT_SUCCESS(ZwQuerySystemInformation(SystemProcessInformation, SysInfo, Len + 0x400, &Len))) {
        PSYSTEM_PROCESS_INFORMATION Proc = FindProcessByPid(SysInfo, SystemPid);
        if (Proc) {
            for (ULONG i = 0; i < Proc->NumberOfThreads; i++) {
                uintptr_t StartAddr = (uintptr_t)Proc->Threads[i].StartAddress;
                if (!IsInTrackedKernelModules(StartAddr) && MmIsAddressValid((PVOID)StartAddr)) {
                    BeReport01_t Rpt = { 0 };
                    Rpt.ReportId     = 0x01;
                    Rpt.StartAddress = StartAddr;
                    memcpy(Rpt.CodeDump, (PVOID)StartAddr, 64);
                    Rpt.RunningTime  = KUSER_SYSTEM_TIME - Proc->Threads[i].CreateTime.QuadPart;
                    Rpt.CountdownId  = (uint16_t)(Proc->NumberOfThreads - i - 1);
                    Rpt.CreateTime   = Proc->Threads[i].CreateTime.QuadPart;
                    CommitReport(&Rpt, sizeof(Rpt));
                }
            }
        }
    }

    for (int sweep = 0; sweep < 3; sweep++) {
        for (ULONG tid = 0; tid < 16384 * 4; tid += 4) {
            PETHREAD Thread = NULL;
            if (!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(uintptr_t)tid, &Thread)))
                continue;

            if (PsGetThreadProcessId(Thread) == SystemPid) {
                HANDLE hThread = NULL;
                if (NT_SUCCESS(ObOpenObjectByPointer(Thread, OBJ_KERNEL_HANDLE, NULL, 0, *PsThreadType, KernelMode, &hThread))) {
                    uintptr_t Win32Start = 0;
                    KERNEL_USER_TIMES Times = { 0 };

                    ZwQueryInformationThread(hThread, ThreadQuerySetWin32StartAddress, &Win32Start, sizeof(Win32Start), NULL);
                    ZwQueryInformationThread(hThread, ThreadTimes, &Times, sizeof(Times), NULL);
                    ZwClose(hThread);

                    if (!IsInTrackedKernelModules(Win32Start)) {
                        if (MmIsAddressValid((PVOID)Win32Start)) {
                            BeReport01_t Rpt = { 0 };
                            Rpt.ReportId     = 0x01;
                            Rpt.StartAddress = Win32Start;
                            memcpy(Rpt.CodeDump, (PVOID)Win32Start, 64);
                            Rpt.RunningTime  = KUSER_SYSTEM_TIME - Times.CreateTime.QuadPart;
                            Rpt.CreateTime   = Times.CreateTime.QuadPart;
                            CommitReport(&Rpt, sizeof(Rpt));
                        }
                    } else {
                        RunApcStackWalk(Thread, Win32Start);
                    }
                }
            }
            ObfDereferenceObject(Thread);
        }
    }

    ExFreePoolWithTag(SysInfo, 'BE..');
}
```

### `[0x02]` Callback 功能自我測試

確認沒有人解除或破壞 `BEDaisy` 自己的 `ObRegisterCallbacks` 或 process-notify callback。它會先重設全域旗標，對受保護遊戲行程執行一次 handle 開啟，再檢查旗標有沒有被 callback 設成 true。如果沒有觸發，就送出 2-byte 回報（僅一次）。

```c
#pragma pack(push, 1)
struct BeReport02_t {
    uint8_t ReportId; // 0x02
    uint8_t Failed;   // 1
};
#pragma pack(pop)

void TestCallbackFunctionality(HANDLE GamePid) {
    static bool Reported = false;
    if (Reported)
        return;

    g_ObCallbackFired = false;

    PEPROCESS Proc = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId(GamePid, &Proc))) {
        HANDLE hProc = NULL;
        if (NT_SUCCESS(ObOpenObjectByPointer(Proc, 0, NULL, PROCESS_QUERY_LIMITED_INFORMATION, *PsProcessType, UserMode, &hProc)))
            ZwClose(hProc);
        ObfDereferenceObject(Proc);
    }

    if (!g_ObCallbackFired) {
        BeReport02_t Rpt = { 0x02, 1 };
        CommitReport(&Rpt, sizeof(Rpt));
        Reported = true;
    }
}
```

### `[0x03]` 遊戲行程內新執行緒建立

位於 `PsSetCreateThreadNotifyRoutine` 的 callback 內（此 CodeDefender build RVA `0x226C`）。每當受保護遊戲行程有新執行緒建立，就檢查起始位址是否落在遊戲已載入的合法模組內。如果落在未背書的私有記憶體（典型 `CreateRemoteThread` 或手動映射注入），就送出 9-byte 回報。

```c
#pragma pack(push, 1)
struct BeReport03_t {
    uint8_t  ReportId;     // 0x03
    uint64_t StartAddress; // 遊戲行程內執行緒起始位址
};
#pragma pack(pop)

void OnCreateThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create) {
    if (!Create || ProcessId != g_ProtectedGamePid)
        return;

    PETHREAD Thread = NULL;
    if (!NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &Thread)))
        return;

    uintptr_t StartAddr = GetThreadWin32StartAddress(Thread);
    if (!IsInGameProcessModules(ProcessId, StartAddr)) {
        BeReport03_t Rpt = { 0x03, StartAddr };
        CommitReport(&Rpt, sizeof(Rpt));
    }

    ObfDereferenceObject(Thread);
}
```

### `[0x04]` `PsLookupThreadByThreadId` Hook 檢查

位於 import-resolver 容器（`0x40767..0x46B7D`），由 thread callback 呼叫。專門檢查 `PsLookupThreadByThreadId` 開頭是否被裝上 `FF 25`（`jmp [rip+disp32]`），最多追蹤 2 層跳轉。byte 0 維持明文，後續 44 bytes（`+1..+44`）會先以 `0x7F` 做 XOR（實作上拆成 `^ 0x0E ^ 0x71`），再以 65-byte 大小交給 `BeEmitReport`。

```c
#pragma pack(push, 1)
struct BeReport04_t {
    uint8_t  ReportId;     // 0x04 (明文)
    uint64_t FuncAddr;     // PsLookupThreadByThreadId
    uint32_t JmpOffset1;   // FF 25 disp32
    uint64_t HookTarget1;
    uint8_t  TwoJumps;
    uint64_t HookTarget2;  // TwoJumps != 0 時有效
    uint8_t  CodeDump[16]; // 最終目標開頭 16 bytes
    uint8_t  Pad[19];      // 補齊至 65 bytes
};
#pragma pack(pop)

void CheckLookupThreadByIdHook(void) {
    uint8_t* Fn = (uint8_t*)g_PsLookupThreadByThreadId;
    if (*(uint16_t*)Fn == 0x25FF) {
        int32_t Disp1 = *(int32_t*)&Fn[2];
        uintptr_t Target1 = *(uintptr_t*)(&Fn[6] + Disp1);

        BeReport04_t Rpt = { 0 };
        Rpt.ReportId    = 0x04;
        Rpt.FuncAddr    = (uintptr_t)Fn;
        Rpt.JmpOffset1  = Disp1;
        Rpt.HookTarget1 = Target1;

        uint8_t* T1 = (uint8_t*)Target1;
        if (MmIsAddressValid(T1) && *(uint16_t*)T1 == 0x25FF) {
            int32_t Disp2 = *(int32_t*)&T1[2];
            uintptr_t Target2 = *(uintptr_t*)(&T1[6] + Disp2);
            Rpt.TwoJumps    = 1;
            Rpt.HookTarget2 = Target2;
            if (MmIsAddressValid((PVOID)Target2))
                memcpy(Rpt.CodeDump, (PVOID)Target2, 16);
        } else if (MmIsAddressValid(T1)) {
            memcpy(Rpt.CodeDump, T1, 16);
        }

        XorMaskBytes((uint8_t*)&Rpt + 1, 44, 0x7F);
        CommitReport(&Rpt, 65);
    }
}
```

### `[0x05]` 各驅動程式分派表 Hook 掃描

透過 `ZwOpenDirectoryObject` 與 `ZwQueryDirectoryObject` 走訪 `\Driver\*`，掃描每個驅動 `MajorFunction` 的前 64 bytes，尋找 inline dispatch hook：`FF 25 [disp32]` 或 `48 B8 [imm64] FF E0`。只追蹤 1 層跳轉，並 dump hook 位置 16 bytes、目標位址 64 bytes 與驅動名稱（總長 `99 + NameLen` bytes）。

```c
#pragma pack(push, 1)
struct BeReport05_t {
    uint8_t  ReportId;       // 0x05
    uint8_t  MajorNumber;    // IRP_MJ_*
    uint8_t  HookOffset;     // prologue 內偏移 (0..63)
    uint64_t HookSiteAddr;   // Handler + HookOffset
    uint8_t  HookInsns[16];  // HookSiteAddr 處 16 bytes
    uint64_t JumpTarget;     // 解析後的目標位址
    uint8_t  TargetCode[64]; // JumpTarget 處 64 bytes
    char     DriverName[];   // DriverObject->DriverName (ANSI)
};
#pragma pack(pop)
```

### `[0x06 / 0x07 / 0x11]` 核心 Callback（Hook、範圍與 Code Dump）

走訪四類 callback 列表：`PspLoadImageNotifyRoutine`（在 `seg007` 直接讀 `+0x0..+0x1F8` slot）、`CallbackListHead`（呼叫 `CmUnRegisterCallback(0)` 後掃描函式位元組定位）、`PsSetCreateProcess/ThreadNotifyRoutine` 與 `ObRegisterCallbacks`：

- `0x06`（Callback Hook）：掃描 callback 開頭 64 bytes 的 `FF 25` 或 `48 B8 ... FF E0`（單層追蹤，長 `99 + PathLen` bytes）。
- `0x07`（未背書範圍）：若 `*(slot & ~7)` 不在 `g_TrackedModules` 內，送出 74-byte 回報至 1040B 緩衝區（tag `0x6F`）。
- `0x11`（Callback Code Dump）：`0x07` 的明文雙胞胎，同樣 74 bytes，送進 linked list。

```c
#pragma pack(push, 1)
struct BeReport06_t {
    uint8_t  ReportId;         // 0x06
    uint8_t  CallbackType;     // 0=Process, 1=Thread, 2=Registry, 3=LoadImage
    uint8_t  HookOffset;
    uint64_t HookSiteAddr;
    uint8_t  CallbackHead[16];
    uint64_t JumpTarget;
    uint8_t  HookContent[64];
    char     ModulePath[];     // 最多 260 bytes，無 null
};

struct BeReport07_11_t {
    uint8_t  ReportId;         // 0x07 (1040B) 或 0x11 (明文佇列)
    uint8_t  CallbackType;     // 0=Process, 1=Thread, 2=Registry, 3=LoadImage
    uint64_t CallbackAddr;
    uint8_t  Prologue[64];
}; // 74 bytes
#pragma pack(pop)
```

### `[0x08]` `\Device\PhysicalMemory` 參照檢查

偵測使用者模式程式是否保留 `\Device\PhysicalMemory` 的映射或參照。它先對各行程執行 `MmUnmapViewOfSection`，再以 `ZwOpenSection` 開啟 `\Device\PhysicalMemory` 檢查內部 `_CONTROL_AREA` 計數。如果解除映射後 `NumberOfUserReferences` 仍然大於 0，就回報全部四個參照計數（共 33 bytes）。

```c
#pragma pack(push, 1)
struct BeReport08_t {
    uint8_t  ReportId;                  // 0x08
    uint64_t NumberOfSectionReferences;
    uint64_t NumberOfPfnReferences;
    uint64_t NumberOfMappedViews;
    uint64_t NumberOfUserReferences;
}; // 33 bytes
#pragma pack(pop)
```

### `[0x09]` 關鍵 `ntoskrnl.exe` 函式完整性

於啟動時與週期性執行（反虛擬化結果中共有 24 個呼叫點）。檢查經 `MmGetSystemRoutineAddress` 取得的關鍵核心函式（例如 `MmIsAddressValid`、`ZwQuerySystemInformation`、`KeInsertQueueApc`、`RtlWalkFrameChain`、`KeWaitForSingleObject` 等）：指標必須與快取一致、落在 `ntoskrnl.exe` 範圍內、且開頭不能是 `0xCC` 或跳出範圍的 `0xE9`。

```c
#pragma pack(push, 1)
struct BeReport09_t {
    uint8_t  ReportId;      // 0x09
    uint8_t  RoutineIndex;  // 0x00 .. 0x0C
    uint8_t  Status;        // 0xFF=OK, 0=指標被改, 1=超出範圍, 2=jmp 跳出, 3=int3
    uint64_t RoutineAddr;   // 核心 VA
    uint8_t  Prologue[64];  // 開頭 64 bytes
}; // 75 bytes
#pragma pack(pop)
```

### `[0x0A]` 驅動物件開啟探針

緊接在 `[0x00]` 迴圈之後，列舉 `\Driver\*` 與 `\FileSystem\*` 時對每個驅動物件呼叫 `ObOpenObjectByName`。若開啟失敗，就把驅動名稱轉成 ANSI 並連同失敗的 `NTSTATUS` 一起回報（`5 + NameLen` bytes）。

```c
#pragma pack(push, 1)
struct BeReport0A_t {
    uint8_t  ReportId;     // 0x0A
    char     DriverName[]; // 可變長度 ANSI
    NTSTATUS Status;       // ObOpenObjectByName 回傳錯誤碼
};
#pragma pack(pop)
```

### `[0x0B]` 核心模組磁碟 vs 記憶體 `.text` 比對

比對記憶體中核心模組的 `.text` 分頁與磁碟上的原始檔案。在 worker 執行緒（RVA `+0x6C44`）中以 `NtOpenFile` / `NtReadFile` 讀取 4 KB 磁碟分頁，並以 `MmCopyMemory` 讀記憶體進行逐頁比對，發現差異即送出回報（1040B 緩衝區內 `used_len = 85`，tag `0x63`）。

常見核心目標包含 `ntoskrnl.exe`、`fltmgr.sys`、`cng.sys`、`ci.dll`、`ndis.sys`、`tbs.sys`、`tdi.sys`、`wdfldr.sys`、`hal.dll`、`kd.dll`；後續驗證（`be::check_module_memory_against_disk`）也確認它會檢查所有已載入的核心模組。

```c
#pragma pack(push, 1)
struct BeReport0B_t {
    uint8_t  ReportId;       // 0x0B (1040B tag 0x63)
    uint8_t  ModuleNameLen;
    char     ModuleName[];   // 例如 "tbs.sys"
    uint32_t OffsetInPage;
    uint8_t  PageContent[];  // 差異區段位元組
};
#pragma pack(pop)
```

### `[0x0C / 0x0D]` `dxgkrnl!DxgCoreInterface`（範圍與 Hook）

走訪 `dxgkrnl!DxgCoreInterface` 函式指標陣列：

- `0x0C`（範圍）：指標指向 `dxgkrnl.sys` / `win32k` 以外即回報（77 bytes，1040B tag `0x64`）。
- `0x0D`（Hook）：指標合法但前 64 bytes 出現 inline hook（`FF 25` / `mov rax, imm; jmp rax`）即回報。

```c
#pragma pack(push, 1)
struct BeReport0C_t {
    uint8_t  ReportId;    // 0x0C (tag 0x64)
    uint32_t Index;       // DxgCoreInterface 索引
    uint64_t FuncAddr;
    uint8_t  Content[64];
}; // 77 bytes
#pragma pack(pop)
```

### `[0x0E]` Special Kernel APC 堆疊回溯（PID 4）

針對手動映射驅動最直接的檢查之一。對起始位址合法的 `System`（PID 4）執行緒配置 2168-byte APC 區塊，並排入 **Special Kernel APC**（`NormalRoutine == 0`，因此 `KeEnterCriticalRegion` 擋不住它）。

在 `KernelRoutine` 內呼叫 `RtlWalkFrameChain(callers, 256, 0)`（`Flags = 0` 代表只抓核心堆疊），跳過 `callers[0]` 後檢查 `callers[1..]`。只要任何返回位址不在已追蹤模組內（或出現 `0xE9` 跳轉鏈），就用 `MmCopyMemory(MM_COPY_MEMORY_VIRTUAL)` 讀 64 bytes 並送出 `130 + 8*N` bytes 回報。

```c
#pragma pack(push, 1)
struct BeReport0E_t {
    uint8_t  ReportId;          // 0x0E
    uint8_t  Flag;              // 0x01
    uint64_t UnbackedRip;       // 異常核心返回位址
    uint8_t  CodeDump[64];      // MmCopyMemory(UnbackedRip, 64)
    uint32_t ThreadId;          // 目標 TID
    uint8_t  ModuleNameLen;     // 例如 12 ("ntoskrnl.exe")
    char     ModuleName[12];    // Win32StartAddress 所屬模組
    uint32_t StartRva;          // Win32StartAddress 的 RVA
    uint8_t  StartPrologue[16]; // Win32StartAddress 開頭 16 bytes
    uint8_t  TailMeta[10];      // 結尾為 7D 22 FE FF FF
    uint64_t SystemTime;        // KUSER_SHARED_DATA+0x14
    uint8_t  ExtraFrameCount;   // N
    uint64_t ExtraFrames[];     // N 筆額外未背書 frame
}; // N=0 時 130 bytes，N=2 時 146 bytes
#pragma pack(pop)
```

```c
void KApcStackWalkRoutine(PKAPC Apc, PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalCtx, PVOID* SysArg1, PVOID* SysArg2) {
    BE_APC_BLOCK* Ctx = *(BE_APC_BLOCK**)SysArg1;
    Ctx->FrameCount = RtlWalkFrameChain(Ctx->Callers, 256, 0);
    KeSetEvent(&Ctx->DoneEvent, IO_NO_INCREMENT, FALSE);
}

void RunApcStackWalk(PETHREAD Thread, uintptr_t Win32Start) {
    BE_APC_BLOCK* Block = ExAllocatePoolWithTag(NonPagedPool, 2168, 'BE..');
    if (!Block)
        return;

    KeInitializeEvent(&Block->DoneEvent, NotificationEvent, FALSE);
    KeInitializeApc(&Block->Apc, Thread, OriginalApcEnvironment, KApcStackWalkRoutine, NULL, NULL, KernelMode, NULL);

    if (KeInsertQueueApc(&Block->Apc, Block, NULL, 2)) {
        LARGE_INTEGER Timeout = { .QuadPart = -1000000 }; // 100 ms
        if (KeWaitForSingleObject(&Block->DoneEvent, Executive, KernelMode, FALSE, &Timeout) == STATUS_SUCCESS) {
            for (ULONG i = 1; i < Block->FrameCount; i++) {
                uintptr_t Rip = (uintptr_t)Block->Callers[i];
                if (!IsInTrackedKernelModules(Rip)) {
                    uint8_t Dump[64] = { 0 };
                    SIZE_T  Read = 0;
                    MM_COPY_ADDRESS Src = { .VirtualAddress = (PVOID)Rip };
                    MmCopyMemory(Dump, Src, 64, MM_COPY_MEMORY_VIRTUAL, &Read);

                    EmitReport0E(Thread, Win32Start, Rip, Dump);
                    break;
                }
            }
        }
    }
    ExFreePoolWithTag(Block, 'BE..');
}
```

### `[0x0F]` 隱藏驅動與孤立裝置檢查

透過 `ZwQueryDirectoryObject` 走訪 `\Device\*`，取得每個 `PDEVICE_OBJECT->DriverObject`，再檢查它是否真的出現在 `\Driver` 或 `\FileSystem` 目錄中。若裝置所屬驅動被隱藏或斷鏈，就同時回報裝置名與驅動名。

```c
#pragma pack(push, 1)
struct BeReport0F_t {
    uint8_t ReportId;      // 0x0F
    uint8_t DeviceNameLen;
    char    DeviceName[];
    // 後接 DriverName[]
};
#pragma pack(pop)
```

### `[0x10]` 未出現

在此 build 的所有 `BeEmitReport` 與佇列呼叫點中都沒找到 `0x10`，推測已停用或移除。

### `[0x12]` `BEDaisy` 自身 `.text` 完整性

接收來自使用者模式上傳的動態 type-3 描述符（`UseStoredDriverInfo`、`Offset`、最多 64 bytes 的 `CompareSize`），比對 `BEDaisy` 自身 `.text` 的即時位元組；若不符就回報該 64-byte 片段。

```c
#pragma pack(push, 1)
struct BeReport12_t {
    uint8_t  ReportId;            // 0x12
    uint8_t  UseStoredDriverInfo;
    uint32_t Offset;
    uint8_t  Content[64];
};
#pragma pack(pop)
```

### `[0x13]` 各核心模組 IAT 掃描

解析已載入核心模組的 `IMAGE_DIRECTORY_ENTRY_IAT`，檢查每個已解析的 IAT 指標是否都落在合法已追蹤模組內。任何指向外部的 IAT hook 都會回報模組名、IAT 索引、偏移與目標開頭 64 bytes。

```c
#pragma pack(push, 1)
struct BeReport13_t {
    uint8_t  ReportId;      // 0x13
    char     ModuleName[];  // ANSI
    uint32_t FuncIndex;     // IAT 索引
    uint32_t EntryOffset;   // IAT slot RVA
    uint64_t TargetAddr;    // 解析後函式指標
    uint8_t  Content[64];
};
#pragma pack(pop)
```

### `[0x14 - 0x15 / 0x18 - 0x19 / 0x21]` Win32k 與 CSRSS 轉發表

因為 `win32k` 屬於 session-space 映射，`BEDaisy` 會用 `KeStackAttachProcess` 掛載到 `csrss.exe`（`SessionId != 0`）並稽核三張表：

- `0x14 / 0x15`（`win32k!gDxgkInterface`）：範圍檢查（`0x14`）與 64-byte prologue hook 檢查（`0x15`）。
- `0x18 / 0x19`（`win32k!gDxgkWin32kEngInterface`）：範圍檢查（`0x18`）與 64-byte prologue hook 檢查（`0x19`）。
- `0x21`（`ext_ms_win_core_win32k_full_export_l1`）：透過 pattern scan 在 `win32k!BRUSHOBJ_hGetColorTransform`（`win32k.sys+0x654E0`）內定位；指向 `win32kfull`/`win32kbase` 以外即送出 77-byte 編碼回報（tag `0x49`）。

```c
#pragma pack(push, 1)
struct BeReportWin32kRange_t {
    uint8_t  ReportId;    // 0x14, 0x18 或 0x21 (1040B tag 0x49)
    uint32_t Index;
    uint64_t FuncAddr;
    uint8_t  Content[64];
}; // 77 bytes
#pragma pack(pop)
```

### `[0x16]` 單次觸發間接呼叫（`FF 15`）Hook 檢查

掃描目標核心程式碼中的 `FF 15 [disp32]`（`call qword ptr [rip + disp32]`），備份原本的 4-byte 位移後改寫成導向內部單次 trampoline（`sub_1400610F0`）。呼叫一旦觸發，trampoline 會立刻還原原本的 `disp32`，再用 `sub_14006A3D0` 檢查目標是否位於 `g_TrackedModules` 內；若落在外部則送出 73-byte 回報並對 72-byte payload 去重排隊。（註：在靜態乾淨 dump 裡，目標指標 slot 在入口被歸零且未靜態填入，除非動態修補，否則處於關閉狀態。）

```c
#pragma pack(push, 1)
struct BeReport16_t {
    uint8_t  ReportId;    // 0x16
    uint64_t TargetAddr;
    uint8_t  Content[64];
}; // 73 bytes (72-byte payload 去重排隊)
#pragma pack(pop)
```

### `[0x17]` InfinityHook / 核心指標區段屬性檢查

檢查 `ntoskrnl` 的 `.data` / `.rdata` / `.text` 指標槽位（如 ETW / HAL hook 目標）。即使指標落在 `ntoskrnl.exe` 範圍內，它仍會讀取磁碟 PE 的 section header，只要目標區段不是「可執行且非分頁」（`(Characteristics & 0x22000000) != 0x20000000`），就會觸發 73-byte 回報。

```c
#pragma pack(push, 1)
struct BeReport17_t {
    uint8_t  ReportId;    // 0x17
    uint64_t FuncAddr;
    uint8_t  Content[64];
}; // 73 bytes
#pragma pack(pop)
```

### `[0x1A]` PCI 裝置直接掃描（DMA 偵測）

透過 x86 I/O port `0xCF8`（`CONFIG_ADDRESS`）與 `0xCFC`（`CONFIG_DATA`）直接走訪 `bus 0..255`、`dev 0..31`、`func 0..7` 找出黑名單內的 DMA / FPGA 裝置。共有兩種格式：完整 260-byte config space dump，以及 17-byte 精簡 ID 回報（`ClassRevision`、`SubSystemId` 等）。

```c
#pragma pack(push, 1)
struct BeReport1AConfig_t {
    uint8_t ReportId;        // 0x1A
    uint8_t Bus;
    uint8_t Dev;
    uint8_t Func;
    uint8_t ConfigSpace[256];
}; // 260 bytes

struct BeReport1ACompact_t {
    uint8_t  ReportId;       // 0x1A
    uint8_t  Bus;
    uint8_t  Dev;
    uint8_t  Func;
    uint8_t  Flags;
    uint32_t ClassRevision;  // Reg 0x08
    uint32_t SubSystemId;    // Reg 0x2C
    uint32_t Extra;
}; // 17 bytes
#pragma pack(pop)
```

### `[0x1B - 0x1E]` HAL 分派表檢查

分別稽核 `HalDispatchTable`（`0x1B` 範圍 / `0x1C` hook）與 `HalPrivateDispatchTable`（`0x1D` 範圍 / `0x1E` hook）。若指標不在 `ntoskrnl.exe` 或 `hal.dll` 內則送出 77-byte 範圍回報；否則檢查前 64 bytes prologue 是否被 hook。

```c
#pragma pack(push, 1)
struct BeReportHalRange_t {
    uint8_t  ReportId;    // 0x1B 或 0x1D
    uint32_t Index;
    uint64_t FuncAddr;
    uint8_t  Content[64];
}; // 77 bytes
#pragma pack(pop)
```

### `[0x1F - 0x20]` `FltMgrMsg` 物件 Callback 檢查

檢查 `\FileSystem\Filters\FltMgrMsg` 的三個 filter 通訊 callback（`0` = `ConnectNotifyCallback`、`1` = `DisconnectNotifyCallback`、`2` = `MessageNotifyCallback`）：`0x1F` 檢查範圍（74 bytes），`0x20` 檢查前 64 bytes hook。

```c
#pragma pack(push, 1)
struct BeReport1F_t {
    uint8_t  ReportId;     // 0x1F
    uint8_t  CallbackType; // 0=Connect, 1=Disconnect, 2=Message
    uint64_t FuncAddr;
    uint8_t  Content[64];
}; // 74 bytes
#pragma pack(pop)
```

---

## 四、2026-12 較新 EFT Build 補充項目（`0x22` 至 `0x25`）

以下是較新 EFT `BEDaisy.sys`（時間戳 2026-12-03）額外觀察到的 4 個回報項目：

- **`0x22`（約遊玩 30 分鐘後觸發）**：進場後伺服器下發命令與金鑰啟用該檢查。驅動會掛載到遊戲行程取得 CR3、找主執行緒與 TEB、手動回溯 call stack，並對每個位址走訪頁表取得對應 PTE，比對硬體權限位元與 `ZwQueryVirtualMemory` 查到的 VAD 權限是否一致。
- **`0x23`**：伺服器送出 32-byte challenge，`BEDaisy` 加密後放進回報 linked list（用來防止整段回報函式被 patch 掉）。
- **`0x24`**：伺服器送出 8-byte key，`BEDaisy` 保存後於系統執行緒中以該 key 加密常數並放進回報 linked list。
- **`0x25`**：伺服器下發特徵碼，`BEDaisy` 解析後掃描 `ntoskrnl` 的 `.text` 區段，從命中位置保存 `0x30` bytes，加密後加入回報 linked list。
