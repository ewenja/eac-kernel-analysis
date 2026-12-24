# Akros 3.0.0.0 核心驅動 (`driver.sys`) 完整靜態分析

這篇針對 **Akros Anti-Cheat 3.0.0.0** 核心驅動（`driver.sys`，x64 靜態分析，未實際上機執行）逐層拆解它的所有機制。由於使用者模式客戶端程式不在本次樣本範圍內，本文會明確區分「驅動本身確實實作的邏輯」與「需要搭配客戶端決策才能確認的部分」。

- **樣本版本**：`Akros 3.0.0.0`（`driver.sys`）
- **SHA-256**：`8636dc3ab05f2fc974df57fc48e1a79f370d39ce5489195d0504b1692fcf9f27`
- **備註**：內文四位數函式編號（如 `0406`、`0590`）對應反編譯清單中的函式序號，關鍵函式同時附上虛擬位址。

---

## 一、核心設計與三種介入點

Akros 在 Windows 核心裡專門盯著目標行程運作，主要做四件事：監聽映像載入與執行緒活動、檢查誰想開啟目標行程或執行緒的 handle、審查即將建立可執行映射的檔案、以及從硬體頁表與 NMI 中斷裡找未背書的執行區域。

驅動能在三個時間點直接介入：
1. **行程建立當下**（`0590`）：讀取執行檔 PE 標頭並查表，必要時直接把 `CreationStatus` 寫成 `0xC000009A` 阻止程式啟動。
2. **Handle 開啟或複製當下**（`0656`/`0657`）：透過 `ObRegisterCallbacks` 清除 `DesiredAccess` 的部分權限位元，讓對方雖然拿到 handle 卻無法讀寫。
3. **檔案準備建立可執行 Section 當下**（`0611`/`0614`）：送出 528-byte 紀錄給使用者模式客戶端審查，若有特定分支觸發可直接回傳錯誤讓映射失敗。

---

## 二、初始化流程與 8 階段註冊

Entry stub 先初始化 security cookie，接著把 `DRIVER_OBJECT` 與 registry 路徑交給主初始化函式 **`0406`**（`0x140389b01`）：

```c
// 0406 主要流程（省略中間檢查）
initialize_tables_once();                  // 0846
initialize_locks_and_events();
create_device_and_link(driver);            // 0297
KeRegisterBugCheckCallback(record, on_crash, ...);
IoRegisterShutdownNotification(device);
status = register_filter_and_callbacks();  // 0298
if (failed(status))
    release_resources();                   // 0288
```

- **`0846`**：檢查一次性旗標，利用處理器時戳計數器（TSC）產生 seed 並初始化多張內部表；後續各 wrapper 第一次用到核心 API 時，會透過 **`1021`** 動態解析位址並快取下來重複使用。
- **`0298`** 按以下順序註冊 8 類核心介面（任一步驟失敗就交給 `0288` 清理前面已註冊的資源）：

| 階段 | Windows 介面 | 對應處理函式 |
|---:|---|---|
| 1 | 映像載入與執行緒建立通知 | `0567`（映像）、`0596`（執行緒） |
| 2 | 檔案系統 Minifilter | `0611`（於 section 同步前觸發） |
| 3 | Filter 通訊埠（Communication Port） | `0601`（連線）、`0602`（斷線）、`0603`（訊息） |
| 4 | 開始接收 filter 事件 | `FltStartFiltering` |
| 5 | 擴充行程建立通知 | `0590`（檢查執行檔） |
| 6 | 物件 Handle Callback | `0656`（行程）、`0657`（執行緒） |
| 7 | 傳統行程建立／結束通知 | `0577`（追蹤行程生命週期與清理） |
| 8 | 系統背景 Worker 執行緒 | `0795`、`0127` |

---

## 三、Device 介面與 IOCTL 控制管道

函式 **`0297`** 建立裝置型別為 **`0x22`**（`FILE_DEVICE_UNKNOWN`）的裝置物件與符號連結，並安裝 4 個分派函式（相關狀態槽位於 `+0x70`、`+0x80`、`+0xE0`、`+0xF0`）：

```c
driver->MajorFunction[IRP_MJ_CREATE]         = on_open;      // 0321
driver->MajorFunction[IRP_MJ_CLOSE]          = on_close;     // 0322
driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = on_request;   // 0323
driver->MajorFunction[IRP_MJ_SHUTDOWN]       = on_shutdown;  // 0324
```

- **開啟與權限驗證（`0321` / `0322`）**：`0321` 先呼叫 `SeSinglePrivilegeCheck` 檢查權限，取得呼叫端 PID 後記下開啟者 ID、啟用旗標並遞增開啟計數。值得注意的是，**開啟裝置的控制器 PID** 與 **受 handle 保護的目標 PID** 存在不同欄位，因此監控端與被監控遊戲行程是分開追蹤的。`0322` 在關閉時核對當前行程。
- **控制請求分派（`0323` -> `0327`，由 `1003`/`1004`/`1005`/`0130` 完成請求）**：`0327` 取得當前 IRP stack location 與 system buffer，分支分別對應「模組列舉」、「實體記憶體／頁表檢查」與「NMI 處理器取樣」。每一項檢查都由客戶端分別發 IOCTL 觸發，單純開啟裝置並不會自動跑完所有掃描。

---

## 四、行程啟動攔截與 PE Header 檢查

註冊在階段 5 的 **`0590`**（`0x14052e450`）負責接收新行程建立通知。它透過檔案讀取函式 `0591`、`0592` 讀取新程式開頭內容，再交給 **`0594`** 解析 PE 標頭：

```c
// 0594 PE 標頭萃取（簡化邊界檢查）
if (size < 0x40 || read16(file) != 0x5A4D) return false;  // MZ
offset = read_signed32(file + 0x3C);
if (offset < 0 || offset + 0xF8 > size) return false;
nt = file + offset;
if (read32(nt) != 0x4550) return false;                   // PE
info.timestamp = read32(nt + 0x08);
info.entry_rva = read32(nt + 0x28);
info.checksum  = read32(nt + 0x58);
```

這裡只提取 PE 標頭的 `TimeDateStamp`、`AddressOfEntryPoint` 與標頭內儲存的 `CheckSum`，並不會對整支執行檔計算雜湊。

**如何阻擋程式啟動：** `0590` 查表後若走進阻擋分支，會記錄事件、遞增計數器，並將 `CreationStatus` 寫為 **`0xC000009A`**（`STATUS_INSUFFICIENT_RESOURCES`）。Windows 收到後會向使用者顯示資源不足而啟動失敗，儘管系統本身並非真的記憶體不足。（因為該比對表依賴執行期資料或混淆內容，單從靜態檔無法確認哪些特定檔名會進入此分支。）

---

## 五、行程與執行緒 Handle 權限剝奪

階段 6 註冊的 **`0656`**（`0x140577950`）與 **`0657`**（`0x14057e5b0`）在 handle 建立或複製前執行，分別用 `PsGetProcessId` 與 `PsGetThreadProcessId` 比對目標是否為受監控 PID，命中後呼叫共用常式 **`0658`**（`0x1405832b0`）：

```c
// 0658 權限縮減邏輯
caller = IoGetCurrentProcess();
caller_id = PsGetProcessId(caller);
name = PsGetProcessImageFileName(caller);
// 先執行行程名稱比對與受保護行程檢查
if (reduce_access && parameters != NULL)
    parameters->DesiredAccess &= ~rights_to_remove;
```

`0658` 同時會檢查 `PsIsProtectedProcess` 與 `PsIsProtectedProcessLight`。這個機制只能用位元遮罩「清除」請求的權限，不會額外賦予權限；外界程式呼叫 `OpenProcess` 依然可能成功拿到 handle，但之後嘗試讀寫記憶體時就會因缺少權限而失敗。

---

## 六、映像載入、執行緒追蹤與行程結束

- **映像載入（`0567` @ `0x1404ee940`）**：檢查目前 IRQL 與對應行程，取得主行程基底位址或依 PID 查找目標，並透過 helper `0247` 呼叫 `RtlUpcaseUnicodeChar` 做不分大小寫的映像名稱比對。必要時取得鎖、配置記憶體並發出 event 訊號喚醒背景 worker `0127`。
- **執行緒通知（`0596` @ `0x140543730`）**：當 `watched_pid != 0` 且處於追蹤狀態時，建立執行緒會呼叫 `0764` 查找執行緒；結束時則在 spin lock 保護下掃描每筆 16 bytes 的紀錄移除對應 TID 並透過 `0254` 更新狀態。
- **行程結束（`0577` @ `0x140511540`）**：比對結束的行程 PID，若相符就清除狀態並恢復驅動物件原本儲存的 open / device-control handler（屬局部重置，不等於卸載整支驅動）。

---

## 七、檔案過濾器與 528-Byte 客戶端訊息

### 7.1 窄範圍 Minifilter 註冊

Akros 的 minifilter（`FLT_REGISTRATION` 位於 `.rdata:0x140b8edf0`，操作陣列位於 `0x140b8f0d0`）不像防毒軟體監控所有讀寫，它**只訂閱一個操作**：

| 欄位 | 值 | 說明 |
|---|---|---|
| Operation | `0xFF`（`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`） | 檔案準備映射為 memory section（例如載入 DLL / EXE）前觸發 |
| Pre-operation | `0x140557940`（`0611`） | 映射前檢查 |
| Post-operation | `0` | 無事後 callback |
| 下一項 | `0x80`（`IRP_MJ_OPERATION_END`） | 清單結束 |

`0611` 取得請求端 PID，並測試保護旗標的 `0x70` 執行相關位元（普通檔案讀取不會走這條）。接著呼叫 `0591` 檢查檔頭或呼叫 `0613` 審查檔案資訊；通過 `0613` 篩選的對象就會送進 **`0614`**（`0x140563040`）。

### 7.2 透過 Filter Port 送出 528-Byte 紀錄

`0601` 在連線時保存 client port、`0602` 處理斷線、`0603` 處理埠訊息。`0614` 組裝一塊 `0x210`（528 bytes）的緩衝區並於 `0x140568368` 呼叫 `FltSendMessage`：

| Offset | 大小 (bytes) | 欄位用途 |
|---|---:|---|
| `0x000` | `4` | 受監控行程 PID 的低 32 bits |
| `0x004` | `520` | 轉換後的檔案路徑／名稱（`0564` 查詢 DOS 裝置名並將 Unicode 轉為 multibyte，最多填 `0x208` bytes） |
| `0x20C` | `4` | 尾端保留欄位（此路徑寫入 0） |

`0614`（搭配 `0806`、`0370`、`1006`）會檢查客戶端是否缺席、名稱是否為空以及逾時狀態 `0x102`。其中一條分支會把檔案操作的狀態設為 `0xC000009A`、清除 `Information` 欄位並回傳 `FLT_PREOP_COMPLETE`，直接讓這次 section 映射失敗。

---

## 八、已載入驅動索引（`0336` / `1480`）

其他偵測常式都需要問同一個問題：「某個核心虛擬位址到底屬不屬於 Windows 已知載入的合法驅動？」

- **`0336`（`0x14032b0e0`，搭配 `0333`、`0386`）**：呼叫 `ZwQuerySystemInformation(11)`（`SystemModuleInformation`），從 64 KiB 開始配置，空間不足就重試。跳過 8-byte 標頭後，逐筆讀取 296 bytes 的模組條目，只保留核心位址（最多 **512** 筆）存進 `0x140bee490` 的範圍表並做 insertion sort。
- **`0397` / `1480`（`0x140b8ade0`）**：對範圍表做半開區間 `[start, end)` 查找（含起點、不含終點）。
- **重要例外**：當範圍表是空的、標記為未完成、或正在更新時，`1480` 也會回傳 `true`（避免在資料不完整時大量誤報）。

---

## 九、CR3 頁表掃描與 NMI 取樣比對（核心偵測核心）

Akros 最強的偵測訊號來自把兩份觀察結果交叉比對：**「不在合法模組表內的可執行映射」** 加上 **「NMI 中斷當下 CPU 正在該範圍內執行」**。

### 9.1 兩種實體與頁表查詢

Device 分派器可觸發兩類記憶體檢查：
- 單純查詢實體資訊：`0058`、`0065`（`MmGetPhysicalAddress`）與 `0065`、`0073`（`MmGetPhysicalMemoryRanges`）。
- **重建虛擬映射的候選清單（`0446` -> `0447` -> `0448` -> `0449`）**：
  1. `0446` 重新查詢 system information class 11 建立完整已載入模組表（與 `0336` 那張 512 筆的表分開）。
  2. `0447` 讀取 `CR3` 取得頁表根目錄，透過 `0117` 包裝的 `MmCopyMemory` 逐頁（4,096 bytes）往下走訪 **1 GiB、2 MiB 與 4 KiB** 分頁條目，重建出具有可執行特徵的虛擬基底位址。
  3. 用 **`0448`** 查詢該虛擬位址是否屬於合法載入模組；只要回傳 `NULL`（未歸屬任何模組），就交給 **`0449`** 寫入 24-byte 候選紀錄（包含虛擬基底、對應實體基底、大小與權限旗標）。若候選陣列塞滿會另行記錄溢位狀態。

（另外 `0679` 透過 `0422` 呼叫 `KeIpiGenericCall` 在多核心上執行跨處理器檢查。）

### 9.2 NMI 處理器取樣（`0462` / `0494`）

`0462` 註冊 NMI callback **`0494`**（`0x140458200`，搭配 `0293`、`0431`），初始化目標核心的 affinity set 並取樣，結束後立即反註冊：

- `0494` 為每顆核心保留 **24 bytes** 空間（保存位址、已取樣旗標、重複命中計數器）。
- 檢查被中斷的 40-byte stack frame 前後兩端是否有效（`MmIsAddressValid`），並從前 8 bytes 取得落在核心空間的執行位址（RIP）。同一核心再次中斷時會遞增計數器並覆寫為最新位址。

### 9.3 交集比對與結果留存（`0462` -> `0496`）

取樣完成後，`0462` 在 `0x1404109dc` 與 `0x140410a0a` 比對每顆 CPU 抓到的 RIP 是否落在某個未背書候選映射 `[region.start, region.end)` 內：

```c
if (sample >= region.start && sample < region.end) {
    finding = find_or_add_region(region);    // 0496
    if (finding != NULL)
        mark_nmi_observation(finding);
}
```

命中的結果交給 **`0496`**（搭配 `0504`、`0555`）建構長期留存的紀錄，內容包含：一對 64-bit 區域位址、大小與旗標、觀察次數（初次為 1，重複命中遞增）、首次與最近一次的共享中斷時間戳、可再複製該頁檢查的補充欄位，以及有界限的註記文字。接著 `0553` 把挑選出來的條目複製成快照，`0554` 格式化給使用者模式讀取。

**三種旗標狀態的實際含義：**
1. **有映射但無模組歸屬**：代表在該次快照的模組表裡找不到對應映像，無法單獨證明惡意。
2. **NMI 位址落在該區間內**：證實有處理器確實在那塊未背書記憶體裡執行程式碼。
3. **蒐集不完整**：代表陣列滿溢、中斷重複覆寫或取樣讀不到 frame，只反映掃描品質。

---

## 十、回傳給使用者模式的資料格式

Device IOCTL 成功路徑對應的回覆大小與內容：

| 處理函式 | 回覆大小 | 寫入內容 |
|---|---|---|
| `0450` / `0454` | `32` bytes | `AMTR` 標籤、版本號 `1` 與記憶體掃描計數器 |
| `0457` / `0458` | `40` bytes | `ANMI` 標籤、版本號 `1` 與取樣／紀錄計數器 |
| `0552` / `0554` | `12,296` bytes | `8`-byte 標頭（數量與第二個字組）+ 最多 **64 筆 × 192 bytes** 精簡紀錄 |
| `0556` | `4,128` bytes | `32`-byte 標頭 + 透過 `0445` 複製回來的單筆最多 **4,096 bytes** 記憶體頁內容 |
| `0058` | `400` bytes | 獨立實體位址查詢結果 |
| `0065` | `832` bytes | 位址與範圍檢查及逐筆狀態 |
| `0073` | `2,152` bytes | 獨立實體記憶體範圍查詢結果 |

---

## 十一、背景 Worker、日誌、ETW 控制與清理機制

### 11.1 映像載入喚醒的 Worker（`0127` / `0174`）

`0567` 發出 event `0x140bc3f18` 訊號後，Worker **`0127`** 醒來取得 spin lock 複製資料、查詢模組清單、把 ANSI 名稱轉成 Unicode 並開啟讀取對應檔案。`0127` 同時會呼叫 **`0174`** 進行 MDL 映射與保護屬性切換：

1. `MmProbeAndLockPages`（鎖定實體頁）
2. `MmMapLockedPagesSpecifyCache`（映射進系統空間）
3. `MmProtectMdlSystemAddress`（切換為可讀寫後再改回唯讀）
4. Unmap、unlock 並釋放 MDL

這顯示驅動具備修改特定映射頁面權限的能力。

### 11.2 環狀日誌、Tracing 與 Registry 操作

- **44 KiB 環狀日誌佇列（`0281`–`0283`、`0261`、`0270`、`0285`）**：共有 256 格、每格 176 bytes。`0282` 寫入包含時間、TID、嚴重度與 IRQL 的標頭後從 `+14` 複製訊息字串；`0261`/`0270` 轉成本地時間後寫檔，`0285` 負責關機時寫入與 flush。
- **第二條 Worker 與 Tracing（`0795`、`0798`、`0800`、`0807`、`0811`）**：`0795` 等待 event `0x140d450e8`，透過 `0807` 建構緩衝區並以控制碼 `2` 呼叫 `ZwTraceControl`（清理路徑亦會呼叫 `0807`）。
- **Registry 讀寫（`0053` -> `0012`、`0015`–`0018`）**：關機或清理路徑會檢查 Windows 版本、開啟並枚舉機碼，依序透過 `0015`/`0016` 呼叫 `ZwSetValueKey`/`ZwCreateKey`，或透過 `0017`/`0018` 呼叫 `ZwDeleteValueKey`。

### 11.3 關機、當機與完整資源釋放（`0324` / `0434` / `0288`）

- **正常關機（`0324` -> `1005`）**：記錄日誌，視狀態呼叫 `0285` flush 資料與 `0053` 處理 registry，經 `0130` 完成請求。
- **Bugcheck 通知（`0434` @ `0x1403a9460`）**：啟動時註冊的 crash callback，僅呼叫 `0979` 並設定 `crash_seen = 1`。
- **完整清理（`0288` @ `0x14028fe40`，搭配 `0370`、`0708`、`0873`、`1006`）**：啟動失敗時執行完整釋放：喚醒並等待 worker 結束、移除映像／執行緒／行程通知、反註冊 `ObRegisterCallbacks`、關閉 filter 通訊埠與反註冊 minifilter、移除 shutdown 通知與裝置物件／符號連結，最後反註冊 bugcheck callback。

---

## 十二、驅動已證實能力邊界總結

| 問題 | 靜態分析結論 |
|---|---|
| 會不會檢查執行檔？ | **會**。讀取檔頭並萃取 `TimeDateStamp`、`EntryPoint`、`CheckSum`。 |
| 能不能阻擋程式啟動？ | **能**。`0590` 可寫入 `0xC000009A` 中止行程建立。 |
| 能不能限制其他行程的存取？ | **能**。`0658` 可透過位元遮罩清除請求端 handle 的部分權限。 |
| 會不會檢查實體記憶體與頁表？ | **會**。`0447` 從 `CR3` 走訪 1 GiB/2 MiB/4 KiB 頁表並對照模組表。 |
| 檔案審查訊息送去哪？ | 送往本機 Filter Manager 通訊埠（`0x210` bytes 緩衝區）。 |
| 能否確認哪個事件直接導致封禁？ | **無法從單一驅動確認**。封禁決策位於驅動之外的使用者模式與伺服器端。 |
