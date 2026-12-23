# EA Javelin (EAAC) 靜態分析、載入鏈與反虛擬化總覽

**EA Javelin**（內部簡稱 **EAAC**）是 EA 自家的核心層反作弊系統。這份筆記整理從免費測試與公開二進位檔分析出的完整啟動鏈、雙架構混合載入器（x64 / ARM64EC CHPEv2）、`packer30` 錯誤碼產生器、Secure Boot 雙重檢查，以及 `stub.dll` 與核心驅動 `eadriver.sys` 的安全邏輯。

關於 **Griffin 虛擬化器、Dispatcher A/B 數學還原、CR3 偵測、未檢查 API Resolver 與編譯器反虛擬化管線**的完整細節，請接續閱讀 [griffin_devirt_deep_dive_zh_tw.md](griffin_devirt_deep_dive_zh_tw.md)。

僅供安全研究與教育用途，不包含作弊程式或繞過手法。

---

## 一、快速建立直覺：Javelin 在做什麼

跟傳統主要靠特徵掃描的反作弊不同，Javelin 把核心邏輯拆成好幾層：

1. **只在使用當下短暫解密**：核心驅動直接帶了一份 VM 的明文副本，但使用者模式 `stub.dll` 只在執行當下局部解密，跑完立刻加密回去或熱修補，時間點抓錯就會只 dump 到高熵亂碼。
2. **雙架構混合入口**：`preloader_l.dll` 與 `preloader_s.dll` 都是 ARM64EC / CHPEv2 混合二進位檔，入口的兩個位元組在 x64 解成 `UD2`、在 ARM64 解成 `UDF`，不管哪種 CPU 都會觸發例外再跳進手動映射器。
3. **無分支算術產生錯誤碼**：像 `E111000D` 這類衝突軟體錯誤，不是寫死在某個 `if/else` 裡，而是由 `packer30` 透過 19 個環境探針與無分支 MBA（混合布林算術）在執行時動態算出來。

---

## 二、完整安裝與執行鏈

```text
[ Installer ] ──> 放下 preloader_l / preloader_s 與驅動檔
[ Launcher exe ] ──> 載入 preloader_l
  [ preloader_l ] ──> 入口 UD2 (0xB030) ──> 0x2390 手動映射 [ Launcher DLL ]
    [ Launcher DLL ] ──> 載入 [ cfg payload / stub.dll ]
      [ packer30 0x373D1C ] ──> 19 個 helper ──> CALL 0x413BBD ──> E111 出口
        ├─ 失敗 ──> call [rax+0x68] (preloader 0x35B0) 顯示 E111000D
        └─ 成功 ──> 啟動遊戲 + [ Service / Driver ] 驗證 (attestation)
[ Driver (eadriver.sys) ] ──> Griffin .grfn + CR3 + hypercall 支撐整條鏈
```

前置載入期已知的對外端點與服務字串（經單一位元組滾動 XOR 解密後可得）：
- `dev-skyfall.dev.ac.ea.com:443`
- `staging-skyfall.dev.ac.ea.com:443`
- `eaanticheat.ac.ea.com:443`
- `EAAntiCheatService`、`Failed retrieving service path.`、`Game service executable missing.`

---

## 三、Preloader 機制：魔術參數、UD2 陷阱與字串解密

### 3.1 `0x25665CD7` 進入點參數

兩個 preloader 變體在 raw offset `0x27F8` 都帶有相同的 5-byte 常數 `BA D7 5C 66 25`。呼叫被手動映射 DLL 進入點時會把 `0x25665CD7` 放進 `RDX`：

```asm
; preloader_l.dll RVA 0x33F9 - 0x3404
xor ecx, ecx                   ; RCX = NULL
mov edx, 25665CD7h             ; RDX = 0x25665CD7 (魔術參數)
xor r8d, r8d                   ; R8 = NULL
; R9 指向 EAAC 設定結構
call qword ptr [rip+6C72h]     ; 經由 .data:0xA07C 間接呼叫映射後的 DLL 進入點
```

Preloader 的 6 個靜態 import：`NtTerminateProcess`、`ZwCreateUserProcess`、`ZwQueryInformationProcess`、`CallNextHookEx`、`MessageBoxW`、`MD5Init`。

### 3.2 `UD2` 例外跳板（RVA `0xB030`）

Preloader 進入點 RVA `0xB030` 只有兩個位元組 `0F 0B`（`UD2`）。觸發 `#UD` 後，位於 RVA `0x2040` 的 unwind handler 會直接改寫 `ContextRecord->Rip` 並回傳 `ExceptionContinueExecution`，跳到 RVA `0x37E2` 的 trampoline，再進入位於 `0x2390` 的手動映射器：

```asm
sub_180002040 proc near
    mov rax, [r9+38h]          ; DispatcherContext
    mov eax, [rax]             ; 目標 RVA 偏移
    add rax, [r9+8]            ; 加上 ImageBase
    mov [r8+0F8h], rax         ; 覆寫 ContextRecord->Rip
    xor eax, eax
    retn
sub_180002040 endp
```

### 3.3 單一位元組滾動 XOR 字串加密

敏感字串採用每個字串一把 1-byte key 的 XOR 迴圈加密：

```asm
; rsi = 加密資料, rdi = 輸出, dl = 該字串的 key, ecx = 長度
decrypt_loop:
    mov al, [rsi]
    xor al, dl
    mov [rdi], al
    inc rsi
    inc rdi
    dec ecx
    jnz decrypt_loop
```

以 255 種 key 暴力比對常見字詞（約 1,000 字字典）即可還原：`Security Violation`、`skyfall`、`Pack`、`Javelin`、`DiscordOverlay`、`Virtual Machine`、`root\cimv2`、`\drivers\etc\hosts`、`Wine`、`Proton`、`Conflicting software` 等。

---

## 四、`EAAntiCheat.cfg` 與 `stub.dll`

不同遊戲與版本的 `.cfg` 內容差異很大：
- 單純中繼資料型（例如部分 `bf6` 樣本）：只帶 `.rdata`（`0xa0`）與 `.rsrc`（`0x234`）的空 DLL，內含 `bf6.exe`、`bf6Trial.exe`、版本資源與 Authenticode 簽章。
- **核心 payload 型（`stub.dll`）**：
  - `.rdata` 明文字串包含 **gRPC 1.51.1**、**Protobuf 3.x** 與 **xDS client**。
  - 唯一的 import 是 `preloader_l.dll` 的 ordinal 1。
  - `preloader_l` 會透過 `NtCreateSection` / `NtMapViewOfSection` 逐區段複製、套用 delta relocation、從資源載入 TLS、寫入 `.data` 魔數後，以 `RDX = 0x25665CD7` 呼叫進入點。
  - 靜置狀態下 Griffin 區段熵值約 `8.0`，`.grfn20` 含有 **1,391 筆**可變長度條目，以 8-byte 標記 `78 5c cc 00 88 5c cc 00` 分隔。

---

## 五、Qiling 模擬執行流程

在精簡 Windows x64 rootfs 上 hook 掉 RVA `0xB030` 跳過 `UD2`，步進 `0x2390` 手動映射器可觀察到完整初始化順序：

1. **Wine 偵測**：把 `wine_get_version_` 字串載入 `XMM6` 後進行條件分支。
2. **CPU 架構偵測**：呼叫 `RtlWow64GetProcessMachines`，若為 ARM64EC 則設 `bpl = 1` 走 CHPE 路徑。
3. **原子重入鎖**：`lock cmpxchg [rip+7D83h], di` 防止多執行緒重複初始化。
4. **路徑組合**：`RtlPcToFileHeader` 找最後一個反斜線，接上 `EAAntiCheat.GameServiceLauncher.dll` 後交給 `RtlDosPathNameToNtPathName_U_WithStatus`。
5. **版本資源驗證**：比對 `0x50002` / `0x60000` 與 `VS_VERSION_INFO` 魔數 `0xFEEF04BD`。
6. **卡關點（RVA `0x25F7`）**：呼叫 `LdrGetProcedureAddress` 用來自 `.rdata:0x5360` 的 16-byte 雜湊 `fc2c2433f9a2c47bfcd86944b07b33eb` 查內部表，在模擬器中回傳 null 並拋出錯誤（預期為驅動 attestation 階段）。

---

## 六、Secure Boot 雙重檢查與 `E111` 錯誤碼表

### 6.1 兩種 Secure Boot 檢查

1. `NtQuerySystemInformationEx` 查詢 class `0x91`、`0x92`、`0x162`。
2. **直接讀取使用者空間共享頁 `KUSER_SHARED_DATA`**：讀取 `0x7FFE0000 + 0x3C8` 的 bit 7（`DbgSecureBootEnabled`），**完全不發出系統呼叫**，因此能繞過常見的 syscall hook。

### 6.2 `E111` 錯誤表（`preloader_l.dll` RVA `0x6B98`）

每筆 8 bytes，index `0x0D` 的 `"Conflicting software detected!"` 字串位於 `0x54D0`（index `4`、`7`、`16` 為保留空位）：

| Index | 錯誤碼 | 訊息 |
|---:|---|---|
| 0 | `0xE1110000` | `Unexpected error during initialization` |
| 1 | `0xE1110001` | `This Operating System version is not supported!` |
| 2 | `0xE1110002` | `Windows XP x64 is not supported. Please use a newer operating system!` |
| 3 | `0xE1110003` | `Windows Vista is not supported. Please use a newer operating system!` |
| 5 | `0xE1110005` | `Windows 7 is not supported. Please use a newer operating system!` |
| 6 | `0xE1110006` | `Windows 8 is not supported. Please use a newer operating system!` |
| 8 | `0xE1110008` | `Windows 8.1 is not supported. Please use a newer operating system!` |
| 9 | `0xE1110009` | `Windows 10 Beta is not supported. Please use a newer operating system!` |
| 10 | `0xE111000A` | `Your Windows 10 install is too outdated. Please install Windows 10 1809 or newer!` |
| 11 | `0xE111000B` | `Wine, Proton, and Steam Deck are not supported by this application!` |
| 12 | `0xE111000C` | `Invalid version info structure!` |
| 13 | `0xE111000D` | `Conflicting software detected!` |
| 14 | `0xE111000E` | `File version mismatch between the preloader and runtime DLLs. Please repair or reinstall the application.` |
| 15 | `0xE111000F` | `Syscall emulation is disabled in this Wine build. Please use a version with syscall emulation enabled.` |
| 17 | `0xE1110011` | `Windows 10 is not supported. Please use a newer operating system!` |
| 18 | `0xE1110012` | `Windows on ARM is not supported. Please use a x86-64 CPU!` |
| 19 | `0xE1110013` | `Windows on ARM requires Windows 11 24H2 or later. Please use a newer operating system!` |

與其他靜態寫死的錯誤碼不同，`E111000D` 與 `E111000F` 在 preloader 內找不到靜態來源，而是由 `packer30` 在執行時算好後，透過 `EAAntiCheat.GameServiceLauncher.dll` RVA `0x373E24` 的 `FF 50 68`（`call [rax+0x68]`，指向 preloader `0x35B0`、`RCX` 帶錯誤碼）顯示出來。成功時不會呼叫此錯誤回呼，沒有對應的 `E111` 成功代碼。

---

## 七、`packer30`：19 個 Helper 與無分支 MBA 錯誤碼產生器

`EAAntiCheat.GameServiceLauncher.dll` 的 `packer30` 分派器位於 RVA `0x373D1C`（硬碟上呈 `EB FF` 自我跳轉或加密狀態，須從執行時 dump 取得）。在實際追蹤中，它依序呼叫 19 個 helper，並把中間狀態寫進 `0x1018CE458`：

```text
0x373DA1: CALL 0x38D12D  ; helper 1 (packer30) -> 0x18004B1B0
0x373DA8: CALL 0x5338CD  ; helper 2 (packer30)
0x373DAF: CALL 0x4B8893  ; helper 3 (packer30)
0x373DB6: CALL 0x129640  ; helper 4 (packer1)
0x373DBD: CALL 0x3AA753  ; helper 5 (packer30)
0x373DC4: CALL 0x4AEA0C  ; helper 6 (packer30)
0x373DCB: CALL 0x1BFEF0  ; helper 7 (packer1, CPU 探針, fixed JMP 0x373DD2)
0x373DD2: CALL 0x4947F4  ; helper 8 (packer30) -> 0x19F6E3D6BAA7CF0
0x373DD9: CALL 0x39320C  ; helper 9 (packer30)
0x373DE0: CALL [RAX+0x68]
0x373DE5: CALL 0x50188D  ; helper 10 (packer30)
0x373DEC: CALL 0x37139B  ; helper 11 (packer30)
0x373DF3: CALL 0x183E20  ; helper 12 (packer1, fixed JMP)
0x373DFA: CALL 0x4BF9xx  ; helper 13 (packer30) -> 0x104ACF078
0x373E01: CALL 0x3D218E  ; helper 14 (packer30)
0x373E08: CALL 0x1CEA30  ; helper 15 (packer1, fixed JMP) -> 0x32C48C82844BECB8
0x373E0F: CALL 0x413BBD  ; helper 16 (E111 產生邊界) -> 0x00000000E111000D
0x373E16: CALL 0x41F57A  ; helper 17 (packer30)
0x373E1D: CALL 0x44F3D0  ; helper 18 (導向 0x51757E continuation)
0x373E24: CALL [RAX+0x68]; 錯誤回呼，RCX = 0xE111000D
0x373E29: CALL 0x1AB880  ; 清理 (slot 歸零為 0x0)
0x373E30: CALL 0x472B13  ; 清理
0x373E37: CALL 0x46E1D7  ; 清理
```

（在另一個 `f5e6` build 中，helper 7 位於 `0x16BE40`、helper 8 位於 `0x41B088`。）

### 7.1 無分支 MBA 公式（Payload RVA `0xC727C8`）

對分派槽位設記憶體 watchpoint 可攔到最終乘法：

```asm
; payload RVA 0xC727C8
imul edx, r9d, 4B2B1C8Fh
mov  qword ptr [rsp+230h], rdx
```

當 `R9D = 0x168F9FA3` 時，`(0x168F9FA3 * 0x4B2B1C8F) mod 2^32 = 0xE111000D`。整個算式吃三個堆疊輸入 `A`、`B`、`Y` 與五個常數 `K1..K5`，沒有任何 `cmp` 或條件跳轉，最後一步是奇數常數的可逆 32-bit 置換：

```text
K1 = 0x5DF47E2DF99BE4C4
K2 = 0xA20B81D206641B3B
K3 = 0x517FA7D9FE5B76F9
K4 = 0xCD904D905DF0605D
K5 = 0x326FB26FA20F9FA3

q0  = (~K1) | Y
q1  = ((~K2) | (~Y)) & q0
P   = K3 | q1
K   = K4 * P
T   = K5 * P
U   = ~(~B & A)                ; 等價於 A | B
V   = ~(B & ~A) & U            ; 等價於 A | B
W   = (~A & V)
R8  = ~(~V & ~A) * T
R11 = (~W & ~(A & ~V)) * T
D   = A*K + R8 + R11
R   = U*K + K + D
R9D = low32(R)
E111 = R9D * 0x4B2B1C8F        ; mod 2^32 -> 0xE111000D
```

實測輸入 `A = B = 0x18020000`、`Y = 0xB6262D7E9E4992F5` 可逐位元重現 `0xE111000D`。另外比對四種不同環境下 RVA `0xC727C8` 的記憶體內容：硬碟 DLL 處於加密狀態、環境 2 與 3 有 `imul edx, r9d, 0x4B2B1C8F`、環境 4 沒有該常數卻仍透過另一條路徑產生 `0xE111000D`，代表這段位元組會依執行環境與 CPU 回應動態生成。

### 7.2 Helper 7（`0x1BFEF0`）：CPU 特徵分級探針

Helper 7 依序檢查 CPU 廠商、型號位元圖與向量擴充支援度，並把能力等級寫入全域變數供後續狀態機使用：

1. **Leaf 0 / Leaf 1 廠商檢查**：將 `ECX`、`EDX`、`EBX` 分別與 `0x6C65746E`（`"ntel"`）、`0x49656E69`（`"ineI"`）、`0x756E6547`（`"Genu"`）做 XOR 並 OR 在一起，為 0 才認定為 `"GenuineIntel"`，否則跳過型號檢查表。
2. **Intel 小核心／型號過濾**：以遮罩 `0xFFF3FF0` 比對 `0x106C0`、`0x20660`、`0x20670` 並搭配位元圖 `0x100010001`。
3. **Leaf 7 與 `XGETBV` 漸進分級**：
   - `CPUID(7).EBX bit 9`（ERMS）-> 設定特徵等級旗標 `0x2`。
   - `CPUID(1).ECX` 檢查 `SSE4.2`（`0x14`）、`OSXSAVE`（`0x1B`）、`AVX`（`0x1C`），再執行 `XGETBV(ECX=0)` 檢查 `XCR0 & 6 == 6`（XMM + YMM）-> 設定等級旗標 `0x8` / 狀態 `3`。
   - `CPUID(7).EBX bit 5`（AVX2）-> 設定旗標 `0x20`。
   - `CPUID(7).EBX & 0xD0030000`（AVX-512F/DQ/CD/BW/VL）與 `XCR0 & 0xE0 == 0xE0`（opmask/ZMM）-> 設定旗標 `0x40`。

---

## 八、ARM64EC / CHPEv2 雙架構混編

`preloader_l.dll` 與 `preloader_s.dll` 的 PE 標頭雖然是 `Machine = 0x8664`，但帶有非零的 `CHPEMetadataPointer`（version 2）與雙指令集 code map：
- `0x1000 - 0x184C`：ARM64 原生碼（`str x30, [sp, #-0x10]!`、`adrp`/`ldr`、`blr`）。
- `0x2000 - 0x3B76`：x64 程式碼。

入口位元組 `0xB010` / `0xB030` 在 x64 解碼為 `UD2`，在 ARM64 解碼為 `UDF`，因此無論跑在哪種 CPU 上都會在同一個位置觸發異常並分流到各自架構的 `UNWIND_INFO`：
- **x64**：`UNWIND_INFO` 位於 `0x750C` -> handler `0x2040`。
- **ARM64**：`UNWIND_INFO` 位於 `0x82C4` -> handler `0x1060`。

以 Unicorn ARM64 核心實測重播流程：`UDF @0xB030` -> handler `0x1060`（寫入 context 偏移 `0xC8` 與 `0xF8`）-> 恢復執行 `0x1010` -> `__os_arm64x_dispatch_call_no_redirect` 檢查 code map -> 進入 `0x2000` 的 x64 模擬路徑（從 `0xB010` 觸發則落到 `0x37E0`）。這符合標準 Windows ARM64EC 啟動機制。

---

## 九、已驗證的偵測項目彙整

### 核心端（`eadriver.sys`）
- **行程保護與簽章等級**：`PsIsProtectedProcess`、`PsIsProtectedProcessLight`、`PsGetProcessSignatureLevel`。
- **映像載入監控**：`SeRegisterImageVerificationCallback` / `SeUnregisterImageVerificationCallback`。
- **跨行程記憶體操作**：`MmCopyMemory` 搭配 `ZwProtectVirtualMemory`，並自行透過 `ExGetPreviousMode`、`MmGetVirtualForPhysical`、`IoGetStackLimits` 驗證呼叫端緩衝區，避開 `ProbeForRead`/`ProbeForWrite`。
- **執行緒、handle 與行程竄改**：`IoCreateSystemThread`、`RtlCreateUserThread`、`PsGetContextThread`、`NtSetInformationThread`、`ExEnumHandleTable`、`ZwSetInformationProcess`、`PsGetProcessExitStatus`。
- **CPU 與分頁檢查**：`CPUID` / `RDTSC` / `SGDT` / `XGETBV` / `INT3` handler、`.text` 的 4 個 `CR3` 常式與 `.grfn110` 內約 65 個 `mov cr3` 片段、頁表切換前後切換 `EFER`。
- **Hypercall 包裝**：依 CPU 廠商選擇單一 `VMCALL` 或 `VMMCALL`。
- **Minifilter**：以 altitude `363250` 掛載檔案系統過濾器。

### 使用者模式端（Preloader / Launcher / Installer）
- **Wine 探測**：於 preloader 第 256 條指令將 `"wine_get_version_"` 載入 `XMM6`。
- **架構探測**：`RtlWow64GetProcessMachines` 檢查 `0x8664` vs `0xAA64`。
- **單實例鎖**：`lock cmpxchg`。
- **Secure Boot 雙檢查**：`NtQuerySystemInformationEx`（`0x91`/`0x92`/`0x162`）與直讀 `0x7FFE03C8` bit 7。
- **`E111000D` 動態產生**：`packer30` 無分支 MBA 計算後由 `0x373E24`（返回位址 `0x00373E27`）彈出錯誤對話框。

---

## 十、分析樣本 SHA-256 清單

Javelin 每個 patch 都會變動 RVA，但整體結構與模式相近：

| 檔案 | 備註 | SHA-256 |
|---|---|---|
| `preloader_l.dll` | 46,840 bytes | `0f5ff4ef5558ca7fb5678d1f09ff54b0bd2ca50c86c3b69eb7abc3921f2f2172` |
| `preloader_s.dll` | `preloader_l` 同系列 ARM64EC/CHPEv2 變體 | - |
| `EAAntiCheat.GameServiceLauncher.dll` | 遊戲服務啟動器 DLL | `195f4933a39f164fcd0e4e0fbbe9fff564412acb12d8da6054f0a80fdee70218` |
| `EAAntiCheat.GameServiceLauncher.exe` | 更新前版本（更新後為 `bf75213a80d9bcd9...`） | `13f0c760f79b756a17686704b5e5491bcedce2548284eadbbd70392b6b9c6d54` |
| `EAAntiCheat.cfg` | 設定檔 / 加密 `stub.dll` 載體 | - |
| `eadriver.sys` | 46,807,424 bytes，resolver RVA `0x3CFA00` | `4a19a78e2e7c41b52fd979b13272b070b765b24c4c15f7b3701d803de1f2098b` |
| `dump_eaanticheat.sys` | 執行時 dump 樣本，resolver RVA `0x4C8F80`，modulus `9299` | `f6e1c531f104a0cb99cbb1fe04874f87ad378e0f81e12ee147e7965a9d4d6177` |

---

## 導航

- 深入篇（Griffin VM、Dispatcher A/B、CR3、API Resolver 與反虛擬化管線）：[griffin_devirt_deep_dive_zh_tw.md](griffin_devirt_deep_dive_zh_tw.md)
- 跨產品對照（EAC vs Javelin）：[eac_vs_javelin_zh_tw.md](eac_vs_javelin_zh_tw.md)
- 回目錄：[README.md](README.md)
