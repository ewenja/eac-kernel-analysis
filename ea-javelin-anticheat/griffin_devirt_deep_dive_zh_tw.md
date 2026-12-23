# EA Javelin 深入篇：Griffin VM、CR3、API Resolver 與反虛擬化管線

這篇接續 [javelin_analysis_zh_tw.md](javelin_analysis_zh_tw.md)，完整展開 **Griffin** bin-to-bin 虛擬化器的內部結構、核心驅動 `eadriver.sys` 的細節、使用者模式 `stub.dll` 的動態捕捉與 Intel PT 追蹤，以及建置 `lift -> simplify -> emit` 反虛擬化編譯器的做法與數據。

---

## 一、名詞速查（給初學者）

- **MBA（Mixed Boolean-Arithmetic）**：把簡單的算術或邏輯拆成大量 `NOT`/`AND`/`OR` 加上 `ADD`/`IMUL`，讓反編譯器看不出原本式子。
- **PFN（Page Frame Number）**：把 `CR3` 裡的 PCID 與控制位元（bits 0-11 與高位）遮罩掉後剩下的實體頁框號。
- **IPI（Inter-Processor Interrupt）**：一顆 CPU 核心通知其他核心同步動作（例如執行 TLB shootdown）的中斷。
- **TLB（Translation Lookaside Buffer）**：CPU 用來快取虛擬位址轉實體位址的硬體快取。
- **Dispatcher（分派器）**：虛擬機器裡的交通指揮官，負責根據目前 VM 狀態算出下一個虛擬區塊（block）要跳到哪裡執行。

---

## 二、核心驅動安裝流程與 Griffin 結構（`eadriver.sys`）

### 2.1 安裝、服務機碼與 ETW 啟動時序

`eadriver.sys` 在零售 build 中仍保留 PDB 路徑：
`C:\dev\gitlab-runner\builds\yWayJBsk\0\anticheat\skyfall\Build\Retail\EAAntiCheat.Driver.pdb`

驅動並不會常駐在磁碟上，而是由啟動器／服務鏈在遊戲啟動前寫入、註冊並載入，工作階段結束後隨即刪除。從 WPR ETW 追蹤到的秒數時序如下：

```text
 1.210s  launcher 啟動 (-Steam -DiceOnline.SteamBetaBranchNamePrefix test)
 9.098s  service 啟動 (父行程為 launcher)
19.119s  installer 啟動 (--ppid <service>)
51.555s  巢狀 installer 啟動 (--ppid <installer>)
54.762s  巢狀 installer 載入 eaanticheat.gameservice.dll (環境變數含 PACKER_FUNCTIONALITY=)
57.783s  遊戲主程式啟動
57.794s  遊戲主程式結束 (-2 / 0xFFFFFFFE)
58.965s  第二個 service 實例啟動
63.447s  第二個 service 實例結束
66.704s  launcher 結束
```

安裝鏈（`EAAntiCheat.GameService.exe` -> `EAAntiCheat.Installer.exe --ppid <service-pid>`）會先把暫存檔 `.dll_e` 寫進 `ProgramData\Packer` 快取並改名還原，再將驅動寫入 `C:\Windows\System32\drivers\EAAntiCheat.sys`，並建立服務機碼：

```text
HKLM\SYSTEM\CurrentControlSet\Services\EAAntiCheat
ImagePath     = system32\drivers\eaanticheat.sys
Type          = 2 (檔案系統驅動 / minifilter)
Start         = 3 (手動按需啟動)
Group         = FSFilter Activity Monitor
DependOnService = FltMgr
Tag           = 4
Description   = Electronic Arts AntiCheat Driver
```

載入後以 **minifilter、altitude `363250`** 註冊（若以一般 kernel driver 載入，`FltRegisterFilter` 會回傳 `0xC0000034` 並清理退出）。WinDbg 觀察 `FltRegisterFilter` 結構顯示 `Size = 0x70`、`Version = 0x203`、`Flags = 1`、unload callback 位於 `0x1A2600`。

### 2.2 核心端 `.grfn` 區段與指令統計

與使用者模式 `stub.dll` 相比，**核心驅動直接以明文攜帶 Griffin VM 區段**（在 3.5+ build 中區段可能無名稱但結構相同）。對主 Griffin 區段做位元組掃描可找到 `34,673` 個 `jmp reg`、`5,169` 個 `jmp [mem]` 與 `345,272` 個 `movabs`。

各區段角色：
- `.grfn1`：170 個 64-bit 常數，各自包在 `push rbx; movabs rbx, CONST; pop rbx; ret`。
- `.grfn110`：約 `15,915` 個分派點，虛擬暫存器檔案存於堆疊相對位置（常見 slot：`0x60`/`0xB8`/`0xD8` 一般暫存器、`0x118`/`0x130` 基底指標、`0x128` 替代分派槽、`0x1E0-0x310` 擴充暫存器、`0x108` flags）。
- `.grfn2`：支援生成程式碼的加密狀態與資料。

代表性的 VM 片段結構（以 `mov cr3` 為例）：

```asm
mov [rsp+0xC8], r11            ; 暫存下一個分派位址
mov rax, [rsp+0x178]           ; 從狀態槽讀取運算元
mov cr3, rax                   ; 實際工作 (也可能是 add/movups/div)
pushfq
pop qword ptr [rsp+0x108]      ; flags 存於 0x108
jmp qword ptr [rsp+0xC8]
```

特徵簽名統計：

| 特徵碼 | 意義 | 數量 |
|---|---|---:|
| `9c 48 8d a4 24 d8 fd ff ff` | `pushfq; lea rsp, [rsp-0x228]`（`VM_ENTER` 開頭，暫存器映射每次洗牌，delta 固定於 `[rsp+0xB8]`，暫存器為多型 `r8`/`rdx`/`r10`） | `4` |
| `9d 48 8d a4 24 40 02 00 00` | `popfq; lea rsp, [rsp+0x240]`（`VM_EXIT` 結尾，後接 `E9 rel32`） | `6,000` |
| `48 8b 84 24 28 02 00 00` | `mov rax, [rsp+0x228]`（`ENTER` 第 2 步） | `578` |

主區段裡常被誤認為「handler」的 **1,359 個項目其實是 `VM_CALL` stub**（負責 `sub rsp, 0x30` -> `r11` 搬移堆疊參數 -> 從 Context 還原參數 -> `call <native helper>` -> 寫回結果 -> `add rsp, 0x30` -> `jmp <next>`）。真正的運算住在驅動自帶的原生 helper（如 `0x180399ba0`、`0x180360880`）。分類統計結果：`ADD` 599、`MULTIPLICATION` 257、`ADDRESS_COMPUTE` 216、`DIVISION` 161、`SHIFT_ROTATE` 103、`RDTSC` 13、`MMX_MOVE` 4、`CR3_READ` 3、`SIMD_MOVE` 2、`CPUID` 1。

而真正的 VM 基本單位是 **13,004 個 block function**（掃描規則：開頭 `41 57 41 56 41 55 41 54`，97% 緊接 `56 57 55 53`；結尾為前方 40 bytes 內含至少 3 個 `pop` 的首個 `jmp reg`/`ret`）。

---

## 三、Dispatcher A 與 Dispatcher B：分派機制與數學還原

Griffin 沒有傳統的 bytecode handler table，而是靠兩類分派器把控制流跳轉隱藏起來（核心同時存在 A 與 B 兩類；使用者模式僅有 B 類）：

### 3.1 Dispatcher A（Key-Product：`target = C × K mod 2^64`）

Fragment 尾端把寫死在程式碼裡的 64-bit `movabs` 常數 `C` 乘上放在 Context slot 的 key `K`（核心版 Context 為 `0x208` bytes，每段 fragment 結束時再用 32-bit `imul` 更新 `K`）。

代表範例（status fragment `0xafada3 - 0xafba0b`）：

```asm
0xafae65 movabs rbp, 0xd129a32c17e6c551   ; C1
0xafae6f imul rbp, rcx                    ; C1 * K (rcx = fragment key)
0xafae73 movabs rsi, 0xee0d7940c1b9c41d   ; C2
0xafae7d imul rsi, rcx                    ; C2 * K
0xafae81 test rbx, rbx
0xafae84 cmovne rdi, rdx
0xafae88 mov [rsp+0xb0], rdi
0xafae90 cmovne rsi, rbp
0xafae94 mov [rsp+0x128], rsi             ; 選出後的 handler 乘積
...
0xafb8f8 mov rdx, [rsp+0x128]
0xafb900 add rdx, r13
0xafb903 imul rdx, [rsp+0xd8]
0xafb90c movabs rax, 0xd2606d9fcd6daf32   ; C3
0xafb916 imul rax, rcx
...
0xafb953 imul ecx, ecx, 0x6ce70bc2        ; 計算下一個 fragment 的 K'
0xafb96c jmp r8
```

對應驗證實例（同一個 `K = 0xe194f7571b074241`）：
- `0x180adfb91 = 0xd129a32c17e6c551 × 0xe194f7571b074241 (mod 2^64)`
- `0x18085455d = 0xee0d7940c1b9c41d × 0xe194f7571b074241 (mod 2^64)`

**反演規則：** 只要動態觀察到任一次跳轉目標 `T`，就能對該 fragment 內的每個奇數 `movabs` 常數 `C` 求出反元素 `K = T × C⁻¹ (mod 2^64)`。再把同一把 `K` 套用到 fragment 內所有其他常數 `C'`，若單一 `K` 能讓 **>= 2 個常數** 同時落進可執行 `.grfn` 區段，就可以把整段邊界靜態展開（單一常數隨機命中機率僅約 `2.4e-12`）。搭配 fuzzing 狀態掃描，能把分派邊從 11 條擴展到 204 條（83 把 key）。

### 3.2 Dispatcher B（Register-MBA / Helper-Return）

沒有 `movabs` 乘積可反演，分成兩種型態：
1. **純暫存器 MBA 運算**（例：`0xac57b5` 算 `rsi * (slot38 + r13) + ~slot_f8` 後 `jmp rdx`；`0xae01de` 展開後摺疊為 `rdx == rbx | rbp`）。
2. **`call <native helper>; jmp rax`** 或休眠狀態呈 `EB FF`（`jmp self`）的 trampoline（如 `0x625fb2`、`0x85455d`、`0x893656/75/7c/ac`）。

這類無法靠單次數學反演靜態封閉圖形，只能把尾端表達式提升（lift）成終止述詞 `f(state)`，丟給 **Z3** 詢問是否存在合法狀態到達目標 `X`（例如在 `0xafb96c` 證實可達 `0x7f5b6d`、`0x1cb5c11`、`0x9329a2`），或直接靠執行時追蹤收集實際跳轉。

---

## 四、核心端 4 個 `CR3` 偵測常式

寫入 `CR3` 會讓非全域 TLB 失效，迫使 CPU 重新走訪記憶體頁表，藉此抓出未同步的 EPT shadow 或偷偷改 PTE 卻沒做 `INVLPG` / IPI shootdown 的作弊。`.text` 區段內有 4 個這類常式（`.grfn110` 內另有約 65 個 `mov cr3, reg` 片段）：

1. **KPCR 與 PFN 遮罩切換**：讀 `mov rcx, cr3` 加上 `gs:[188h]` 檢查，以 PFN 遮罩 `0x7FFFFFFFFFFFF000` 濾掉 PCID 與控制位元並比對預期基底；若基底已相符就跳過。另包含經典的 `mov rax, cr3; mov cr3, rax` 刷新（帶 `0xDAD15D` key、`gs:[184h]` 檢查、`0x400`-page 迴圈與 `lock btr` 完成旗標）。
2. **切換 `EFER` 的 CR3 寫入（`0xFFFFF804697B941E`）**：先寫入 MSR `0xC0010000`（設定 `SCE`/`NXE`/`LME` `0x4200C0` 確保 `SYSCALL` 不中斷），寫入新 `CR3` 後再清除 MSR。`0x7693ED` 另有一個大型切換驗證引擎，拒絕目標 PFN 與當前相同的情況，並以全域 CPU 位元遮罩（`movzx r9d, byte ptr gs:[184h]; bt rax, r9`）把關。
3. **AMD 變體（`0xFFFFF804697B9CE6`）**：與上述第 2 項相同邏輯，改走 AMD 對應路徑。
4. **Trap-Flag 單步窗口（`0xFFFFF804697BCDA7`）**：

```asm
xlatb                          ; 查表決定是否啟動 TF 測試
test al, 2
je   skip_tf
pushfq
pop  rcx
or   rcx, 0x100                ; 設定 TF (bit 8)
push rcx
popfq
mov  cr3, rsi                  ; 在單步開啟下切換 CR3
pushfq
pop  rcx
and  rcx, 0xFFFFFFFFFFFFFEFF   ; 清除 TF
push rcx
popfq
skip_tf:
```

若 hypervisor 或除錯器攔截 `CR3` 寫入或單步執行，產生的 `#DB` 例外時機或位置異常就會暴露。

---

## 五、未檢查的 API Resolver（RVA `0x3CFA00`）

`eadriver.sys` 僅靜態 import 9 個函式：`ZwQuerySystemInformation`、`__C_specific_handler`、`ExFreePool`、`ExAllocatePool`、`IoFreeWorkItem`、`MmGetSystemRoutineAddress`、`KeBugCheckEx`、`FltGetRoutineAddress`、`KeQueryPerformanceCounter`。

其餘所有核心 API 都經由 RVA `0x3CFA00`（7 條指令）查表取得：

```asm
mov eax, ecx
sub eax, [rip+disp]            ; key - BASE
xor edx, edx
div dword ptr [rip+disp]       ; EDX = (key - BASE) % MODULUS
lea rax, [rip+disp]            ; table base
mov rax, [rax+rdx*8]
ret
```

- **公式**：`TABLE[(key - BASE) % MODULUS]`。
- **`BASE` 固定為 `231`**（`0xE7`）；**`MODULUS` 隨 build 變動**（UC 舊 dump 為 `9299`、實機動態為 `11256`、另一樣本為 `11928`）。
- **表位置**：RVA `0x4A6010`（硬碟上是 BSS，載入初始化後才填值；Slot 0 同時當標頭，例如 `0x000000e700002bf8` 的低 dword 為 modulus、高 dword 為 `231`）。
- **呼叫端偽裝**：`key = index + MODULUS * n`（實測攔截 13 組 key 經過 `(key - 231) % 11256` 全部落在前 256 格）。
- **解碼與現況**：透過匯出表位址減法（`stored_ptr - known_export_rva`）可還原 28 個 slot，加上 `.data:0x4A6A28` 起的 8 個指標，以及在驅動呼叫 `MmGetSystemRoutineAddress` 的自有閘道（`+0x6d3986` / `+0x6d398c`）下斷點攔截到的 6 個動態查詢（注意：直接斷在 `nt!MmGetSystemRoutineAddress` 會觸發 PatchGuard BSOD，斷在驅動自己的閘道則不會）：

| 類別 | 已辨識 API |
|---|---|
| 行程保護與簽章 | `PsIsProtectedProcess`、`PsIsProtectedProcessLight`、`PsGetProcessSignatureLevel` |
| 映像驗證 | `SeRegisterImageVerificationCallback`、`SeUnregisterImageVerificationCallback` |
| 記憶體 | `MmCopyMemory`、`ZwProtectVirtualMemory`、`NtAllocateVirtualMemory`、`NtFreeVirtualMemory`、`NtMapViewOfSection` |
| 執行緒與行程 | `IoCreateSystemThread`、`RtlCreateUserThread`、`PsGetContextThread`、`NtSetInformationThread`、`ZwSetInformationProcess`、`PsGetProcessExitStatus`、`NtOpenProcess`、`NtSetInformationProcess`、`KeRemoveQueueApc`（此 build 回傳 0） |
| Handle 與路徑 | `ExEnumHandleTable`、`IoQueryFullDriverPath` |
| Unwind 與堆疊 | `RtlVirtualUnwind`、`RtlLookupFunctionEntry`、`PsReferenceKernelStack`、`PsDereferenceKernelStack`、`IoGetStackLimits` |
| 鎖與狀態（含 `.data:0x4A6A28`） | `KeQueryPrcbAddress`、`KeInitializeSpinLock`、`PsGetThreadProcessId`、`ExGetPreviousMode`、`MmGetVirtualForPhysical`、`PsGetThreadWin32Thread`、`PsGetCurrentProcess`、`KeAcquireSpinLockAtDpcLevel`、`KeReleaseSpinLockFromDpcLevel` |

這個 table 的 slot **只在使用當下短暫存放明文指標，用完立刻重新編碼**。另外比對硬碟映像與完整記憶體 dump，`.text`（4.6 MB）與四個 Griffin 區塊完全沒有被自修改（`0` bytes 差異），全部變更僅 `.rdata`/`.data` 的 `3,312` bytes。

---

## 六、使用者模式 Griffin（`stub.dll`）：雙映射抓取、Intel PT 與 3 種分派器

### 6.1 雙 20 MB 映射與 `.grfn20` 描述子圖

在 `EAAntiCheat.GameServiceLauncher.exe` 執行期間，只用 `ReadProcessMemory` 的被動掃描即可發現同一個 20 MB 模組同時存在**加密版**與**已解密版**兩份映射：

| 區段 / 特徵 | 加密映射 | 解密映射 |
|---|---:|---:|
| `.text` 熵值 | `8.00` | `7.44` |
| `.grfn10` 熵值 | `8.00` | `6.94` |
| `.grfn11` 熵值 | `8.00` | `6.74` |
| `.grfn20` 熵值 | `7.87` | **`3.25`** |
| `.grfn22` 熵值 | `8.00` | `5.13` |
| `r11`-shuttle (`4c 8b 9c 24`) | `0` | `2,503` |
| `pushfq; lea rsp, [rsp-0x210]` | `0` | `4` |

結構數據：
- VM Context 大小為 **`0x210` bytes**（與核心驅動 `0x228` 不同）。
- 4 個 `VM_ENTER`（`0xd3a6b4`、`0xd44034`、`0xd6821c`、`0xdbf944`）、766 個 `VM_EXIT`（`popfq; lea rsp, [rsp+0x228]; jmp rel32`）、2,503 個 `r11`-shuttle、33,026 個 `movabs + imul`、68 個 `.text -> Griffin` 進入跳轉。
- `.grfn20` 含有 **5,114 筆 `(start, end, meta-pointer)` 三元組**與 10,443 個 dword 指標，並對應 `.grfn10` 的 16-byte key stub。

### 6.2 為什麼需要 Intel PT 與第 3 種分派器

與核心端不同，使用者模式的 block 在尾端會直接拿未在 block 內賦值的暫存器（`rdx` = 進入時的 `rcx`、`r9`、`r10`）做 MBA 運算後跳轉，屬於 **純 Dispatcher B（狀態相依）**，無法靠單一跳轉反演常數 `K`。

透過 **Intel PT**（共 31 次 pintool 追蹤）抓到實際執行軌跡與熱修補現象（例如 `0xf72620` 與 `0xf81260` 在靜態 dump 開頭是 `00 00`，執行當下其實是 `4C 8B 5C 24 18` 與 `4C 8B DB`），總共識別出 **`2,286` 個 block function**。

在 `2,224` 個分類完成（外加 `92` 個待檢）的 block 中：
- 角色標籤：`dispatch` 2,173、`hub` 1,995、`partial_exit` 28、`vm_call` 14、`vm_inst` 3、`leaf` 2。
- **19 個偵測相關區塊**：`rdtsc` x11、`cpuid` x4、port I/O x2 等：
  - `0x111613c`：`rdtscp` 序列化時序反沙箱檢查。
  - `0x1183bd1`：保存 `RCX`/`RDX` 後執行 `cpuid` 查詢特徵。
  - `0x11ab78d`：於使用者模式直接執行 `out 0x5d, al` / `in eax, dx` 觸發特權指令例外探針。
- **回傳 shuttle（449 次）**：`pop rbp; pop rdi; pop rsi; pop r12..r15; jmp rax`，還原 callee-saved 暫存器並返回呼叫端。
- **第 3 種查表分派器**：位於 `0xfde9f0`（4,824 次）與 `0xfdf912`（4,738 次），讀取 `[rsp + rcx*1 + 0x3f8]` 並以 `cmov` / flag 選擇目標；經 Symbolic lifting + Unicorn 驗證找出 18 個一致的 `target = a × k` 候選。
- **補齊 68 個 `.text` 進入點**：用 Unicorn 跑完 68 / 68 個進入點，額外走訪 `502` 個 PT 未覆蓋的 block 與 `467` 條邊（最大常式：`0xd57e9d` 40 blocks、`0xd58a2e` 39、`0xd37ff8` 38、`0xd7fc6b` 34）。

---

## 七、Fuzzing 與 5 階段反虛擬化編譯器管線

### 7.1 AFL-Driller 風格狀態 Fuzzing（核心端）

核心那 `13,004` 個 block 並非純粹無分支基本區塊（約 `12.9k` 含 `call` 或內部 `jmp rel32`、`13,004` 含 `jcc`、`13,001` 存取 VM slot 以外記憶體）。透過切片掃描（1,000 block 樣本抓到 534 次跳轉）+ 覆蓋率回饋突變（36,203 次測試得 3,296 次新跳轉）+ 常數反演，總計取得 **`7,049` 次跳轉 / `4,761` 個位址 / `775` 把 key / `1,908` 條 key-proven 邊**（代表編碼合法，但未必全部在正常執行中可達）。

### 7.2 5 階段編譯器管線（`lift -> simplify -> emit -> verify`）

由於 Griffin 本質上是「handler 位址本身就是原生 x86 基本區塊，透過間接尾端跳轉串起來」，因此反虛擬化器採 **x86 -> 符號化 IR -> 優化後原生 x86**：

1. **Enumerate**：核心以 Capstone 特徵掃描出 `13,394` 個區塊；使用者模式以 PT 軌跡彙整 `2,286` 個區塊。
2. **Lift（Sym4）**：依序轉為 SSA 與 Z3 bitvector 狀態（暫存器輸出、slot／外部記憶體寫入、符號化 `CF`/`ZF`/`SF`/`OF`）。
3. **Simplify（Z3 + msynth）**：只有經過 `Z3 unsat(expr != candidate)` 數學等價證明的 MBA 化簡才會被接受。
4. **Emit（`.gdev` code cave）**：以 15 個暫存器的 linear-scan 配置器產生乾淨 x86 放進新建的 `.gdev` 區段，並把原位置前 5 bytes 改成 `E9` 跳轉進 cave、尾端跳回原片段結束點（**Trampoline folding**）；若架構不適合移動，則對死儲存指令直接填 NOP（**In-place DCE**，`dead_after` 演算法向後掃描最多 65 條指令確認暫存器在被讀取前就被覆寫）。
5. **Verify**：以 Unicorn 做差異測試（核心跑 30 組隨機狀態 + 300 組狀態複驗，比對所有暫存器、`rsp`、flag 與記憶體寫入雜湊），失敗立即退回原始位元組。

**移植到使用者模式時修正的 4 個關鍵 bug：**
1. **Prologue 重播**：使用者模式 block 自己會 push callee-saved 暫存器，不能直接在頂端壓入 15 個暫存器覆蓋掉原本 frame，必須先重播 block prologue 並把暫存區放到最深負偏移底下。
2. **RIP 相對定址**：修正 Sym4 對 `lea reg, [rip+...]` 漏掉 RIP 基底的問題。
3. **`Select` 與 `Concat`**：支援透過計算位址讀取記憶體的 `Select(in_mem, addr)` 與正確遮罩的 `Concat(a, b)`。
4. **暫存器配置固定（Pinning）**：在讀取被 spill 的第二運算元時固定住第一運算元所在的暫存器，避免中途被覆寫。

**實測成效：**
- 核心驅動早期僅重構 Dispatcher A 的 4 個片段（0.03%），後續全量跑完 8 個 shard（13,004 個 block）完成編譯器通道驗證。
- 使用者模式對 `2,286` 個 block 完成 96%（`2,194` 個）重定位，最終通過 Unicorn 嚴格差異驗證並成功摺疊 `158` 個（`136` 個 cave body + `23` 個原地 DCE）。

---

## 導航

- 總覽與安裝鏈：[javelin_analysis_zh_tw.md](javelin_analysis_zh_tw.md)
- 跨產品對照：[eac_vs_javelin_zh_tw.md](eac_vs_javelin_zh_tw.md)
- 回目錄：[README.md](README.md)
