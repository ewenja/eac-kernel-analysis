# BEClient_x64.dll（v1.249）架構與反虛擬化整理

這篇整理 **BattlEye** 使用者模式核心 DLL `BEClient_x64.dll`（v1.249）的靜態結構、VM 追蹤與 Unicorn 模擬分析結果。

涵蓋四個主要函式：`pfnDecryptServerPacket`（AES-128）、`pfnReceivedPacket`（封包入口）、`pfnRun`（主迴圈與 LCG PRNG）、`pfnCommand`（雜湊命令分派），以及常見斷線代碼 `BATTLEYE_ANTICHEAT_QueryTimeout` 的發生流程。

### 分析統計

| 項目 | 數值 |
|---|---|
| 追蹤指令數 | `100,001+` |
| Basic blocks | `12,711` |
| 唯一 VM handler（`.be0`） | `3,012` |
| 封包欄位存取次數 | `2,200+` |
| VM bytecode 總大小 | `9.7 MB` |

---

## 一、二進位區段與 VM 架構

| 區段 | RVA 範圍 | 大小 | 用途 |
|---|---|---|---|
| `.text` | `0x001000` - `0x038000` | `220 KB` | 原生進入點 trampoline |
| `.rdata` | `0x038000` - `0x04E000` | `88 KB` | 唯讀資料、AES S-box、RCON |
| `.data` | `0x04E000` - `0x062000` | `80 KB` | 全域狀態、LCG seed |
| `.be0` | `0x066000` - `0x438000` | `3.9 MB` | 主要 VM bytecode |
| `.be1` | `0x438000` - `0x439000` | `4 KB` | VM 分派表 |
| `.be2` | `0x439000` - `0xA09000` | `5.8 MB` | 次要 VM bytecode |

`.text` 區段裡幾乎只剩薄薄的跳轉 trampoline，真正的邏輯全部都在 `.be0` 與 `.be2`（共 9.7 MB）裡面執行。

---

## 二、Export 進入點與 `BECL_BE_DATA`

| Export | RVA | Handler 數 | 用途 |
|---|---|---|---|
| `pfnDecryptServerPacket` | `0x97D0` | `46` | AES-128 解密 |
| `pfnReceivedPacket` | `0x9420` | `5`（鏈式） | 封包分派入口 |
| `pfnRun` | `0x8F50` | `14` | 每幀執行主迴圈 |
| `pfnCommand` | `0x9360` | `6` | 命令雜湊分派 |
| `pfnEncryptClientPacket` | `0x96B0` | 約 `40` | 封包加密 |
| `pfnExit` | `0x8B10` | `8` | 關閉清理 |
| `Init` | `0x9A40` | `12` | 初始化 |

`Init` 回傳的介面結構：

```cpp
typedef bool (__cdecl PfnExit)(void removePeer, void* receivedPacket);
typedef void (__cdecl PfnRun)(void removePeer, void* receivedPacket);
typedef void (__cdecl PfnCommand)(const char pstrCommand);
typedef void (__cdecl PfnReceivedPacket)(void pvPacket, int nLength);
typedef void (__cdecl PfnSendPacket)(void pvPacket, int nLength);

typedef struct BECL_BE_DATA {
    PfnExit pfnExit;                               // 0x00
    PfnRun pfnRun;                                 // 0x08
    PfnCommand pfnCommand;                         // 0x10
    PfnReceivedPacket pfnReceivedPacket;           // 0x18
    PfnOnReceiveAuthTicket pfnOnReceiveAuthTicket; // 0x20
    PfnAddPeer pfnAddPeer;                         // 0x28
    PfnRemovePeer pfnRemovePeer;                   // 0x30
    void* pvEncryptionKey;                         // 0x38
    int nEncryptionKeyLength;                      // 0x40
    PfnEncryptClientPacket pfnEncryptClientPacket; // 0x48
    PfnDecryptServerPacket pfnDecryptServerPacket; // 0x50
} BECL_BE_DATA;
```

---

## 三、`pfnReceivedPacket`（RVA `0x9420`）：封包閘道

所有伺服器送進來的封包都會先經過這裡。入口只有一條 `jmp 0x463A` 跳進 VM dispatcher，再依序呼叫 5 個 handler：

1. **`0x07B569`**：堆疊與暫存器初始化（從 `[RSP + 0x10]` 取值，內含巢狀呼叫 `0x1FD8D9`）。
2. **`0x1D1E34`**：暫存器混淆層（大量無效 `R14`/`RSI` 操作，2 個巢狀呼叫）。
3. **`0x1F4359`**：讀取封包指標（`mov rcx, [rsp + rcx + 0x30]`），並展開 9 個巢狀呼叫（含 `0x67CE8` 初步驗證、`0x6A2CF1` header 解析、`0x61EA48` type 擷取等）。
4. **`0x2A8370`**：解參考 `packet_size`（`[rsp + 8]`）並進行 type 比對（3 個巢狀呼叫）。
5. **`0x17D854`**：封包類型分派表查詢（含常數 `0x34D03A1D`，2 個巢狀呼叫）。

模擬執行統計：總指令 `100,001+`、basic blocks `12,711`、`MOVZX` byte pattern `171`、唯一 `.be0` RVA `3,012`、記憶體讀取 `348`、offset `0x00`（type 欄位）存取 `1,933` 次。

---

## 四、封包標頭與類型常數

```cpp
#pragma pack(push, 1)
typedef struct BE_PacketHeader {
    uint8_t  type;      // 0x00 封包類型 (1,933 次存取)
    uint8_t  flags;     // 0x01 控制旗標 (4 次存取)
    uint16_t length;    // 0x02 payload 長度 (8 次存取)
    uint32_t sequence;  // 0x04 序號 (25 次存取)
    uint64_t timestamp; // 0x08 伺服器時戳 (26 次存取)
    uint64_t challenge; // 0x10 challenge 資料 (23 次存取)
    uint64_t reserved;  // 0x18 保留欄位 (15 次存取)
} BE_PacketHeader;
#pragma pack(pop)
```

從 VM 內 `CMP` 次數推導出的封包類型：

| 名稱 | Hex | CMP 次數 | 用途 |
|---|---|---|---|
| `BE_PKT_NULL` | `0x00` | `16` | Padding / 忽略 |
| `BE_PKT_INIT` | `0x01` | `11` | Session 初始化 |
| `BE_PKT_AUTH` | `0x02` | `6` | 驗證票券 |
| `BE_PKT_COMMAND` | `0x06` | `6` | 加密命令 |
| `BE_PKT_STATUS` | `0x23` | `7` | 狀態更新 |
| `BE_PKT_RESPONSE` | `0x40` | `7` | 回覆伺服器查詢 |
| `BE_PKT_CRYPTO` | `0x66` | `7` | 密碼學操作 |
| `BE_PKT_DATA` | `0x90` | `10` | 一般資料傳輸 |
| `BE_PKT_HEARTBEAT` | `0xC8` | `15` | 心跳保活（keep-alive） |

其他高頻比較值：`0x55`（8）、`0x97`（8）、`0xDD`（7）、`0xBF`（6）、`0xCC`（6）、`0xD3`（6）。

---

## 五、`pfnDecryptServerPacket`（RVA `0x97D0`）：標準 AES-128

已驗證實作符合標準 **FIPS-197 AES-128**：
- 正向 / 反向 S-box：各 256 bytes，與 FIPS-197 完全相符。
- Block size：16 bytes。
- Round 數：10（Initial `AddRoundKey(roundKey[10])` -> 9 輪 `InvShiftRows` / `InvSubBytes` / `AddRoundKey` / `InvMixColumns` -> 最終輪不含 `InvMixColumns`）。
- Key schedule：176 bytes（11 x 16）。
- GF 多項式：x^8 + x^4 + x^3 + x + 1（reduction `0x1B`）。

46 個 handler 的類別分布：`VM_ADD/SUB` 16 個（34.8%，`MixColumns`）、`VM_UNKNOWN` 12 個（26.1%，控制流混淆）、`VM_STACK` 7 個（15.2%）、`VM_MOV/LOAD` 4 個（8.7%）、`VM_SHIFT` 3 個（6.5%）、`VM_SBOX_LOOKUP` 2 個（4.3%）、`VM_XOR` 1 個（2.2%，`AddRoundKey`）、`VM_ROTATE` 1 個（2.2%）。每個 block 約呼叫 50 次。

核心密碼學 handler 位置：
- Forward S-box：`0x3053D6`（有效指令 `movzx ecx, di`，其餘為 junk）。
- Inverse S-box：`0x338307`（有效指令 `movzx r10w, r9b`）。
- `AddRoundKey`：`0x066535`。
- `ShiftRows`：`0x07EAE3`。

---

## 六、`pfnRun`（RVA `0x8F50`）：主迴圈與 LCG PRNG

每一幀呼叫一次，共 14 個唯一 handler、19 次呼叫、55 個 basic blocks。

### LCG 偽隨機數產生器（RVA `0x021654`）

參數與 Microsoft Visual C++ `rand()` 完全相同：

```cpp
uint32_t be_rand(uint32_t* seed) {
    *seed = (*seed * 0x343FD + 0x269EC3) & 0xFFFFFFFF;
    return (*seed >> 16) & 0x7FFF;
}
```

- Multiplier：`0x343FD`（214,013）
- Increment：`0x269EC3`（2,531,011）
- Modulus：2^32
- 輸出：15-bit（`0..32767`）

### 60 秒定期驗證與 Stack Canary

- 定期驗證（VM trace `0x628FE0`）：比較 `current_time - last_tick_time` 與 `0xEA60`（60,000 ms），每分鐘執行一次驗證週期。
- Stack canary（RVA `0x002670`）：讀取基準值後與 `rsp` 做 XOR 存入 `[rsp + 0x430]`，並由 `0x01C190` 驗證。

---

## 七、`pfnCommand`（RVA `0x9360`）：雜湊命令分派

簽章：`void pfnCommand(const char* pstrCommand)`，共 6 個唯一 handler、8 次呼叫。

BattlEye 不以明文字串比對命令，而是先算雜湊再與預先存放在 `0xD31DC`（`"a8fbdde9e79e73a3bd76661413169fa9..."`）與 `0xDAAB8`（`"4981ef8b2c15276641c1e9bfe81b1a09"`）的雜湊值比對（函式 `0x23494`）。主要實作位於 `0x2230`，最大命令長度為 `0x7F`（127 bytes）。

---

## 八、`QueryTimeout` 斷線成因與時間軸

斷線代碼：`BATTLEYE_ANTICHEAT_QueryTimeout`（技術訊息：`Query Timeout`）。

運作流程：

1. 伺服器送出 `HEARTBEAT (0xC8)`，內含時戳、序號與 64-bit 隨機 `challenge`。
2. 遊戲收到 UDP 封包後呼叫 `pfnReceivedPacket`，擷取 `challenge` 並排入待回覆佇列。
3. 下一幀（約 16 ms）遊戲呼叫 `pfnRun`，取出待回覆項目、計算 LCG 回應，再透過 `pfnSendPacket` 回傳 `RESPONSE (0x40)`。
4. 相關常數：`QUERY_TIMEOUT_MS = 45,000`、`HEARTBEAT_INTERVAL = 30,000..60,000`、`MAX_RETRY_COUNT = 3`、`PERIODIC_CHECK_MS = 60,000`。

常見四種觸發原因：
1. 遊戲 `Update()` 沒有每幀呼叫 `pfnRun`，導致佇列永遠沒處理。
2. 傳入的 UDP 封包沒有送進 `pfnReceivedPacket`，收不到 heartbeat。
3. `pfnSendPacket` callback 失效或被阻擋，算好回應但送不出去。
4. 客戶端與伺服器的 LCG seed 不同步，回傳值驗證失敗。

---

## 九、完整 Handler RVA 參考表

### `pfnDecryptServerPacket`（46 個）

| RVA | 類型 | 呼叫次數 | 用途 |
|---|---|---|---|
| `0x104C43` | `VM_ADD/SUB` | 2 | `MixColumns` GF(2^8) 乘法 |
| `0x3D4628` | `VM_STACK` | 2 | Context push (`push r14`) |
| `0x0DADAC` | `VM_ADD/SUB` | 2 | 算術運算 |
| `0x0F3B09` | `VM_UNKNOWN` | 2 | 控制流分派 |
| `0x1D6854` | `VM_STACK` | 1 | 初始化 context |
| `0x2924CA` | `VM_ADD/SUB` | 1 | 取負算術 |
| `0x06B326` | `VM_STACK` | 1 | 暫存器保存 (`push r12`) |
| `0x3053D6` | `VM_SBOX_LOOKUP` | 1 | Forward S-box (`SubBytes`) |
| `0x07EAE3` | `VM_SHIFT` | 1 | `ShiftRows` (`shr r11b, 0x2a`) |
| `0x27659F` | `VM_MOV/LOAD` | 1 | 記憶體讀取 |
| `0x2696CA` | `VM_STACK` | 1 | 堆疊清理 + `ret` |
| `0x28207B` | `VM_STACK` | 1 | 堆疊清理 + `ret` |
| `0x24C199` | `VM_ADD/SUB` | 1 | 複合算術 |
| `0x1F7CA4` | `VM_UNKNOWN` | 1 | 條件跳轉 (`jb`) |
| `0x255BAC` | `VM_ADD/SUB` | 1 | 算術與呼叫 |
| `0x071198` | `VM_UNKNOWN` | 1 | 呼叫分派 |
| `0x074971` | `VM_ADD/SUB` | 1 | 算術 + 清理 |
| `0x0FF9D5` | `VM_ADD/SUB` | 1 | 複合算術 |
| `0x15D414` | `VM_ADD/SUB` | 1 | 暫存器搬移 + 呼叫 |
| `0x066535` | `VM_XOR` | 1 | `AddRoundKey` |
| `0x1BF07A` | `VM_ADD/SUB` | 1 | 算術 + `NOT` |
| `0x115CB7` | `VM_STACK` | 1 | 堆疊清理 + `ret` |
| `0x143F67` | `VM_ADD/SUB` | 1 | 算術 + 呼叫 |
| `0x13546B` | `VM_ADD/SUB` | 1 | 條件算術 |
| `0x202A29` | `VM_UNKNOWN` | 1 | 條件跳轉 (`js`) |
| `0x28E00A` | `VM_ADD/SUB` | 1 | 複合算術 |
| `0x067E7C` | `VM_UNKNOWN` | 1 | 條件跳轉 (`jns`) |
| `0x2B19E6` | `VM_ADD/SUB` | 1 | 減法運算 |
| `0x0F998E` | `VM_UNKNOWN` | 1 | 堆疊調整 + `ret` |
| `0x06F69C` | `VM_UNKNOWN` | 1 | 條件跳轉 (`jae`) |
| `0x20960B` | `VM_UNKNOWN` | 1 | 條件跳轉 (`jne`) |
| `0x175EDF` | `VM_ROTATE` | 1 | 位元旋轉 (`rol`) |
| `0x1A183A` | `VM_ADD/SUB` | 1 | Flags 操作 |
| `0x0047C5` | `VM_STACK` | 1 | 暫存器操作 |
| `0x0D0AFE` | `VM_SHIFT` | 1 | 位移運算 (`shl`) |
| `0x338307` | `VM_SBOX_LOOKUP` | 1 | Inverse S-box (`InvSubBytes`) |
| `0x2475DF` | `VM_ADD/SUB` | 1 | 複合條件 |
| `0x12B8A1` | `VM_MOV/LOAD` | 1 | 記憶體讀取 |
| `0x1CD6C6` | `VM_SHIFT` | 1 | 位移運算 |
| `0x1C78EE` | `VM_ADD/SUB` | 1 | 算術 + 呼叫 |
| `0x250C53` | `VM_UNKNOWN` | 1 | `NOT` + `LEA` 混淆 |
| `0x1FE1F6` | `VM_UNKNOWN` | 1 | 條件跳轉 (`jns`) |
| `0x19B981` | `VM_MOV/LOAD` | 1 | 記憶體操作 + 呼叫 |
| `0x2B356F` | `VM_UNKNOWN` | 1 | 條件跳轉 (`jne`) |
| `0x28FBC7` | `VM_UNKNOWN` | 1 | 條件跳轉 (`jns`) |
| `0x270AD9` | `VM_MOV/LOAD` | 1 | 記憶體讀取 + 呼叫 |

### `pfnRun`（14 個）

| RVA | 類型 | 呼叫次數 | 用途 |
|---|---|---|---|
| `0x22E227` | `VM_ADD/SUB` | 3 | 複合算術 (`NOT`, `SHL`, `LEA`) |
| `0x07B798` | `VM_STACK` | 2 | 堆疊設定 (`push`, `pushfq`) |
| `0x0DC0E9` | `VM_SHIFT` | 2 | 位元右移 (`shr r13b, 0x21`) |
| `0x021654` | `VM_ADD/SUB` | 2 | LCG PRNG (`* 0x343FD + 0x269EC3`) |
| `0x2799C9` | `VM_STACK` | 1 | Context 保存 |
| `0x0F8995` | `VM_ADD/SUB` | 1 | 算術初始化 |
| `0x002670` | `VM_XOR` | 1 | Stack canary (`xor rax, rsp`) |
| `0x002380` | `VM_STACK` | 1 | Context 管理 |
| `0x002850` | `VM_SBOX_LOOKUP` | 1 | 驗證檢查 |
| `0x1C901B` | `VM_ADD/SUB` | 1 | 算術運算 |
| `0x01C190` | `VM_COMPARE` | 1 | Security cookie 檢查 |
| `0x01C1B0` | `VM_UNKNOWN` | 1 | 跳轉分派 |
| `0x261835` | `VM_ADD/SUB` | 1 | 算術 + 呼叫 |
| `0x069E2D` | `VM_STACK` | 1 | 暫存器 push 序列 |

### `pfnCommand`（6 個）

| RVA | 類型 | 呼叫次數 | 用途 |
|---|---|---|---|
| `0x023494` | `VM_ADD/SUB` | 3 | 雜湊比對函式 |
| `0x202CE3` | `VM_XOR` | 1 | XOR `0x435B54E3` |
| `0x28850D` | `VM_ADD/SUB` | 1 | 堆疊算術 |
| `0x002150` | `VM_LEA` | 1 | 位址計算 |
| `0x023450` | `VM_UNKNOWN` | 1 | 跳轉主邏輯 (`0x2230`) |
| `0x01C190` | `VM_COMPARE` | 1 | Security cookie 驗證 |
