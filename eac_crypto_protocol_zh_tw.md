# EAC 密碼學協定與 IOCTL 通訊分析

這篇整理 `EasyAntiCheat_EOS.sys`（驅動名稱 `\Driver\EasyAntiCheat_EOSSys`）的密碼學實作與 IOCTL 流量分析結果，涵蓋 **AES-256-CBC**、**ECDSA-P256**、字串混淆還原、44-byte challenge-response 權杖，以及實際傳輸明文系統資訊的 816-byte（`0x330`）資料通道。

> **分析範圍與限制：** AES-256-CBC 邏輯主要是靜態分析所得，尚未在動態流量中直接解密確認；此外 EAC 會隨更新週期輪換金鑰，以下位址、seed 與金鑰僅對應受分析的 build，不同版本會變動。

---

## 一、初期攔截到的 IOCTL 流量

透過核心層 hook `\Driver\EasyAntiCheat_EOSSys` 的 `IRP_MJ_DEVICE_CONTROL`，記錄 IOCTL 代碼與緩衝區內容（以背景執行緒非同步寫檔避免在高 IRQL 阻塞），觀察到四類高頻 IOCTL：

| IOCTL | 封包特徵 | 說明 |
|---|---|---|
| `0x0022E023` | 44 bytes，雙向、固定長度 | 起初誤以為是加密遊戲狀態或掃描結果；實際上是 **challenge-response 驗證權杖** |
| `0x0022E017` | 816 bytes（`0x330`），週期性 | 實際的系統資訊與憑證資料通道（輸出為明文結構化資料） |
| `0x00226013` | 較小型查詢 | 一般查詢操作 |
| `0x0022E043` | 40 bytes | 記憶體相關操作 |

---

## 二、靜態追蹤到的密碼學架構

從 IOCTL handler 往下追到 `sub_14007224C`，處理流程分成兩個階段：

1. **訊息反序列化與結構驗證**。
2. **簽章驗證**（`sub_140070ED8`）：呼叫 Windows BCrypt API，傳入訊息緩衝區、長度與簽章，進行雜湊運算與 ECDSA 驗證。

### 2.1 字串與參數去混淆（PRNG-based XOR）

所有演算法名稱、模式與金鑰材料都用自訂 PRNG XOR 加密，每段字串使用不同的演算法變體與 seed：

| 目標資料 | 位址 | 長度 | 加密方式 / Seed | 解密結果 |
|---|---|---|---|---|
| 雜湊演算法名稱 | `0x1401A9160` | 8 bytes | xorshift 變體，seed `-1125228787` | `"SHA256"`（UTF-16LE） |
| 簽章演算法名稱 | `0x1401A9120` | 16 bytes | LCG，seed `-1721366523` + byteswap | `"ECDSA_P256"` |
| ECDSA 公鑰 | `0x1401A9170` | 72 bytes | xorshift 變體，seed `-551316663` | `BCRYPT_ECDSA_PUBLIC_BLOB`（magic `0x45435331` `"ECS1"`，key size 32 bytes，含 P-256 曲線的 X/Y 座標） |
| 對稱加密演算法名稱 | `0x1401A90F8` | 8 bytes | LCG，seed `1611801797`，公式 `(-1189061 - 24595 * seed)` | `"AES"` |
| AES-256 金鑰 | `0x1401A90B8` | 32 bytes | xorshift 變體，seed `-1479485563`（unsigned `0xA7F4CE05`） | `6a2e87818307d0021f34eaa7e3d61a48759862e85871e95d783c54180c1da3fb` |
| 加密模式 | `0x1401A9098` | 32 bytes | xorshift 變體 | `"ChainingModeCBC"` |
| 其他 BCrypt 屬性 | `0x1401A9038` / `0x1401A9058` | - | 同類 XOR 混淆 | IV 參數名稱與其他 BCrypt 設定 |

對稱解密邏輯位於 `sub_1400715C8`，使用標準 BCrypt **AES-256-CBC**。

### 2.2 Usermode -> Kernel 的雙層保護設計

這套協定主要用於 **user-mode 到 kernel** 方向（驗證來自使用者模式的命令沒有被 hook 或偽造）：

- **加密層（機密性）**：AES-256-CBC，內建 256-bit 金鑰，每則訊息帶 IV。
- **驗證層（真實性）**：ECDSA-P256，核心端保存公鑰，使用者端持有私鑰；簽章前先計算 SHA-256。

訊息處理順序：
1. Usermode 以 AES-256-CBC 加密訊息。
2. 計算密文的 SHA-256 雜湊。
3. 以 ECDSA 私鑰簽署雜湊值，連同訊息透過 IOCTL 送出。
4. 核心驅動用公鑰驗證簽章。
5. 驗章通過後才執行 AES-256-CBC 解密並處理明文命令。

> **私鑰風險：** 如果 ECDSA 私鑰放在 user-mode 端，理論上可以被擷取出來自行簽章。難度在於外層混淆與反竄改，而不是密碼學模型本身無法突破。

> **雜湊演算法動態切換：** 驅動內有一個分派函式（可命名為 `EAC::SelectHashAlgorithm`），允許伺服器在單一 session 中動態切換雜湊演算法，範圍涵蓋 MD4、MD5 到完整的 SHA-2 系列。若分析或模擬環境只寫死單一演算法，伺服器一輪換 ID 就會立刻被察覺。

另外要注意，**kernel -> usermode** 回傳驅動列舉資訊的路徑走的是另一套機制，並非全部共用上述雙層協定。

---

## 三、為什麼解不開 `0x0022E023`（44 bytes）

嘗試以解出的 AES-256 金鑰與各種常見 IV 推導方式（全零 IV、前 16 bytes、由 IOCTL 代碼推導、金鑰前 16 bytes）去解密 `0x0022E023` 時，輸出結果熵值仍接近隨機。

兩個關鍵線索揭開真相：

1. **長度不對**：AES-CBC 的區塊大小是 16 bytes，44 bytes 不是 16 的倍數（2 個完整區塊加 12 bytes，padding 後應為 48 bytes）。雖然傳輸層理論上可以另外包裝標頭，但這已強烈暗示它不是純 AES-CBC 密文。
2. **相同輸入回傳不同輸出**：驅動每次就算收到相同輸入，回應的 44 bytes 也不一樣。這是 **challenge-response 驗證權杖** 的典型行為，用來確認 user-mode 沒有被 hook 或竄改；前述 ECDSA 驗證真正保護的就是這類權杖。

---

## 四、`0x0022E017`（816 bytes / `0x330`）：明文資料通道

重新擷取 `0x0022E017` 的完整 816-byte 輸出緩衝區後，發現內容**完全沒有加密**，而是結構化的明文系統資訊。

### 4.1 緩衝區內容與欄位特徵

解碼緩衝區裡的 Unicode 字串後，可看到：
- `"NVIDIA Corporation"`
- `"DigiCert Trusted Root G4"`
- `"Microsoft Root Certificate Authority 2010"`
- `"Microsoft Windows"`

結構中包含多處計數欄位、廠商名稱與憑證主體 Unicode 字串、**20-byte SHA-1 雜湊**，以及包含年／月／日／時／分／秒的時間戳結構。這顯示前面逆向到的 AES-256-CBC 實作可能是保留給其他未觸發的封包類型（例如回報封包）使用。

### 4.2 20-byte 憑證指紋（SHA-1 Thumbprint）驗證

將 20-byte 欄位拿去跟本機憑證庫與執行中驅動簽章比對後，確認它們是 **SHA-1 憑證指紋**：

| SHA-1 Thumbprint | 對應憑證 |
|---|---|
| `DDFB16CD4931C973A2037D3FC83A4D7D775D05E4` | `DigiCert Trusted Root G4`（含正確效期） |
| `3B77DB29AC72AA6B5880ECB2ED5EC1EC6601D847` | 系統上所有 Microsoft 簽章驅動共同對應的憑證指紋 |

EAC 並不是隨機抓取幾筆憑證，而是系統性地走訪載入的驅動程式與憑證資訊，連同 GPU 廠商等資料組裝成系統指紋，隨每次 heartbeat 回傳伺服器。

### 4.3 潛在暴露面

由於 `0x0022E017` 的輸出緩衝區回到 user-mode 時為明文，理論上在 user-mode hook `DeviceIoControl` 就能看到甚至修改內容。推測 EAC 在這裡依賴的是 user-mode 元件本身的混淆與反竄改保護，或是另有尚未追蹤到的二次完整性驗證。
