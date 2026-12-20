# EAC 怎麼使用 TPM 做機器識別與驗證

這篇整理在執行 **Rust** 時，從核心層攔截到的 `EasyAntiCheat_EOS.sys` 對 TPM 的實際呼叫紀錄。

如果你是第一次接觸 TPM，先記住一個簡單的觀念：**TPM（Trusted Platform Module）是主機板或 CPU 裡面一顆獨立的安全晶片**。磁碟序號、MAC 位址、主機板序號都可以靠改系統回傳值或驅動 hook 去偽裝，但 TPM 裡面存的公鑰和永久 handle 跟晶片綁在一起，一般軟體層很難偽造得天衣無縫。

---

## 攔截到的完整 TPM 呼叫紀錄

以下紀錄是在遊戲執行期間對 `EasyAntiCheat_EOS.sys` 發送給 TPM 驅動的 IOCTL 抓包結果（`pid=23672`）：

```text
[0000000b7311c95b] pid=23672 EasyAntiCheat_EOS.sys  tpm  IN  ioctl=0x0022c01c in_len=0x0 out_len=0x10 first=[]
[0000000b7311f078] pid=23672 EasyAntiCheat_EOS.sys  tpm  IN  ioctl=0x0022c01c in_len=0x0 out_len=0x10 first=[]
[0000000b7311f078] pid=23672 EasyAntiCheat_EOS.sys  tpm  IN  ioctl=0x0022c00c (TPM_TBS_SUBMIT_COMMAND) in_len=0xe out_len=0x1000 first=[02 01 00 00 00 0e 00 00 01 73 81 00 00 01] tpm{prio=200 tag=0x8001 size=14 cc=0x00000173(TPM2_ReadPublic) handle=0x81000001}
[0000000b7311f078] pid=23672 EasyAntiCheat_EOS.sys  tpm  IN  ioctl=0x0022c00c (TPM_TBS_SUBMIT_COMMAND) in_len=0xe out_len=0x1000 first=[02 01 00 00 00 0e 00 00 01 73 81 0e ac 00] tpm{prio=200 tag=0x8001 size=14 cc=0x00000173(TPM2_ReadPublic) handle=0x810eac00}
[0000000b7311f078] pid=23672 EasyAntiCheat_EOS.sys  tpm  IN  ioctl=0x0022c00c (TPM_TBS_SUBMIT_COMMAND) in_len=0xe out_len=0x1000 first=[02 01 00 00 00 0e 00 00 01 73 81 0e ac 00] tpm{prio=200 tag=0x8001 size=14 cc=0x00000173(TPM2_ReadPublic) handle=0x810eac00}
[0000000b7311f078] pid=23672 EasyAntiCheat_EOS.sys  tpm  IN  ioctl=0x0022c00c (TPM_TBS_SUBMIT_COMMAND) in_len=0x16 out_len=0x1000 first=[02 01 00 00 00 16 00 00 01 7a 00 00 00 01 81 0e ac 00 00 00 00 01] tpm{prio=200 tag=0x8001 size=22 cc=0x0000017a(TPM2_GetCapability) cap=0x00000001(TPM_CAP_HANDLES) prop=0x810eac00 count=1}
```

---

## 新手先看懂：`IOCTL 0x0022C00C` 的封包格式

Windows 的程式不會直接對 TPM 硬體說話，而是透過 `tbs.sys`（TPM Base Services）和 `tpm.sys` 把命令轉送進去。

每一筆 `0x0022C00C`（`TPM_TBS_SUBMIT_COMMAND`）送進來的開頭位元組長這樣：

```text
02 01 00 00 00 <SIZE_BE> 00 00 01 <CC_LO>
```

這裡有一個很容易搞混的細節：

- 你在 IOCTL 緩衝區看到的第一個位元組是 `0x02`，不是標準 TPM 2.0 封包的 `0x80`（`TPM_ST_NO_SESSIONS`）。
- 原因是 Windows 在 `tbs.sys` 這一層會先把**優先權等級（priority class）**塞進 byte 0。
- 等封包進到 `tpm.sys`、準備真的送往 TPM 晶片之前，`tpm.sys` 才會把 byte 0 改寫回 `0x80`。
- EAC 在這裡用的是 priority class `2`（`NORMAL`，對應紀錄裡的 `prio=200`）。

所以如果你寫解析工具，直接把第一個位元組當成 TPM tag 去解，就會誤判。真正送到硬體上的永遠是 `80 01 ...`。

---

## 逐步驟拆解 EAC 做了哪 5 個動作

### 步驟 1：`IOCTL 0x0022C01C`（`Tbsi_GetDeviceInfo`），呼叫兩次

- `in_len = 0`
- `out_len = 0x10`
- 回傳一個 16 bytes 的 `TPM_DEVICE_INFO` 結構。
- EAC 在啟動時連續呼叫兩次，用來快速確認系統上有沒有 TPM、以及基本裝置狀態。

### 步驟 2：`TPM2_ReadPublic(0x81000001)` 讀取 SRK

- 命令碼：`0x00000173`（`TPM2_ReadPublic`），tag `0x8001`，長度 `14` bytes。
- `0x81000001` 是 **SRK（Storage Root Key）**，由 Microsoft 在初始化 TPM 時預先寫入。
- 它的公鑰 modulus 對每顆晶片都是唯一的，適合拿來當硬體身分指紋。

### 步驟 3 與 步驟 4：`TPM2_ReadPublic(0x810EAC00)` 連續讀兩次

- 注意這個 handle 的數值是 `0x810EAC00`（裡面直接嵌了 `EAC` 三個字母）。
- EAC 在第一次啟動安裝時，會用 `TPM2_CreatePrimary` 加上 `TPM2_EvictControl` 建立這個永久 handle（persistent handle）。
- 之後每次執行，EAC 會**背靠背連續讀它兩次**做一致性檢查。如果某個攔截器或 hook 每次回傳的資料不一致（例如隨機產生假公鑰），當場就會被抓包。

### 步驟 5：`TPM2_GetCapability(TPM_CAP_HANDLES, 0x810EAC00, 1)` 存在性檢查

- 命令碼：`0x0000017a`（`TPM2_GetCapability`），tag `0x8001`，長度 `22` bytes。
- 參數：`cap = 0x00000001`（`TPM_CAP_HANDLES`），`prop = 0x810EAC00`，`count = 1`。
- 這一步**完全繞過 `ReadPublic`**，直接問 TPM「`0x810EAC00` 這個 handle 到底存不存在」。
- 只攔截 `TPM2_ReadPublic` 而忘記處理 `TPM2_GetCapability` 的偽裝方式，在這一步就會露餡。

---

## 整條驗證流程總覽

1. `Tbsi_GetDeviceInfo`（`0x0022C01C`），連續兩次。
2. `TPM2_ReadPublic(0x81000001)`，讀取 SRK。
3. `TPM2_ReadPublic(0x810EAC00)`，第一次讀取 EAC 永久 handle。
4. `TPM2_ReadPublic(0x810EAC00)`，第二次讀取，檢查前後是否一致。
5. `TPM2_GetCapability(TPM_CAP_HANDLES, 0x810EAC00, 1)`，確認該 handle 確實存在。

三類檢查（SRK 內容、兩次 `ReadPublic` 一致性、`GetCapability` 存在性）必須全部吻合，任何一項對不上都會產生異常。
