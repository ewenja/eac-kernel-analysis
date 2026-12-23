# 更新紀錄（ea-javelin-anticheat）

> 這個資料夾是對外發布的單位（與 `eac-kernel-analysis`、`battleye-analysis` 並列、互不依賴），
> 所以更新紀錄放在這裡。

---

## 2026-12-24

### 新增與重寫

- 大幅補齊 [javelin_analysis_zh_tw.md](javelin_analysis_zh_tw.md)：完整補入 `packer30` 無分支 MBA 公式與 19 個 helper 呼叫鏈、Helper 7（`0x1BFEF0`）CPU/AVX-512 探針細節、ARM64EC Unicorn 重播鏈、已驗證偵測項目總表與樣本 SHA-256 清單。
- 新增 [griffin_devirt_deep_dive_zh_tw.md](griffin_devirt_deep_dive_zh_tw.md)：完整展開 `eadriver.sys` ETW 時序與 `.grfn` 結構、Dispatcher A (`C * K`) 與 Dispatcher B 數學還原、4 個 CR3 偵測常式、未檢查 API Resolver（`0x3CFA00` 與 36 個已辨識 API）、使用者模式雙映射與 Intel PT 追蹤（2,286 blocks）、以及 5 階段 `lift -> simplify -> emit` 反虛擬化編譯器與 AFL-Driller 風格 fuzzing 數據。
- 徹底移除外部論壇網址、作者名稱、`SOURCES.md` 斷連與 AI 套話。

---

## 2026-09-25

### 新增

- 建立本資料夾，主題為 **EA Javelin（EAAC）** 反作弊，收錄兩份公開技術報告的整理與逐字封存。
- 新增 [README.md](README.md)：資料夾導覽、來源、閱讀順序與閱讀前需知。
- 新增 [javelin_analysis_zh_tw.md](javelin_analysis_zh_tw.md)：EA Javelin 反虛擬化分析的中文導讀。涵蓋前置研究、完整安裝鏈、分析管線（IDA + ghidrasql + Qiling + lift/simplify/emit），以及主要發現：
  - 進入點魔術參數 `0x25665CD7`、UD2 例外陷阱（RVA `0xB030` → handler `0x2040` → mapper `0x2390`）
  - 單一位元組滾動 XOR 的字串加密與可暴力還原的字串清單
  - `EAAntiCheat.cfg` 與 `stub.dll`（gRPC 1.51.1 / Protobuf 3.x / xDS；`.grfn20` 條目與標記）
  - Qiling 模擬流程與卡住的位置（`LdrGetProcedureAddress` 的 16-byte hash）
  - **Secure Boot 的雙重檢查**（`NtQuerySystemInformationEx` classes `0x91`/`0x92`/`0x162` ＋ 直接讀 `KUSER_SHARED_DATA` 的 `DbgSecureBootEnabled` 位元）與 **E111 錯誤表**（RVA `0x6B98`，含 `E111000D`／`E111000F` 沒有靜態產生者這件事）
  - packer30 的**無分支 MBA** E111 產生器（dispatcher RVA `0x373D1C`、19 個 helper、payload RVA `0xC727C8`）
  - ARM64 / CHPEv2 混合體：同一份位元組在 x64 解成 UD2、在 ARM64 解成 UDF
  - 核心驅動（minifilter altitude `363250`、PDB 路徑、VMCALL/VMMCALL 數量、resolver）
  - 使用者模式 Griffin 的**解密映射擷取**（兩份 20 MB 映射、熵 8.0 vs 3.25、指紋計數 2,503／4／449）與 `.grfn20` 的 per-slot 描述子圖
  - 反分析片段（RDTSCP 時序、CPUID、特權埠 I/O 探測）
- 新增 [apex_migration_zh_tw.md](apex_migration_zh_tw.md)：#773650《Apex will switch to EA Javelin Anticheat》的消息整理。**官方說法與本 repo 判讀分欄呈現**，並說明「Secure Boot 不要求 ≠ 不檢查」，附上線後可觀察的清單。
- 新增 [eac_vs_javelin_zh_tw.md](eac_vs_javelin_zh_tw.md)：**跨產品對照**：把 EAC / EOS 與 EA Javelin（EAAC）放在同一張表比，包含保護哲學（「一直檢查你」vs「讓你看不懂」）、成本結構、研究者入手點、可重現性，以及**兩邊不能互套**的地方，最後列出仍未解的問題。同一份內容也存在於並列的 `eac-kernel-analysis` 資料夾，兩邊都保持可單獨發布。
### 修改

- 清理外部貼文作者名稱、網址與未發布快照參照，只保留技術整理與判讀。

### 備註

- **語氣整理：** 主文、Apex 篇與本 README 維持精簡直接的繁體中文說明，保留所有位址、常數與結構細節。
- **不收錄的來源：** #702353《bypassing EA Javelin Anticheat》只有提問、沒有內容，故未收錄。
- **可追溯性：** 主文中的每個位址／數值都用本機快照核對過；`0x25665CD7`、RVA `0xB030`、E111 表 RVA `0x6B98`、altitude `363250`、計數 `2,503`／`5,114`／`449` 等皆已逐項驗證。
- **資料夾獨立性：** 本資料夾內所有 Markdown 連結都指向資料夾內部，不含任何指向資料夾外的相對連結；可整包單獨發布。
