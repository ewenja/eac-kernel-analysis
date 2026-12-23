# EA Javelin Anti-Cheat：研究整理

> **免責聲明：** 這個資料夾只做安全研究與教育用途。技術內容依公開資料交叉整理。
> **這裡沒有作弊程式，也沒有任何繞過手法。** 商標歸各自所有者。

---

## 這裡在講什麼

**EA Javelin**（內部叫 EAAC）是 EA 自家的反作弊。它最有特色的地方是
**Griffin**，一套把原生程式碼轉成虛擬機器 bytecode 的虛擬化器。

這個資料夾把兩件事整理成可以獨立閱讀的報告：

- 一篇**技術分析與反虛擬化**研究（2026-09-21）
- 一則**Apex 要換成 Javelin** 的官方消息（2026-09-25）

再加上兩者都依賴的**前置研究**，以及一份和 EAC 的對照。

---

## 文件索引

| 檔案 | 內容 |
|---|---|
| [`README.md`](README.md) | 本頁：導覽、來源、閱讀順序 |
| [`javelin_analysis_zh_tw.md`](javelin_analysis_zh_tw.md) | **主文**：載入鏈、UD2 與 XOR 字串、Secure Boot 的兩次檢查、E111 錯誤表、`packer30` 19 helpers + MBA、ARM64EC/CHPEv2、已驗證偵測項目與樣本雜湊 |
| [`griffin_devirt_deep_dive_zh_tw.md`](griffin_devirt_deep_dive_zh_tw.md) | **深入篇**：`eadriver.sys` Griffin VM、Dispatcher A/B 數學還原、4 個 CR3 技巧、未檢查 API Resolver、使用者模式雙映射與 Intel PT、5 階段反虛擬化編譯器管線 |
| [`apex_migration_zh_tw.md`](apex_migration_zh_tw.md) | Apex 換用 Javelin：官方說法與我們的判讀分開寫，附「上線後可以看什麼」 |
| [`eac_vs_javelin_zh_tw.md`](eac_vs_javelin_zh_tw.md) | **跨產品對照**：EAC 與 Javelin 的保護模型、成本、可重現性放在同一張表比 |
| [`CHANGELOG.md`](CHANGELOG.md) | 本資料夾的更新紀錄 |

---

## 建議這樣讀

1. **先看** [`javelin_analysis_zh_tw.md`](javelin_analysis_zh_tw.md)，快速掌握完整啟動鏈、`packer30`、`E111` 錯誤表與 ARM64EC 混合機制。
2. **再看** [`griffin_devirt_deep_dive_zh_tw.md`](griffin_devirt_deep_dive_zh_tw.md)，深入看 Griffin VM 的 Dispatcher A/B、CR3 偵測、API Resolver 與反虛擬化編譯器管線。
3. **接著看** [`eac_vs_javelin_zh_tw.md`](eac_vs_javelin_zh_tw.md)，把 EAC 與 Javelin 放在一起比。
4. **最後看** [`apex_migration_zh_tw.md`](apex_migration_zh_tw.md)。2026-09-29 之後，Apex 成為主要的 Javelin 部署之一。

---

## 來源

| 主題 | 時間 | 性質 |
|---|---|---|
| EA Javelin 靜態分析與反虛擬化 | 2026-09-21 | 技術研究 |
| Apex 遷移至 EA Javelin | 2026-09-25 | 消息整理 |
| 前期載入器與字串研究 | 2025-09 起 | 前置研究 |

---

## 跟 repo 裡另一個資料夾的關係

同一個 repo 裡還有 **`eac-kernel-analysis`**（研究 EAC / EOS）。
兩套是不同產品，**位址和常數不能互套**，能共用的只有方法論與提問方式。
詳細差異寫在 [`eac_vs_javelin_zh_tw.md`](eac_vs_javelin_zh_tw.md)。

> 本資料夾刻意**不連結資料夾外**，這樣可以單獨發布；上面提到的另一個資料夾請自己前往。

---

## 讀之前先記住三件事

1. **這是一個 build 的快照。** Javelin 每個 patch 都出新 build，位址會漂移，整體形狀相近。
2. **反虛擬化還沒全部完工。** 「已反虛擬化」不等於所有邏輯都已還原。
3. **引用時以位址與 SHA-256 雜湊為準。**

---

## 導航

- 主文：[javelin_analysis_zh_tw.md](javelin_analysis_zh_tw.md)
- 跨產品對照：[eac_vs_javelin_zh_tw.md](eac_vs_javelin_zh_tw.md)
- 更新紀錄：[CHANGELOG.md](CHANGELOG.md)
