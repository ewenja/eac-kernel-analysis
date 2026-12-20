# EAC 分級說法交叉驗證：為什麼「裝了不等於開了」

這篇整理常見的「免費版 EAC vs 完整版 EAC」討論，把每一條說法直接拿去對照本資料夾裡的靜態與執行時證據，並標註判定結果：**一致**、**不符**、或**未證實**。

目的很單純：對初學者來說，最常踩的坑是把某一款遊戲上觀察到的現象，當成所有 EAC build 的通則。

---

## 常見說法對照表

| 常見說法 | 本資料夾手上的證據 | 判定 |
|---|---|---|
| 免費版 EAC 完全不載入 kernel driver，全部跑在 user-mode，所以 test-signing 才過得去 | 本資料夾分析的樣本與 EOS 執行時追蹤對象都是 kernel driver（`EasyAntiCheat_EOS.sys` 為 Ring-0 元件） | 不符 |
| 免費版一樣有 kernel driver，但不同遊戲的設定與強度不同 | 與「EAC 會依遊戲、版本、風險等級調整 build 與啟用功能」的觀察方向一致；但特定遊戲對應哪一級別沒有公開證據 | 方向一致，細節未證實 |
| 完整版會用 `ObRegisterCallbacks` 剝奪 handle 權限 | EOS 執行時追蹤記錄了 Object pre（`0xEA9B9`）與 Object post（`0xEBD81`）callback，穩態期間共觀察到 2,116 次 object handle 事件 | 一致 |
| 完整版會註冊 NMI callback | 既有觀察中有 APIC 效能中斷屏蔽（LVT PMI）與 PMU 取樣，另一份 `h1.sys` 樣本有 DPC/NMI 相關 API（`KeSignalCallDpcSynchronize`、`KeSignalCallDpcDone`），但 EOS 主追蹤 run 未見到 `KeRegisterNmiCallback` 呼叫紀錄 | 依樣本而異，部分未證實 |
| 完整版會做 stack walking | EOS 主追蹤 run（C317）裡 `RtlVirtualUnwind`、`RtlWalkFrameChain`、`RtlCaptureStackBackTrace`、`RtlLookupFunctionEntry`、`RtlCaptureContext` 的呼叫紀錄為 0（僅有 KEVLAR 例外分派器的 5 筆 unwind 紀錄）；但在另一份反虛擬化樣本 `h1.sys` 中有直接觀察到 `RtlLookupFunctionEntry`（`0x4b52c6`） | 依樣本而異，不能一概而論 |
| 完整版會做 PFN walking | EOS 執行時環境的 256 KiB persistent-thread-state 裡，預設 PFN database 位址為 0（受限於模擬環境），只有 physical-copy 與 MMIO 計數 | 未證實 |
| test-signing 能過，代表 kernel 層沒在檢查 CI policy | EOS 在執行時確實有 3 次 Code Integrity 查詢，並且在初始化與卸載時各寫入一次 `HKLM\...\Control\CI\DebugFlags = 0x10`。雖然這不等於「阻止 test-signing」，但足以說明 CI 狀態是它會存取的介面 | 不符（對 EOS build 不成立） |
| 有些遊戲只是把 EAC 關掉或沒接好，但還留著標誌 | 實務上有老遊戲或小遊戲雖然安裝檔裡留著 EAC 檔案，實際啟動時並未啟用驅動服務；這也是 test-signing 測試最常見的誤判來源 | 一致（方法論重點） |

---

## 「裝了不等於開了」：怎麼避免誤判

很多初學者的推理流程是：

1. 我開了 Windows 的 test-signing 模式。
2. 某款標示使用 EAC 的遊戲還是能啟動。
3. 所以結論：免費版 EAC 不檢查核心層。

這個結論跳過了最關鍵的一步：**先確認 EAC driver 當時真的有載入、真的在跑。**

要確認這件事，方法很直接：

1. 啟動遊戲後，打開 Process Hacker / System Informer 或執行 `sc query EasyAntiCheat_EOS` / `fltmc`。
2. 確認 `EasyAntiCheat_EOS` 或 `EasyAntiCheat` 服務狀態是否為 `RUNNING`，並檢查核心模組列表裡是否真的有 `EasyAntiCheat_EOS.sys` 或 `EasyAntiCheat.sys`。
3. 如果某款遊戲沒啟動該服務，在它身上測出來的結果只能代表「沒啟用時會發生什麼」，不能用來推論 EAC 本身的偵測能力。

---

## 判斷分析文章可信度的三個檢查點

閱讀反作弊相關的討論或報告時，可以用三個問題快速篩掉猜測：

1. **有沒有具體資料？** 例如 SHA-256、RVA、IOCTL 常數、API 名稱、反組譯片段或追蹤事件數。沒有這些，大多只是推論。
2. **有沒有交代測試條件？** 遊戲名稱、build 日期、是真機還是模擬環境、靜態還是動態。模擬環境會受限於模型本身（例如沒有實作某個 Windows callback，不代表 driver 真的不會用它）。
3. **跨樣本是不是一致？** 本資料夾就同時存在「無 import table 的早期樣本」、「極小 import table 的 2026-03 EOS 樣本」、「`h1.sys` 反虛擬化樣本」與「模擬環境下的 Fortnite `eos.sys`」。不同 build 之間本來就有差異，把單一樣本的結論寫成鐵律很容易出錯。

---

## 延伸閱讀

- [EOS driver 執行時硬體身分、遙測與 CPU 探針](eos_driver_analysis_zh_tw.md)
- [h1.sys 硬體身分與手動映射偵測](hwid_and_manual_map_h1_zh_tw.md)
- [EAC TPM 驗證機制](eac_tpm_usage_zh_tw.md)
