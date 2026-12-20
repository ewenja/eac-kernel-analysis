# Echo Detections（非 EAC，補充參考）

這個資料夾收錄的是 **Echo Tool**（`echo-tool.exe v7.6.8`，規則版本 `538e7c2d`）的偵測規則與分析文件。

它**不是 EAC**，但對初學者很有參考價值：EAC 屬於遊戲執行期間常駐的核心反作弊，而 Echo 屬於使用者端的螢幕共享／鑑識掃描工具（常見於 Minecraft 等社群伺服器檢查）。把兩者放在一起看，可以快速理解「核心層持續監控」跟「事後／即時規則特徵掃描」在做法上有什麼不同。

---

## 新手先看懂：Echo 的 4 層偵測架構

| 層級 | 名稱 | 內容數量 | 文件 |
|---|---|---|---|
| Layer 1 | 簽章規則包（`/tool/detection/rules`） | 1,089 條（`process_string` 523、`web` 370、`yara_hit` 86、Go 編譯內建 80、`window` 28、`browser_profile` 2；通用 819 / Minecraft 270） | [docs/01-signed-echo-rules.md](docs/01-signed-echo-rules.md)、[完整 1,089 條索引](docs/01-signed-echo-rules-index.md) |
| Layer 1b | 編譯後 YARA-X 規則集（`y[]`） | 83 個 blob（附還原字串） | [docs/05-yarax-compiled.md](docs/05-yarax-compiled.md) |
| Layer 2 | Echo 內建偵測集（`/tool/detection/echo`） | 204 項記憶體字串檢查、55 條內建 YARA 規則、134 組 `gameStrings`（969 個雜湊）、281 筆 `dpsStrings`（611 個字串）、7 個 VPN host、7 個 shell 模式、3 筆黑名單 | [docs/02-echo-detection-set.md](docs/02-echo-detection-set.md) |
| Layer 3 | 自訂 JS 偵測（`/tool/detection/custom`） | 9 個反混淆後的 JS 偵測腳本 | [docs/03-custom-js-detections.md](docs/03-custom-js-detections.md) |
| Layer 3b | 自訂 `rules.yara` | 17 條規則（16 條啟用、1 條註解掉：`Imgui`） | [docs/04-custom-yara.md](docs/04-custom-yara.md) |
| Layer 4 | `EYR1` 傳遞機制與本機啟發式 | 1 個 envelope（202 B）、本機測試環境 12,468 筆啟發式項目 | [docs/06-custom-yara-delivery-and-heuristics.md](docs/06-custom-yara-delivery-and-heuristics.md) |

產製方法與驗證紀錄見 [docs/07-how-produced.md](docs/07-how-produced.md)。

---

## 收錄的可讀規則檔案

為了避免 repo 變得過大，這裡保留所有 Markdown 分析文件與人類可讀的規則原始碼，略過原始封包與大型二進位 `.yarx` blob：

- `docs/`：完整 7 篇說明文件與 1,089 條規則索引。
- `layers/02_echo_detection_set/yara_builtin/`：55 條內建 YARA 規則原始碼。
- `layers/03_custom_js_detections/`：9 個反混淆並重新命名的 JS 偵測腳本。
- `layers/04_custom_yara/`：自訂 `rules.yara` 與拆分的 17 條 `.yar` 規則。

---

## 跟 EAC 的差異（給初學者）

1. **運作時機不同**：EAC 跟著遊戲常駐在 Ring-0 核心層；Echo 多半是在懷疑有人作弊時由人手動執行掃描。
2. **規則透明度不同**：EAC 把大量檢查藏在 VM 區段與加密分派表裡；Echo 的規則大多以簽章 JSON、YARA、JS 腳本從後端下發。
3. **學習價值**：看完 Echo 的 `process_string`、`dpsStrings`、`window` 和 YARA 規則，可以很直觀地理解反作弊／掃描器「具體會找什麼字串、紀錄與特徵」。
