# BattlEye (BE) 分析筆記

這個資料夾整理 **BattlEye** 的核心驅動（`BEDaisy.sys`）與使用者模式元件（`BEClient_x64.dll`）的靜態分析與反虛擬化結果。

雖然這個 repo 以 EAC 為主，但把 BattlEye 放進來一起看對初學者很有幫助：兩者都是常見的核心層反作弊，設計重點卻不太一樣。讀完這一區，你可以更清楚理解不同反作弊各自怎麼抓手動映射、hook、異常封包與逾時斷線。

僅供安全研究與教育用途。不包含作弊程式或繞過手法。

---

## 文件索引

| 檔案 | 涵蓋內容 |
|---|---|
| [bedaisy_reports_zh_tw.md](bedaisy_reports_zh_tw.md) | 核心驅動 `BEDaisy.sys`（約 40 MB CodeDefender build）：回報輸出格式、`0x00` 至 `0x21` 完整偵測項目與重構 C 結構／虛擬碼、EFT 新版補充的 `0x22` 至 `0x25` 檢查 |
| [beclient_devirt_zh_tw.md](beclient_devirt_zh_tw.md) | 使用者模式 `BEClient_x64.dll`（v1.249）：9.7 MB VM 區段結構、export 與 `BECL_BE_DATA`、`pfnReceivedPacket` 5-handler 鏈、封包結構、AES-128 解密、`pfnRun` LCG PRNG、`pfnCommand` 雜湊分派、`QueryTimeout` 斷線成因與 handler RVA 表 |

---

## 新手先看懂：BattlEye 的三層分工

```text
+----------------------------------------------------+
|               遊戲伺服器 / BE 後端                  |
|  - 定期送出 Heartbeat (0xC8) 與 challenge           |
|  - 下發加密命令與動態檢查參數                       |
|  - 接收加密後的偵測回報並判定違規                   |
+------------------------+---------------------------+
                         | UDP / 加密封包
+------------------------v---------------------------+
|     使用者模式：BEClient_x64.dll + BEService.exe    |
|  - BEClient 負責收發封包、AES-128 加解密、LCG 回應  |
|  - BEService 透過 IRP 讀取 \Device\BattlEye         |
|    將核心層排隊的偵測回報加密後上傳                 |
+------------------------+---------------------------+
                         | \Device\BattlEye (IRP Read)
+------------------------v---------------------------+
|            核心層：BEDaisy.sys (Ring-0)             |
|  - 檢查自身與其他驅動的 MajorFunction / IAT         |
|  - 掃描 PID 4 系統執行緒與 Special Kernel APC 堆疊  |
|  - 磁碟 vs 記憶體逐頁比對核心模組 .text             |
|  - 檢查 Win32k / HAL / dxgkrnl / FltMgrMsg 表格     |
|  - 直接透過 0xCF8/0xCFC 掃描 PCI 匯流排 (DMA)       |
+----------------------------------------------------+
```

---

## 簡單比較：BattlEye vs EAC

| 面向 | BattlEye (`BEDaisy.sys` / `BEClient_x64.dll`) | EAC (`EasyAntiCheat_EOS.sys`) |
|---|---|---|
| 核心回報傳輸 | 驅動把回報放進 linked list 或 `0x410`-byte 緩衝區，由 `BEService.exe` 讀取後加密上傳 | 核心端內建更重的密碼學（ECC/NTT/XXTEA）與壓縮管線 |
| 主要保護手段 | 大量表格完整性掃描（HAL/Win32k/dxgkrnl/FltMgrMsg/IAT）、系統執行緒 + Special Kernel APC stack walk、磁碟 vs 記憶體 `.text` 比對 | 疊加多層硬體身分與跨來源一致性驗證、TPM 永久 handle、反虛擬化 CPU 探針與大型 VM 區段 |
| 常見新手踩坑 | 看到 `QueryTimeout` 以為是網路斷線，其實常跟 `pfnRun` / `pfnReceivedPacket` / LCG 不同步有關 | 只看靜態 import table 或單一樣本就推論所有遊戲行為 |
