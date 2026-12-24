# Akros Anti-Cheat (`akros.ac`) 核心驅動分析

這個資料夾整理 **Akros Anti-Cheat 3.0.0.0**（`driver.sys`，SHA-256：`8636dc3ab05f2fc974df57fc48e1a79f370d39ce5489195d0504b1692fcf9f27`）的靜態逆向分析筆記。

對初學者來說，Akros 的結構很適合拿來當入門範本：不像 EAC 或 Javelin 塞滿了數十 MB 的虛擬化區段，它的驅動責任邊界相當清楚，可以直觀看到一套 Windows 核心反作弊怎麼透過 **Handle 權限剝奪**、**檔案映射攔截**、**CR3 頁表走訪** 與 **NMI 取樣** 來監控受保護行程。

僅供安全研究與教育用途。本 repo 不提供作弊程式、漏洞利用或繞過手法。

---

## 文件索引

| 檔案 | 涵蓋內容 |
|---|---|
| [akros_driver_analysis_zh_tw.md](akros_driver_analysis_zh_tw.md) | 完整驅動分析：初始化與 8 階段註冊、IOCTL 分派器、行程啟動與 PE 讀取、`ObRegisterCallbacks` 權限剝奪、`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` 檔案映射審查與 528-byte 通訊格式、CR3 頁表掃描與 NMI 取樣比對、`AMTR`/`ANMI` 回傳格式、Worker MDL 權限修改與日誌／ETW／Registry 清理 |

---

## 一眼看懂 Akros 的運作架構

```text
+---------------------------------------------------------------+
|               使用者模式端 (Akros Client)                      |
|  - 透過 Device IOCTL 主動索取掃描摘要 (AMTR/ANMI) 與紀錄清單   |
|  - 透過 Filter Communication Port 接收 528-byte 檔案映射事件    |
+---------------+-------------------------------+---------------+
                | DeviceIoControl (Type 0x22)   ^ FltSendMessage (0x210)
+---------------v-------------------------------+---------------+
|               核心驅動：driver.sys (Akros 3.0.0.0)             |
|                                                               |
|  1. 啟動攔截：PsSetCreateProcessNotifyRoutineEx (0590)        |
|     讀取 PE header (Timestamp/Entry/Checksum)，可寫 0xC000009A |
|  2. Handle 保護：ObRegisterCallbacks (0656/0657 -> 0658)       |
|     移除 Process/Thread handle 的存取權限位元                  |
|  3. 檔案映射審查：Minifilter (0611 -> 0613 -> 0614)            |
|     僅勾選 AcquireForSectionSynchronization，檢查保護旗標 0x70  |
|  4. 記憶體與執行偵測：CR3 頁表遍歷 (0447) + NMI 取樣 (0494)     |
|     比對「未歸屬模組的映射」與「NMI 中斷當下的 RIP」           |
|  5. 背景工作：Image load 喚醒 0127 (MDL 鎖頁與權限切換)        |
+---------------------------------------------------------------+
```
