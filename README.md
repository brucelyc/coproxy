# coproxy — Interactsh 帶外漏洞驗證工具

一個類似 Burp Collaborator 的帶外(Out-of-Band, OOB)互動偵測客戶端,基於
[Interactsh](https://github.com/projectdiscovery/interactsh)。註冊一個固定、
可重複使用的子網域,貼到你的測試 payload 裡,就能透過命令列工具或本機網頁
儀表板,看到 DNS / HTTP / HTTPS / SMTP 的互動紀錄,適合補足傳統 DAST 掃描僅能依賴 HTTP Response、錯誤訊息或時間差判斷的不足。
例如：SSRF、Blind XXE、Blind SQL Injection、Blind XSS 等，均可透過本工具輔助驗證，讓檢測結果更具體，也能提供較完整的弱點佐證。

> 僅限授權的安全測試使用(滲透測試、漏洞賞金、自己的實驗環境)。

## 運作原理

註冊、輪詢、解密的流程完全比照
[`interactsh-client`](https://github.com/projectdiscovery/interactsh) 與官方
網頁客戶端的協定:本機產生一組 RSA-2048 金鑰對,把公鑰註冊到 Interactsh 伺服
器,之後每次輪詢回來的資料都是「RSA-OAEP(SHA-256)加密過的 AES 金鑰」加上
「AES-256-CTR 加密的互動紀錄」。私鑰全程不會離開你的機器。

`https://app.interactsh.com` 只是瀏覽器前端介面——真正負責 register/poll/DNS
的後端是公開伺服器池裡的其中一台(`oast.pro`、`oast.live`、`oast.site`、
`oast.online`、`oast.fun`、`oast.me`),或是你自架的 `interactsh-server`。可以
用 `--server` 參數指定要用哪一台。

## 安裝

```bash
pip install -r requirements.txt
```

## 命令列工具([`interactsh_poller.py`](interactsh_poller.py))

```bash
# 註冊一個新的固定網域(印出網域,session 存到本機檔案)
python3 interactsh_poller.py register

# 每 4 秒輪詢一次互動紀錄(如果還沒註冊會自動先註冊)
python3 interactsh_poller.py poll

# 用完後釋放這個網域
python3 interactsh_poller.py deregister
```

常用參數(每個子指令都適用):`--server <網域>`、`--session-file <路徑>`、
`--token <API token>`(或設定環境變數 `INTERACTSH_TOKEN`),用於登入
[ProjectDiscovery Cloud](https://cloud.projectdiscovery.io) 帳號。

## 網頁儀表板([`interactsh_web.py`](interactsh_web.py))

```bash
python3 interactsh_web.py
```

啟動後開啟 `http://127.0.0.1:8787`,介面包含:

- **註冊網域 / 立即更新紀錄** — 註冊一個網域,或是強制立即輪詢一次
- **DNS / HTTP / HTTPS / SMTP 測試** — 對自己註冊的網域送出一次探測請求,
  確認網域可以正常被打到
- **清空紀錄** — 清空畫面上顯示的紀錄(需按兩次確認)
- 一個即時更新的互動紀錄表格(類型、Payload、時間),每 4 秒自動刷新

從註冊成功的那一刻起,後端會啟動一個背景執行緒持續每 4 秒對 Interactsh 伺服
器輪詢一次,完全不受瀏覽器分頁有沒有開著影響——因為 `/poll` 會把伺服器端的
佇列清空取走,持續不間斷地輪詢才能避免漏接互動紀錄。Session 狀態(金鑰、網
域、已收集的紀錄)會存在本機檔案,重啟程式會從原本的狀態接著用。

參數:`--server`、`--port`(預設 `8787`)、`--host`(預設 `127.0.0.1`)、
`--no-browser`、`--token` / 環境變數 `INTERACTSH_TOKEN`。

![網頁儀表板畫面](screenshot.png)

## 已知限制:HTTP 與 HTTPS 都顯示成 HTTP

如果你發現 HTTPS 測試送出的互動,類型欄位還是顯示 `http` 而不是 `https`,這
不是本工具的 bug。Interactsh 官方 repo 的
[Issue #1290](https://github.com/projectdiscovery/interactsh/issues/1290)
也有人回報過一樣的問題——伺服器早期版本不管是 HTTP 還是 HTTPS 連進來,記錄
的 protocol 欄位一律都是 `"http"`,導致沒辦法用來驗證協定降級(protocol
downgrade)之類的攻擊是否成功。

這個問題後來由
[PR #1338](https://github.com/projectdiscovery/interactsh/pull/1338) 修正
(判斷 `r.TLS != nil` 來標記為 `"https"`),並隨
[v1.3.1](https://github.com/projectdiscovery/interactsh/releases/tag/v1.3.1)
(2026-03-10)釋出。在這之前的 v1.3.0(2026-01-27)都還沒有這個修正。

所以如果你從伺服器回應標頭看到 `X-Interactsh-Version: 1.3.0`(或更早版
本),就代表你連到的這台伺服器還沒套用這個修正,HTTP/HTTPS 自然就只能都顯示
成 `http`,這是伺服器端版本的問題,等對方升級到 v1.3.1 以後就會正常。

## 注意事項

- 公開伺服器是大家共用的免費資源,不要對同一個網域做自動化大量測試;每次測
  試建議註冊一個新網域。
- Session 檔案(`interactsh_session.json` / `interactsh_web_session.json`)
  裡面含有你的 RSA 私鑰與密鑰,已加入 `.gitignore`,請勿提交或外流。
