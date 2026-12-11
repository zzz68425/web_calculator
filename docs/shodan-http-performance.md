# Shodan HTTP 效能調整

這份文件比較 `修改time out機制`（`v2`）與它的上一個 commit，聚焦在 `Shodan HTTP` 階段。這個階段會用 `hostname` 向 Shodan API 查詢各子網域的 HTML 和產品資料。

## 改動前後

| 項目 | 改動前 | 改動後 |
| --- | --- | --- |
| HTTPS Session | 每處理一個子網域，建立一個 `shodan.Shodan` client 和 Session。 | 每個 worker 在同一批內建立一次 `ShodanClient`，用同一個 Session 處理後續子網域。 |
| 請求限速 | 每個 HTTP 批次在呼叫 `api.search()` 前以共用鎖控制，每秒最多一筆。 | 同一程序、同一把 API Key 共用一個限速器，在實際送出請求前取得名額。每秒最多一筆，重試也計入。 |
| 逾時 | 直接使用 Shodan SDK，由底層的連線行為決定會等多久。 | 分別設定連線與讀取逾時，預設為 5 秒和 60 秒。 |
| 重試 | 依例外訊息是否含有 `rate limit` 或 `throttle` 決定是否重試。 | 依 HTTP 狀態碼及網路錯誤重試，含第一次最多嘗試 3 次。收到 `429` 會寫入日誌。 |

## 每個 worker 重用自己的 Session

舊版在 `_fetch_single()` 裡建立 client。這個函式每處理一個子網域就會呼叫一次。

```python
api = shodan.Shodan(api_key)
```

新版在 `fetch_shodan_http_batch()` 建立執行緒池時，透過 `initializer=_init_worker` 讓每個 worker 啟動時建立自己的 client。`threading.local()` 把 client 保存在各執行緒自己的狀態。後續查詢從 `worker_state.client` 取用它，整批結束後由 `finally` 關閉各 client。 [建立 worker 與取得 client](../scanners/shodan_scanner.py#L337) · [執行緒池與批次結束](../scanners/shodan_scanner.py#L423)

```diff
-    api = shodan.Shodan(api_key)
+    api = worker_state.client
```

假設同一個 worker 依序查 A、B、C，舊版會建立三個 Session，新版只建立一個。雖然各筆的 `hostname` 條件不同，請求都送到同一個 Shodan API。只要原有的 HTTPS 連線還可用，後續查詢就能從 Session 的連線池沿用它，省去重新建立 TCP 連線與 TLS 握手的時間。 [ShodanClient 的 Session 建立位置](../scanners/shodan_client.py#L157)

## 限速、逾時與重試

- **限速在 HTTP 送出前執行。** `_ShodanHttpAdapter.send()` 先呼叫共用限速器的 `wait_for_slot()`。各 worker 有各自的 Session，同一把 API Key 的請求則共用每秒一筆的送出名額。批次最多開 6 個 worker，一筆請求等待回應時，其他 worker 可在取得名額後送出下一筆。 [限速器](../scanners/shodan_client.py#L47) · [HTTP 送出位置](../scanners/shodan_client.py#L79) · [批次 worker 設定](../website_finder.py#L482)
- **逾時讓卡住的嘗試有明確的結束條件。** `SHODAN_CONNECT_TIMEOUT` 控制建立連線的等待，預設 `5` 秒。`SHODAN_READ_TIMEOUT` 控制等候回應資料時可連續多久沒收到資料，預設 `60` 秒。這兩個值是單次嘗試的設定，遇到重試時，同一筆查詢的總時間還會包含重試與退避等待。部署時可在 `.env` 覆寫。 [逾時套用位置](../scanners/shodan_client.py#L100) · [環境變數範例](../.env.example#L3)
- **暫時性錯誤集中處理。** `_ShodanSession.request()` 對逾時、連線錯誤及 `429`、`500`、`502`、`503`、`504` 等狀況做有限重試。 [重試與退避](../scanners/shodan_client.py#L115)
