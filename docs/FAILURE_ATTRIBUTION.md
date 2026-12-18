# 400 / 403 / 502 根因归因方法

## 当前证据

本次 14 个最终失败任务对应约 460 次失败的媒体请求，重试放大约 33 倍。

| 最终类型 | 任务数 | 典型上游状态 | 重试特征 |
| --- | ---: | --- | --- |
| 502 / 空响应 | 8 | 首次上游为 200，随后 0 字节 | 多次重试同一 `resource_id` |
| 403 | 4 | 首次上游即为 403 | 刷新资源后可以变成 200 |
| 400 | 2 | 约 40–100ms 返回 400 | 未触发资源刷新，反复请求同一资源 |

最近一次持续低吞吐事件中，400/403/502 分别产生 44、37、11 次失败传输。

## “没有完整媒体流”是什么

该提示来自 discard worker 完成路径的最后检查：

```python
if not traffic.tracks or not traffic.resources:
    raise DownloadError("No complete media streams")
```

它表示：

- 没有任何完整音视频轨完成；或
- 没有任何媒体资源成功读取完成。

它不表示具体原因。真正的根因应继续向前找：

1. `__YTB_SOAK_ERROR__` 中的 `stage`、`http_status`、`public_code`。
2. `No media fragments`：说明所有分片都没完成。
3. `Media response did not finish`：说明 HTTP 响应或响应体中途失败。
4. `HTTP Error 400/403/502`：说明 CDN 返回了明确状态。
5. `[DL2004]`：客户端会归类为 `media_connection_failed`，但该码本身也覆盖 HTTP 400/403，不等同于 TCP 连接失败。

### 单次任务定位顺序

```text
failed-jobs.jsonl
  -> job
  -> diagnostic.session_ids
  -> owner capture media_transfer
  -> 首次非 200 / 空响应 resource_id
  -> media_host + connection_peer
  -> request_range + content_length + upstream status
  -> 同任务相邻 resource_id 作为对照组
```

不能只看 `output_tail` 的最后八行，因为它可能只保留：

```text
ERROR: HTTP Error 403
ERROR: No complete media streams
```

应同时查看：

- 当前任务的 `failed-jobs.jsonl` 完整 `diagnostic`。
- `control-results.jsonl` 中同一 `job` 的 `format_catalogue`、`native_log`。
- owner capture 中对应 `session_id` 的资源级别记录。

### 400 的具体特征

任务 `XmEk5WRHIYuWYs_bOfhoyQ`：

- 同一 `session_id`、同一 `cookie_id`。
- 同一 CDN 主机和同一出口地址。
- `resource_id=69/70/71/72` 全部快速返回 400。
- 几乎同时，同主机上的 `resource_id=67/68` 返回 200 并正常传输约 2.9 MB。
- 400 失败的 `recovery_attempts` 全部为 0。

这说明不是账号不可用、不是整体网络故障，而是**同一任务中的特定资源规划/URL 参数错误**。优先归因插件端资源映射或签名 URL 生成。

### 403 的具体特征

任务 `ZHRLE7yNmnfWn18VgED0Tg`：

- 同一账号上下文中的 `resource_id=155/156/157/158` 首次均快速返回 403。
- 刷新后同样的资源编号在约 0.5 秒后全部返回 200 并正常传输。
- 失败与成功使用同一 `cookie_id`。
- 账号限流日志对应的 Cookie 与这组失败 Cookie 不同。

因此当前 403 主因更接近**插件端首版签名 URL/资源上下文失效**，而不是账号池缺少账号。

### 502 / 空响应的具体特征

任务 `UTIKU9Y3tn59JI-bn75zOw`：

- `resource_id=165–173` 在同一 CDN 主机成功返回 200。
- `resource_id=174` 多次返回首次上游 200，但读取字节始终为 0。
- 共重复约 11 次，最终由网关归类为 502。

这更像**特定 CDN 边缘或对象响应异常**，而不是插件服务器 CPU、内存、配置或账号池问题。仍需用同一 URL 从不同出口重放，才能最终排除资源 URL 本身异常。

## 归属矩阵

| 现象 | 首要嫌疑 | 次要嫌疑 | 当前证据倾向 |
| --- | --- | --- | --- |
| 特定资源 400，同任务其他资源 200 | 插件资源映射/URL 生成 | 下载端请求构造 | 插件端 |
| 403 后刷新立即 200，Cookie 相同 | 插件签名 URL/PO Token 新鲜度 | CDN 边缘 | 插件端 |
| 上游 200 后 0 字节并固定落在同一资源 | CDN 边缘/对象 | 插件资源 URL | 下载/CDN 数据面 |
| 账号限流后大量提取失败 | 账号池 | 插件重试 | 账号池 |
| 连接重置、TLS、DNS 错误 | 下载网络路径 | CDN/本地网络 | 下载端或链路 |

当前统计中：

- `account_unavailable` 没有增长。
- 近 30 分钟仅有 1 次账号限流日志，且 Cookie 与失败突出组不同。
- 所以本轮不是账号池不足导致的普遍失败。

## 必须增加的诊断字段

不要记录原始签名 URL、Cookie 或 Token。每个媒体请求应记录：

- `task_id`
- `session_id`
- `cookie_id_hash`
- `route_id`
- `resource_id`
- `url_sha256`
- `media_host`
- `connection_peer`
- `http_status`
- `initial_upstream_status`
- `request_range`
- `response_content_range`
- `response_content_length`
- `response_server`
- `response_date`
- `retry_after`
- TLS 版本和复用状态
- `errno` / `exception_type`
- `resource_age_seconds`
- `refresh_generation`
- 签名参数是否存在，只记录布尔值：
  - `has_expire`
  - `has_sig`
  - `has_n`
  - `has_sparams`
  - `has_requiressl`

当前 capture 已知 `url_sha256`，但媒体传输记录缺少它，应将提取计划和实际请求通过资源哈希关联起来。

## 复现实验

### 400

1. 保存失败资源的 `url_sha256`、`resource_id`、请求头哈希和 Range。
2. 用完全相同请求从插件服务器重放 3 次。
3. 再触发一次 extraction refresh，重放新旧 URL。
4. 若只有旧资源 400、新资源 200，归因插件资源映射/签名。
5. 若下载端 Range 或请求头与插件记录不一致，归因下载端。

### 403

1. 同一 Cookie、同一出口 IP、同一 URL 立即重放 3 次。
2. 刷新 extraction 后再次请求。
3. 再用同一账号但不同 CDN 边缘请求。
4. 旧 URL 持续 403、新 URL 200：插件端资源签发问题。
5. 仅同一边缘 403：CDN 边缘或区域策略问题。
6. 多账号同时 403 且提取接口报限流：账号池问题。

### 502 / 空响应

1. 记录 CDN 主机、IP、TLS、响应头和首包时间。
2. 同一 URL 从插件服务器、压测机和其他出口各请求 3 次。
3. 同一任务相邻资源作为对照组。
4. 仅某资源固定空响应：对象或边缘问题。
5. 刷新 URL 后恢复：插件资源映射问题。
6. 所有出口、多个任务、同一边缘均异常：CDN 边缘问题。

## 立即可实施的代码修正

- 400 不应继续原 URL 重试 10 次；应触发一次 extraction refresh 后重试。
- 同一任务同一资源连续 2 次空响应后，应切换资源 URL或 CDN host，而不是固定重试 11 次。
- 下载端不能把所有 400/403 都归为 `media_connection_failed`；至少拆成：
  - `media_bad_request`
  - `media_forbidden`
  - `media_empty_upstream`
  - `media_transport_error`
- 对失败资源增加短时间熔断，避免一个资源占满 4 个分片 worker 并拖低整体吞吐。
