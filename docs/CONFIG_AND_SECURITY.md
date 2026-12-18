# 配置、运行状态与安全审查

## 当前运行概况

| 项目 | 观察值 |
| --- | --- |
| 管理方式 | Supervisor |
| 主 PID | `3332` |
| 进程数 | 1 |
| 线程数 | 16 |
| 监听 | `*:45000`，16 个 `SO_REUSEPORT` TCP socket |
| 健康/指标 | `*:8080` |
| CPU 亲和性 | `Cpus_allowed_list: 0`，16 个线程均在 CPU 0 |
| 上游链 | 未配置 `forward`，因此直连目标 |
| 出口 | YouTube 插件 Cookie 的 `proxy` 为空，媒体 route 为 `direct` |

`/metrics` 中只有本地手工 SOCKS5 握手留下的记录；HTTP/SOCKS5 成功连接为 0，活跃连接约 1。当前 YouTube 压测没有经过该 n-proxy。

## `[n-proxy]` 全局配置

部署时需把原配置的全局节同步改名为 `[n-proxy]`。新代码不再同时接受旧节名，避免同一实例出现两套品牌配置。

`x_server_load_ini_global_config` 已逐字段重建：

| 键 | 目标字段 | 默认值或语义 |
| --- | --- | --- |
| `ros_id` | `config_global.ros_id` | 必填，按 int64 读取 |
| `no_bind` | `no_bind` | 默认 `0`，非零转 bool |
| `src_timeout` | `src_timeout` | 默认 `5000` ms |
| `dst_timeout` | `dst_timeout` | 默认 `5000` ms |
| `reply_timeout` | `reply_timeout` | 默认 `60000` ms |
| `jaguar_retry_interval` | `jaguar_retry_interval` | 默认 `500` ms |
| `forward_retry` | `forward_retry` | 默认 `0` |
| `allow_internal_ip` | `allow_internal_ip` | 默认 `0` |
| `qps_limit` | `global_limit` | 默认 `0`，不限 |
| `port_limit` | `port_limit` | 默认 `0`，不限 |
| `rate_limit` | `rate_limit` | 默认 `0`，不限 |
| `merge_rate_limit` | `merge_rate_limit` | 默认 `0` |
| `show_auth_message` | `show_auth_message` | 默认 `0` |
| `show_jaguar_message` | `show_jaguar_message` | 默认 `0` |

当前配置显式设置：

```ini
[n-proxy]
ros_id = <present>
dst_timeout = 10000
src_timeout = 10000
port_health = 8080
```

本地认证配置位于 `[auth0]`，端口配置位于 `[port0]`。配置中的代理用户密码为明文，本文不复述其值。

## 本地用户与限速

`[authN]` 的 `type=local` 用户格式为：

```ini
[auth0]
type = local
user1 = username:password
```

对每个用户，二进制创建两个令牌桶：

```c
token_bucket_init(&bucket_up, rate_limit << 10, rate_limit << 11);
token_bucket_init(&bucket_down, rate_limit << 10, rate_limit << 11);
```

因此：

- `rate_limit` 的单位是 KiB/s。
- 每个方向分别使用该速率。
- 桶容量等于约两秒的流量。
- `merge_rate_limit=1` 时，下行结果也引用上行桶，两个方向共享额度。

当前账号只配置了用户名/密码，没有配置出口网卡、IPv4/IPv6 或级别 IP 池。

## 端口配置

当前 `[port0]`：

```ini
addr = 0.0.0.0
port_start = 45000
port_end = 45000
allow_udp = 1
listen_protocol = auto
auth = 0
```

`listen_protocol=auto` 根据首字节或解析状态区分 HTTP 和 SOCKS5。未设置 `forward`，目标连接直接建立。

## SOCKS5 细节

### 方法选择

服务器显式优先 `USER/PASS (0x02)`，而不是尊重客户端方法顺序：

- 同时提供 `NO-AUTH (0x00)` 和 `USER/PASS`，选择 `USER/PASS`。
- 只提供 `NO-AUTH`，选择 `NO-AUTH`。
- 都不提供，返回 `0x05 0xFF` 并关闭。

### 命令

| 命令 | 值 | 当前实现 |
| --- | ---: | --- |
| CONNECT | `0x01` | IPv4/域名路径完整；IPv6 需服务端开关 |
| UDP ASSOCIATE | `0x03` | 有完整函数入口 |
| UDP TUN | `0xF3` | 私有模式，有完整函数入口 |
| 其他 | - | 返回 `0x07` |

### IPv6

请求解析会接受 22 字节 IPv6 结构，但 TCP CONNECT 最终仍受服务端 IPv6 能力和 forward 状态约束。当前部署没有启用该配置，因此不要把 IPv6 CONNECT 当成已稳定支持。

## 认证错误码

| 码 | 含义 |
| ---: | --- |
| `0` | 认证成功 |
| `407` | 用户名、密码缺失或不匹配 |
| `645` | 目标 ACL 黑名单命中 |
| `615` | 通用认证或内部发送失败 |
| `617` | 通用 HTTP/连接错误 |

SOCKS5 不会直接把这些服务器内部码作为 SOCKS5 reply code 使用；HTTP 路径会把 `407` 和 `645` 映射为对应的代理响应。

## 规则热加载

### 目标规则

`x_target_match_check`：

- `need_check=0` 时直接跳过。
- 检查和重载最短间隔为 60 秒。
- 单文件规则比较 `st_mtime`。
- 目录规则比较 `st_nlink`、匹配文件数量和各文件修改时间。
- 任一解析或 `stat` 失败会清空旧成员，避免继续使用不完整缓存。

匹配顺序：

1. 端口集合。
2. IPv4 规则链表。
3. 域名后缀树。
4. 最左标签精确规则（后缀树的最后一级）。

### NAT

NAT 文件检查同样有 60 秒下限。文件修改时间不变时不会重载；修改后先清空字典，再调用文件解析器。

## 安全问题

### 高优先级

1. **配置文件权限过宽**
   - `/opt/n-proxy/conf/staticConfig.ini` 为 `0644`。
   - 文件包含本地代理用户名和明文密码。
   - 建议改为 `root:n-proxy`、`0640` 或仅 root `0600`，并轮换已暴露密码。

2. **指标端口暴露公网**
   - `8080` 对所有网卡开放且 `/metrics` 无鉴权。
   - 日志中出现大量扫描器触发的 `http parse header failed`。
   - 建议只监听 `127.0.0.1`，或通过防火墙限制到监控网段。

3. **代理端口暴露公网**
   - `0.0.0.0:45000` 直接开放。
   - 必须确保本地认证不可绕过，并限制来源 IP。

### 中优先级

1. **全部线程固定在 CPU 0**
   - Supervisor/systemd 的 CPUAffinity 或 cpuset 将 16 个线程限制在单核。
   - 当前空闲时不是问题；有流量时会造成软中断、协议解析和转发全部争抢一核。
   - 检查并移除单核绑定，至少允许全部物理核，再按 NUMA 做合理分配。

2. **明文密码比较**
   - 本地认证通过普通字符串比较验证密码。
   - 这是本地账号库，不是外部密码存储；风险低于配置文件泄露，但后续仍可改为先做不可逆派生。

3. **UDP 暴露面**
   - `allow_udp=1` 同时启用 UDP ASSOCIATE 和私有 UDP TUN。
   - 如果业务不需要 UDP，应设为 `0`，减少攻击面。

## 与压测性能的关系

n-proxy 当前没有承载 YouTube 媒体流。压测服务端的 Go gateway 直接访问媒体边缘；插件端 `/metrics` 显示：

- SOCKS5 请求约 1 次，来自本地手工握手。
- HTTP 代理成功连接为 0。
- active connections 约 1，长时间空闲。

因此，调大 n-proxy 线程、令牌桶或 socket buffer 不会解决当前 YouTube 下载吞吐问题。当前压测瓶颈应继续从以下方面定位：

1. 账号集中限流与可用账号容量。
2. 媒体边缘 `502/403/206` 分布。
3. 媒体分片计划时间和刷新失败。
4. 客户端 24 视频 × 4 分片并发是否足以填满 2 Gbps。
5. 压测机到插件/媒体边缘路径的 NIC 和 TCP 重传。

如果后续要把 n-proxy 放进热路径，必须先解除 CPU 0 绑定并做单机 2 Gbps 基线测试。
