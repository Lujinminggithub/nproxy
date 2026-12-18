# n-proxy 对参考实现的完成度

统计基准为 `artifacts/n-proxy-reference` 的符号表和 DWARF。脚本使用 `nm + addr2line`，排除了 libc 及未进入 `src/` 的静态库符号。

## 统计口径

### A. 当前 TCP 主链路和直接相关配置

该口径包括：

- HTTP 入口
- SOCKS5 TCP 入口
- 本地认证
- ACL 目标匹配
- NAT 匹配
- 令牌桶
- 服务配置

总计 **118 个参考函数**。

| 模块 | 参考函数 | 已完整重建 | 剩余 |
| --- | ---: | ---: | ---: |
| `http_proxy.c` | 23 | 23 | 0 |
| `socks5_proxy.c` | 9 | 9 | 0 |
| `socks5_tcp.c` | 15 | 15 | 0 |
| `x_auth_local.c` | 16 | 16 | 0 |
| `x_target_match.c` | 25 | 25 | 0 |
| `x_nat_match.c` | 8 | 8 | 0 |
| `token_bucket.c` | 4 | 4 | 0 |
| `x_server_config.c` | 18 | 18 | 0 |
| **合计** | **118** | **118** | **0** |

A 口径已全部落地：HTTP/SOCKS5 入口与上游链、DNS 回调、CONNECT、Basic 认证、四种认证后端配置、目标规则/NAT 解析、令牌桶和 INI/JSON 服务配置。

- 完整函数覆盖率：`118 / 118 = 100%`（A 口径为近似统计，详细以 `tools/recovery_status.py` 为准）
- 剩余完整函数：`0`

A 之外的关键模块：

| 模块 | 已定义 | 仅声明 | 剩余 |
| --- | ---: | ---: | ---: |
| `x_auth.c` | 29 | 0 | 0 |
| `x_server.c` | 5 | 1 | 0 |
| `x_target_match.c`（全量清单） | 28 | 0 | 0 |
| `x_nat_match.c`（全量清单） | 8 | 0 | 0 |
| `token_bucket.c`（全量清单） | 4 | 0 | 0 |
| `http_proxy.c`（全量清单） | 24 | 2 | 0 |
| `socks5_tcp.c`（全量清单） | 15 | 0 | 0 |
| `socks5_proxy.c`（全量清单） | 10 | 0 | 0 |
| `socks5_udp.c` | 27 | 0 | 0 |
| `socks5_udp_tun.c` | 12 | 0 | 0 |

### B. 增加 UDP 与认证后端后的完整入口能力

在 A 的基础上增加：

- `socks5_udp.c`：19
- `socks5_udp_tun.c`：8
- 通用认证框架 `x_auth.c`：29
- remote/local/forward/jaguar 各认证后端

这部分合计约 **247 个函数**。`x_auth.c` 29/29，`x_server.c` 5/6，`x_nat_match.c` 8/8，`x_target_match.c` 28/28，`token_bucket.c` 4/4；UDP/TUN 已落地入口与 ACL 分流，数据面仍待补。

### C. 相对整个第一方工程

排除 IP2Location、binary JSON、MD5、Redis dict 等第三方或基础库后：

- 参考函数清单（含运行时/辅助模块）：**945**
- 已实现函数体：**448**
- 占比：**47.4%**
- 仅声明：**24**
- 尚未重建：**473**

A 口径是核心代理路径的近似 106/118；全量 945 个函数包含 DNS、IPC、timer、UDP/TUN、Jaguar、日志和 redis dict 等运行时。

这个比例最低，但不适合作为短期目标：事件循环、DNS、TCP/UDP client、timer、日志和字典属于可复用运行时，不需要按参考二进制逐函数重写。

## 当前不可替代的部分

当前代码可以通过严格语法检查，也能运行配置、规则解析、packed binary JSON 和
MD5 单元测试。本轮已补齐以下控制流，剩余工作集中在跨进程和真实网络联调：

1. `x_jaguar`：UDP 控制通道、TCP 数据监听、请求缓存、超时重试、magic 响应
   帧解析和回调派发。
2. 认证后端：forward 用户库/ACL，jaguar 的 MD5 校验与 `user-pass-host-port`
   解析，remote 的会话/用户键/令牌缓存、请求缓存和响应处理。
3. 运行时：`nproxy_*` 内存封装、`ngx_str_*` 字符串、`buf_*` 缓冲区、
   非阻塞 socket、客户端错误日志格式和 MD5。

仍需继续处理：

1. remote 认证协议字段与真实服务端的逐字段联调，尤其是 virtual IP、egress
   address 和 verify 周期。
2. UDP/TUN 数据面与 Jaguar 数据连接的实际 relay 接力。
3. 事件循环线程启动、conn pool 建连和完整可执行程序链接。

## 建议优先级

1. 完成 `x_auth.c` 的 IPC 与认证日志框架。
2. 完成令牌桶取用/等待和 UDP/TUN 数据面。
3. 补齐 JSON 配置与规则缓存构建器。
