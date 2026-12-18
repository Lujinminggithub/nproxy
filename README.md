# n-proxy 4.5 逆向重建工程

> 命名：参考二进制中的 `x_*` 函数符号保持不变，便于用 `tools/dwarf_inspect.py` 和 `tools/disasm_function.py` 复核。本仓库 C 实现中所有自研 `x_*` 函数和公开类型已统一改为 `nb_*`（去掉 `x_`，加 `nb_`），例如 `x_target_match_in_cache` → `nb_target_match_in_cache`、`x_client_t` → `nb_client_t`、`ngx_str_t` → `nb_str_t`。文档中的 `x_*` 仅用于指向参考符号。

本目录保存 `n-proxy-reference` 的逆向证据、DWARF 类型重建和关键控制流 C 代码。目标不是伪装成厂商完整源码，而是让认证、SOCKS5、HTTP CONNECT、ACL/NAT 规则热加载和配置解析逻辑可以被逐项审查、测试和继续补全。

## 样本与可信度

| 项目 | 值 |
| --- | --- |
| 文件 | `/opt/n-proxy/bin/n-proxy-reference` |
| SHA-256 | `f9d876190d5b054d4148de9e6217f055ca4cf45bfa568d79bc2432359e21fbaa` |
| 架构 | ELF64 x86-64，静态链接，未剥离 |
| 版本 | `4.5` |
| 编译器 | GCC 11.4.0，`-O2` |
| 调试信息 | DWARF 2，包含结构布局、函数签名、局部变量和行号 |
| 原构建目录 | `/root/code/n-proxy-server`；该目录在当前服务器上已不存在 |

重建结果分为三档：

- **高可信**：结构偏移、函数签名和行号来自 DWARF；控制流以及字段读写与反汇编逐条对应。
- **中可信**：分支和状态转换已确认，但某个辅助函数属于厂商私有运行时，只保留了明确命名的调用边界。
- **待继续**：大型配置加载器或规则文件解析器仍有内联/优化后的细节，需要继续按分支重建；不会把猜测写成确定事实。

## 目录

| 路径 | 内容 |
| --- | --- |
| `artifacts/n-proxy-reference` | 从插件服务器原样拉取的 4.5 二进制，用于离线复核 |
| `include/n_proxy.h` | 从 DWARF 重建的结构体布局、枚举值和函数 ABI |
| `src/auth_local.c` | 本地认证用户加载、会话认证、ACL 和回调 |
| `src/match.c` | 域名/IP/端口匹配、规则缓存检查与 NAT 热加载 |
| `src/token_bucket.c` | 上下行速率限制器的初始化与边界保护 |
| `src/http_core.c` | HTTP 请求行、认证响应、目标连接和连接成功路径 |
| `src/socks5.c` | SOCKS5 协商、用户名密码、命令解析、CONNECT 和 UDP 状态机 |
| `src/config.c` | `[n-proxy]` 全局配置、`[authN]` 四种认证后端、日志/上报配置与 forward URL 解析 |
| `src/server.c` | `nb_server_start`：QPS/令牌桶、线程配置复制、认证对象创建与启动顺序 |
| `tools/dwarf_inspect.py` | 提取结构布局、函数签名、参数和局部变量 |
| `tools/disasm_function.py` | 按符号名对原始 ELF 做 Capstone Intel 反汇编 |
| `tools/failure_triage.py` | 关联任务、资源、状态、刷新结果并输出根因分类 |
| `docs/FUNCTION_MAP.md` | 函数地址、源码行号、重建置信度和语义摘要 |
| `docs/CONFIG_AND_SECURITY.md` | 配置语义、安全风险和性能影响 |
| `docs/LOAD_ANALYSIS.md` | 当前 2 Gbps 压测波动的时间序列简析 |
| `docs/COVERAGE.md` | 相对参考程序的函数级完成度和剩余工作 |
| `docs/FAILURE_ATTRIBUTION.md` | 400/403/502 与账号、插件、下载数据面的归因方法 |
| `tests/` | 令牌桶与配置解析单元测试 |
| `tests/test_jaguar_integration.c` | 本机 mock agent：UDP 控制请求/响应与 TCP 数据帧联调 |
| `tests/test_auth_remote_integration.c` | 本机 mock 认证服务：remote 请求/缓存命中与 jaguar 认证解析 |

## 复核方法

使用带 DWARF 和符号的二进制：

```powershell
$env:PYTHONPATH="D:\code\new-proxy\.tools\py"
python D:\code\new-proxy\tools\dwarf_inspect.py `
  D:\code\new-proxy\artifacts\n-proxy-reference `
  x_auth_local_do_load_config x_target_match_in_cache x_nat_match_check

python D:\code\new-proxy\tools\disasm_function.py `
  D:\code\new-proxy\artifacts\n-proxy-reference `
  s5_on_handshake
```

## 构建依赖

Linux 构建默认启用 TLS 上游，需要 OpenSSL 开发包：

```bash
sudo apt-get install -y libssl-dev
make build        # 默认 TLS=1
make TLS=0 build  # 不启用 TLS
```

`tests/smoke_tls.sh` 还需要 `openssl` 命令行和自签名证书。密码哈希可用：

```bash
python3 tools/hash_password.py 'your-password'
```

输出格式为 `$pbkdf2-sha256$<iter>$<salt>$<hash>`，可直接作为 `[auth0]` 的 `userN` 密码部分。

依赖位于 `requirements.txt`。若未安装：

```powershell
python -m pip install --target D:\code\new-proxy\.tools\py -r D:\code\new-proxy\requirements.txt
```

C 文件已经通过 GCC 11/16 的 `-std=c11 -Wall -Wextra -Werror -fsyntax-only` 检查；本机还运行了 `test_token_bucket`、`test_config` 和 `test_match`。它们声明了厂商事件循环、字典和日志接口，但不重新实现这些运行时，因此当前目标是“可审查的重建控制流”，不是独立可链接的 n-proxy 替代品。

配置节已统一为 `[n-proxy]`。部署这份代码前必须同步迁移配置文件；协议头 `Proxy-Authorization`、`Proxy-Connection` 以及现有接口字段 `proxy_host` 保持不变，修改这些值会破坏协议或现有调用方兼容性。

## 已确认的关键行为

### 本地认证

- 每个用户的上下行速率初值均为 `rate_limit << 10` 字节/秒。
- 令牌桶容量为 `rate_limit << 11` 字节，即约两秒的突发量。
- 用户名或密码错误返回 `407`。
- 目标命中黑名单返回 `645`；白名单优先放行。
- `merge_rate_limit=1` 时，上下行都引用上行令牌桶，否则分别计费。
- 认证成功后，结果对象保存用户名副本、出口网卡、IPv4/IPv6 出口地址和令牌桶指针。

### SOCKS5

- 客户端同时提供 `NO-AUTH` 与 `USER/PASS` 时，服务器选择 `USER/PASS`。
- 支持 `CONNECT`、标准 `UDP ASSOCIATE` 和私有 `UDP TUN 0xF3`。
- IPv4 和域名 CONNECT 路径完整；IPv6 地址解析代码存在，但当前 TCP 实现仍可能返回地址类型不支持。
- 连接成功回复使用实际本地地址和端口。
- 目标连接使用非阻塞 socket，事件回调区分直连、HTTP 上游和 SOCKS5 上游。

### HTTP

- 请求行解析完成前根据网络可读事件增量读取，缓冲区不足时倍增。
- 认证失败必须区分 `407`、`645` 和其他错误码。
- `407` 后会复位认证和 HTTP 上下文，再挂回请求行解析事件。
- CONNECT 成功后写 `HTTP/x.y 200 Connection established`。
- 非 CONNECT 请求在连接建立后转发原始请求头。

### 规则热加载

- 文件和目录检查最短间隔为 60 秒。
- NAT 文件通过 `st_mtime` 变化触发清空并重载。
- 单文件规则通过修改时间触发重载。
- 目录规则同时检查文件集合数量、目录 `st_nlink` 和各文件修改时间。
- 域名规则按标签从右向左逐级下钻：`a.b.example` 依次查询 `example`、`b`、`a`。任一后缀节点 `any=1` 立即命中；最左标签节点 `leaf=1` 或子字典为空表示精确规则命中。端口/IP 规则可提前命中。

## 与当前 YouTube 压测的关系

插件服务器当前 YouTube 媒体路线是 `proxy_host=direct`，Cookie 的代理字段为空，压测由 Go gateway 直接向媒体边缘读取。`n-proxy` 指标中 SOCKS5 请求只有本地手动握手产生的 1 次，HTTP/SOCKS5 成功数均为 0。因此，**当前 0.9–2 Gbps 的下载问题不能归因于 n-proxy 热路径**。

仍有两个需要修正的 n-proxy 运行条件：

1. 进程的 16 个线程全部被限制在 CPU 0。当前近空闲尚可，但一旦承载流量会严重限制吞吐。
2. `/metrics` 暴露公网且无认证，扫描器持续触发 HTTP 解析错误；端口 `45000` 也直接暴露。

## 未完成部分

- Jaguar 的 UDP 控制通道、TCP 数据监听、请求缓存、超时重试和响应帧解析已落地；真实 relay 接力仍依赖完整线程启动。
- remote/forward/jaguar 认证后端已补齐配置加载、ACL、会话缓存、用户键/令牌缓存和请求响应链；remote 协议字段仍需与真实服务端联调。
- 运行时已补齐 `nproxy_*`、`ngx_str_*`、`buf_*`、非阻塞 socket、MD5 和客户端错误日志格式。
- `work_thread_start`、完整事件循环启动、conn pool 建连和可执行程序链接仍未完成。
- 厂商 `dict`、`dns`、`timer` 和事件循环不是本次目标，当前以 ABI 边界表示。
