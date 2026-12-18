# n-proxy 风险与重建缺口登记

最后更新：2026-12-15。验证环境：Ubuntu 26.04、GCC 15.2、`make ci` + 本机真流量冒烟。

## 已修复

| 编号 | 项目 | 修复方式 | 验证 |
| --- | --- | --- | --- |
| R1 | 关闭连接从不释放 | `work_thread_do` 每轮调用 `nb_client_check_to_free` | 10 万连接压测 RSS 稳定（待补长跑） |
| R2 | 空闲/半开连接无超时 | `nb_client_new` 设置 `idle_timeout`；relay 启动时挂 `reply/flow` 定时器；初始化 `last_reply_time` | `tests/smoke_proxy.sh` 空闲 3s 关闭 |
| R3 | DNS 全局无锁 + reactor 内阻塞 | pending/cache 改为线程私有；8 个解析 worker 线程；reactor 只投递/回收 | TSan 待补；冒烟无卡顿 |
| R4 | 半关闭被改成立即全关 | EOF 时 `shutdown(SHUT_WR)` + 记录方向；两方向都结束且缓冲排空才关闭 | CONNECT 半关闭冒烟通过 |
| R5 | HTTP 上游连接池不安全 | 默认关闭，`NPROXY_HTTP_POOL=1` 开启；60s 空闲淘汰、`SO_ERROR` 复查、线程退出关闭 | 默认路径不受影响 |
| R7 | 日志泄露明文密码 | 错误日志密码掩码为 `***` | 冒烟日志检查 |
| R8 | TCP 令牌桶未扣减 | `tcp_relay_out` 扣用户/全局桶并调度 pacing 定时器；有桶时禁用 splice 旁路 | 128KiB/s、1MiB 用时约 6s |
| R9 | 端口级 QPS 失效 | 每个 `port_id` 独立令牌桶 | 多端口冒烟 |
| R10 | IPv6 路径不可用 | SOCKS5 `ATYP_IPV6` 解析；HTTP `[addr]:port` 解析；IPv6 字面量跳过 DNS | `tests/smoke_ipv6.sh` 2/2 |
| R21 | SOCKS5 域名请求分包挂死 | 请求头只保证 4 字节却读取第 5 字节域名长度；改为至少 `s5_ensure(..., 5)` 后再计算长度 | 2 线程 10/10 压力测试 |
| R22 | ACL 结果固定回线程 0 | `nb_auth_finish_acl` 改用 `msg->from_ipc_id` 回到发起线程 | 2 线程 10/10 压力测试 |
| R23 | 定时器轮 timeout=0 自旋 | reply/flow/verify 等轮的 timeout 未初始化，事件每轮立即重复触发，导致 CPU 自旋和 SIGTERM 卡死 | 全部定时器轮初始化；soak 从 9/4 提升到 2196/0 |
| R11 | HAProxy v2 解析错误 | 校验 12 字节签名、ver/cmd/fam/len，按 IPv4 地址段解析 | 单元待补 |
| R12 | `port_end` 未展开 | 监听循环展开范围；监听表 2048 项 | 18090-18092 三端口监听 |
| R15 | 请求头写入 EAGAIN 忙等 | `poll(POLLOUT)` 有界等待 | 慢上游待补 |
| R16 | 部分写未处理 | `nproxy_send_all` 用于 HTTP/SOCKS 回复与请求头 | 冒烟通过 |
| R17 | 健康端口公网暴露 | 默认绑定 `127.0.0.1`；`NPROXY_HEALTH_BIND` 覆盖；`NPROXY_HEALTH_TOKEN` Bearer 鉴权 | 401/200/局域网不可达冒烟 |
| R18 | 源 IP 限制仅 IPv4 | 规则支持 IPv6 CIDR；accept 对 AF_INET6 校验 | 编译/待补测试 |
| R19 | 明文密码非恒定时间比较 | `nb_str_equals_ct` 恒定时间比较 | 编译/单测通过 |

## 未关闭（明确记录）

| 编号 | 项目 | 当前状态 | 下一步 |
| --- | --- | --- | --- |
| R6 | `https://` 上游 TLS | 已实现 proto=4 + OpenSSL 客户端；socketpair + TLS relay 线程；默认校验证书，`NPROXY_TLS_INSECURE=1` 可关闭校验 | 需要 `libssl-dev`；`make TLS=0` 可关闭。注意：当前每个 TLS 上游连接一个 relay 线程，高并发 TLS 上游建议后续改为 BIO 事件驱动 |
| R11b | HAProxy 入口未接线 | 已接入 `listen_protocol=haproxy`，v1/v2 首包分流；支持分包读取 | `tests/smoke_haproxy.sh` v1/v2/HTTP 全部通过 |
| R13 | Jaguar/remote 真实联调 | mock 集成测试通过；真实 relay 接力/字段未对真实服务验证 | 用真实 agent/认证服务跑通并固化抓包夹具 |
| R14 | 未接线模块 | `conn_pool.c`、`tcp_client.c`、`udp_client.c` 已移出默认构建，保留 `make check-extra`；`ws_client.c` 由 `flow_report.c` 引用 | 如需启用报告链路，按真实协议补集成测试 |
| R19b | 本地密码哈希存储 | 已支持 `$pbkdf2-sha256$<iter>$<salt_b64>$<hash_b64>`，PBKDF2-HMAC-SHA256；明文配置仍兼容 | 用 `tools/hash_password.py` 生成 |
| R20 | 长跑/压测 | 120s/8 并发 soak：48557 成功、0 失败、fd 19-31、RSS 5.7-24.2MB，聚合约 3.2Gbps（loopback）；未做单流 2Gbps 与 24h soak | 需要真实带宽环境与更长窗口 |

## 验证命令

```bash
make ci          # check + build + test + smoke
bash tests/smoke_proxy.sh
bash tests/smoke_ipv6.sh
bash tests/smoke_ops.sh
bash tests/stress_socks5.sh 2
```

最近一次全量验证（2026-12-15）：`make ci` 通过，包含 HTTP/SOCKS5/IPv6/限速/健康端口/2 线程压力测试。
