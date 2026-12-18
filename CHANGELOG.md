# n-proxy 代码整理与修复记录

## 2026-12-15 第二批：TLS/HAProxy/密码哈希/定时器

- `https://` 上游 TLS：proto=4、OpenSSL 客户端、socketpair + TLS relay 线程；默认校验证书，支持 `NPROXY_TLS_INSECURE=1`。
- HAProxy 入口接线：`listen_protocol=haproxy`，v1/v2 首包分流与分包读取。
- 本地密码支持 PBKDF2-HMAC-SHA256 哈希格式，新增 `tools/hash_password.py` 和密码单测。
- 修复 HTTP 状态行解析把 `code` 存成指针的问题。
- 修复 SOCKS5 域名请求只读 4 字节就读取域名长度导致的分包挂死。
- 修复 ACL 结果固定回线程 0 导致多线程认证挂起。
- 修复 reply/flow/verify 定时器轮 timeout=0 的自旋和 SIGTERM 卡死。
- 未接线模块移出默认构建，新增 `make check-extra`；新增 `make soak`。
- 全量 `make ci` 通过；120s/8 并发 soak：48557 成功、0 失败，聚合约 3.2Gbps（loopback）。

## 2026-12-15 P0-P2 修复批次

- 修复关闭连接不释放（`nb_client_check_to_free` 接线）。
- 恢复空闲/半开超时：`idle_timeout` 初始化、relay 定时器、`last_reply_time` 初始化。
- DNS 改为线程私有 pending/cache + 解析 worker 线程，避免 reactor 阻塞与数据竞争。
- 恢复 TCP 半关闭语义，两个方向都结束且缓冲排空后才关闭。
- HTTP 上游连接池默认关闭（`NPROXY_HTTP_POOL=1` 开启），补 60s 淘汰、`SO_ERROR` 复查和线程退出清理。
- 错误日志密码脱敏；目标端口日志改为主机序。
- TCP 令牌桶扣减 + pacing 定时器；有桶时禁用 splice 旁路。
- 端口级 QPS 独立令牌桶；监听端口范围展开（2048 槽位）。
- SOCKS5 `ATYP_IPV6` 与 HTTP `[addr]:port` 支持；IPv6 字面量跳过 DNS。
- HAProxy v2 头按签名/ver/cmd/fam/len 正确解析。
- 请求头 `EAGAIN` 改为 `poll` 有界等待；HTTP/SOCKS 回复使用 `nproxy_send_all`。
- 健康端口默认 127.0.0.1，支持 `NPROXY_HEALTH_BIND` / `NPROXY_HEALTH_TOKEN`。
- 源 IP 限制支持 IPv6 CIDR；本地密码比较改为恒定时间。
- `https://` forward 暂时 fail-closed，避免静默明文。
- 修复 SOCKS5 域名请求在 TCP 分包时读取未到达的域名长度字节导致挂死。
- 修复 ACL 结果固定发送到线程 0，导致其他线程连接认证挂起；改为按 `from_ipc_id` 返回发起线程。
- 新增 `tests/smoke_proxy.sh`、`tests/smoke_ipv6.sh`、`tests/smoke_ops.sh`、`tests/stress_socks5.sh`、`docs/RISK_REGISTER.md`、`make ci`。


## 2026-12-11 续作二十：DNS、日志与 flow report

- 新增 `src/dns.c`：DNS 初始化、请求缓存、TTL 缓存、服务器加载、解析回调和 TCP/UDP 辅助；`x_dns.c` 达到 31/31。
- 新增 `src/log_file.c`：日志创建、写入、滚动、限制清理和释放；`x_log_file.c` 达到 7/7。
- 新增 `src/flow_report.c`：flow report 连接、DNS、WS 帧、文件发送与列表管理；`x_flow_report.c` 达到 26/26。
- 全量清单 448/945 = 47.4%。

## 2026-12-11 续作十九：TCP/UDP/WS 客户端

- 新增 `src/tcp_client.c`：创建、初始化、DNS、connect、发送、接收、检查、关闭和释放；`x_tcp_client.c` 达到 14/14。
- 新增 `src/udp_client.c`：UDP socket、DNS、发送、接收、检查、关闭和释放；`x_udp_client.c` 达到 12/12。
- 新增 `src/ws_client.c`：TCP connect、WebSocket 握手、掩码帧发送、帧头解析、pong/close 处理；`x_ws_client.c` 达到 19/19。
- 全量清单 375/945 = 39.7%。

## 2026-12-11 续作十八：IPC、HAProxy 与连接池

- `x_client.c` 达到 18/18：补齐 accept、首字节分流、TCP relay、timewheel 和 stop relay。
- 新增 `src/ipc.c`：eventfd 队列、ring buffer、跨线程 send_to_other/send_to_self 和回调分发；`x_ipc.c` 达到 7/7。
- 新增 `src/haproxy.c`：PROXY v1/v2 首包、地址解析、handler 注册和超时；`x_haproxy.c` 达到 8/8。
- 新增 `src/conn_pool.c`：连接池创建、添加、轮询发送、检查和释放；`x_conn_pool.c` 达到 5/5。
- 全量清单 330/945 = 34.9%。

## 2026-12-11 续作十七：客户端 relay/connect 与连接池

- 补齐 `x_client.c` 剩余 relay/connect 状态机：first data、connect timeout、tcp relay、relay_out、timewheel 回调、accept 入口和 stop relay。
- `x_client.c` 达到 18/18。
- 新增 `src/conn_pool.c`：连接池创建、添加、轮询发送、连接检查和释放。
- `x_conn_pool.c` 达到 5/5。
- 全量清单 315/945 = 33.3%。

## 2026-12-11 续作十六：客户端生命周期

- 新增 `src/client.c`：`nb_client_new`、`nb_client_free`、`nb_client_close`、`nb_client_reset_auth`、`nb_client_check_to_free`。
- 实现 flow/reply/verify 三个客户端 timer 回调。
- 实现 socket 关闭、事件移除、session 字典删除和延迟释放链表。
- `x_client.c` 达到 10/18；全量清单 302/945 = 32.0%。

## 2026-12-11 续作十五：DNS、日志与运行时主循环

- 新增异步 DNS 查询队列：`nb_dns_query` / `nb_dns_cancel`，在 `work_thread_do` 中通过 `getaddrinfo` 解析并回调。
- 新增 `work_thread_do` 的 `epoll_wait` 事件分发、timer 到期扫描和 DNS 轮询。
- 实现访问/流量/计数/上报日志的文件打开、写入、刷新和释放。
- 运行时 dict 提供 string/int 键的创建、增删查、清空和释放。
- 全量清单达到 292/945 = 30.9%。

## 2026-12-11 续作十四：UDP/TUN 与配置全量收尾

- `socks5_udp.c` 达到 27/27，`socks5_udp_tun.c` 达到 12/12。
- `x_server_config.c` 达到 31/31：INI/JSON 的 global/server/thread/port/auth/forward/log 配置全部落地。
- 新增 JSON auth local/remote/forward/log/report 子加载器、forward JSON、`nb_server_load_config`、`nb_server_free_config`、`read_file`。
- A 口径 118/118 = 100%；全量清单 274/945 = 29.0%。
- 三个目标模块合计 70/70 = 100%。

## 2026-12-11 续作十三：JSON 配置、运行时 dict 与事件循环

- `x_server_config.c` 达到 31/31：新增 JSON global/server/thread/port/auth/forward/log 分支、INI 配置编排、`nb_server_load_config`、`nb_server_free_config`、`read_file`。
- `x_server_load_if_egress_addr` 补齐。
- 新增最小 dict 运行时：`dictCreate/Add/Delete/FetchValue/Find/Empty/Size/Release`、FNV/case hash。
- 新增 `work_thread_do` 的 `epoll_wait` 事件分发主循环。
- A 口径 118/118 = 100%；全量清单 263/945 = 27.8%。

## 2026-12-11 续作十二：UDP/TUN 收尾与配置加载

- `socks5_udp.c` 达到 27/27：补齐 UDP-over-TCP 辅助、`udp_relay_up/down`、`udp_relay_out_up/down`、`udp_to_tcp_relay_up/out`、`tcp_to_udp_relay_out*`、`s5_on_udp_to_tcp_relay`。
- `socks5_udp_tun.c` 达到 12/12：补齐 TUN auth、connect、TCP/UDP relay 和 DNS 回调。
- `x_server_config.c` 达到 12/31：新增 INI thread/port 配置和 local/remote/forward 认证包装。
- 运行时事件循环、timer 原语和 timer helper 已落地。

## 2026-12-11 续作十一：UDP relay 与 forward 协商

- 重建 `s5_on_udp_relay`：SOCKS5 UDP 头解析、目标地址/端口提取、UDP src/dst 双向转发和事件重挂。
- 重建 `s5_s5_udp_on_connect_forward`、`s5_s5_udp_send_connect`、`s5_s5_udp_on_method_resp`、`s5_s5_udp_on_auth_resp`、`s5_s5_udp_on_connect_resp`。
- 重建 `s5_udp_on_forward_dns_resp`：forward TCP socket 创建、connect、事件注册和超时。
- 重建 `s5_s5_udp_on_forward_udp_dns_resp`、`s5_udp_on_auth_resp`、`s5_udp_conn_agent_resp`、`s5_on_connect_forward_timeout`。
- `socks5_udp.c` 达到 16/27，剩余为 UDP-over-TCP 与部分 TUN relay。

## 2026-12-11 续作十：UDP DNS、connect 与 relay_out

- 重建 `s5_udp_on_dns_resp`：IPv4/IPv6 目的地址写入、UDP dst socket 创建、bind、bindtodevice、事件注册、access/count 日志和 NAT 计数。
- 重建 `s5_udp_connect_dst`：UDP src socket、bind、relay 缓冲、源事件注册、成功响应和命令事件移除。
- 重建 `udp_relay_out`：双向 UDP sendto、token bucket 限速、forward header 偏移和缓冲区回收。
- `socks5_udp.c` 达到 5/27 已定义，剩余集中在 `s5_on_udp_relay`、DNS/forward 协商和 TUN relay。

## 2026-12-11 续作九：运行时事件循环与 timer

- 新增 `src/runtime.c`：实现 `ev_add_event`、`ev_del_event` 的 epoll_ctl 封装，以及 `nb_timer_reg`、`nb_timer_del` 的双向链表定时器。
- 把 `nproxy_register_connect_timeout`、`nproxy_cancel_connect_timeout`、`nproxy_s5_register_conn_timer`、`nproxy_s5_cancel_conn_timer`、`nproxy_register_header_timeout`、`nproxy_s5_register_header_timeout` 接到真实 timer 原语。
- 统一 timer callback ABI 为 `(void *ctx, x_timer_event_t *, uint64_t)`。
- `socks5_proxy.c` 达到 10/10；HTTP 入口全量清单 24/26，0 TODO。
- 新增 UDP 入口与 ACL 分流：`s5_on_cmd_udp`、`s5_on_cmd_udp_tun`、`s5_udp_on_auth_acl_resp`、`s5_udp_tun_on_auth_acl_resp`。

## 2026-12-11 续作八：SOCKS5 接收层、HTTP 内联辅助与 UDP 入口

- 补齐 `socks5_proxy.c`：`s5_cmd_resp`、`s5_auth_resp`、`s5_recv`、`s5_on_client_conn_timeout`、`s5_on_auth_resp`、`s5_on_first_byte`；该模块达到 10/10。
- 将 `http_on_request_header` 拆成 `http_handle_header_proxy_authorization`、`http_handle_header`、`http_handle_header_done`，并补 `http_do_resolution_request_line`；HTTP 入口全量清单达到 24/26，0 TODO。
- 重建 UDP 入口 `s5_on_cmd_udp`、`s5_on_cmd_udp_tun`，以及 `s5_udp_on_auth_acl_resp`、`s5_udp_tun_on_auth_acl_resp`。
- `x_target_match.c` 达到 28/28，`x_nat_match.c` 8/8，`token_bucket.c` 4/4，`x_auth.c` 29/29。
- A 口径核心路径达到近似 106/118。

## 2026-12-11 续作七：目标缓存构建器完整化

- 重建 `nb_target_match_init_cache_by_str`、`nb_target_match_init_cache_by_array`、`nb_target_match_init_cache_by_json`、`nb_target_match_insert_cache`。
- 统一 token 解析：`:port`、`#cidr`、`cidr`、域名四类规则；失败时清空缓存。
- `x_target_match.c` 达到 28/28。
- `x_nat_match.c` 达到 8/8，`token_bucket.c` 达到 4/4，`x_auth.c` 达到 29/29。
- 六个关键模块合计 89/90 defined，唯一声明边界为 `nb_forward_member_free`。

## 2026-12-11 续作六：令牌桶、NAT 与目标缓存生命周期

- 重建 `token_bucket_take` / `token_bucket_wait` / `token_bucket_take_udp`；`token_bucket.c` 达到 4/4。
- 重建 `nb_auth_start_verify` / `nb_auth_finish_verify` / `nb_auth_on_ipc_verify_req/resp`、`thread_on_auth_ipc`、`nb_auth_result_msg_fill_forward`、`nb_auth_to_client_close`；`x_auth.c` 达到 29/29。
- 重建 `nb_nat_match_init_cache_by_file`、`nb_nat_match_member_empty/free`、`compare_cb`、`uint32_hash_cb`；`x_nat_match.c` 达到 8/8。
- 重建 `nb_target_match_init_cache_by_file`、`nb_target_match_member_free`、`nb_target_find_or_create_ip_rule_cache`、目录无变化检查及目标规则回调；`x_target_match.c` 达到 24/28。
- 剩余 `x_target_match` 为 `init_cache_by_str/json/array` 与 `insert_cache`。

## 2026-12-11 续作五：认证收尾与令牌桶

- 重建 `nb_auth_start_verify`、`nb_auth_finish_verify`、`nb_auth_on_ipc_verify_req`、`nb_auth_on_ipc_verify_resp`。
- 重建 `thread_on_auth_ipc`，按 IPC type 1..10 分发 auth/ACL/log/verify 消息。
- 重建 `nb_auth_result_msg_fill_forward` 与 `nb_auth_to_client_close`。
- `x_auth.c` 达到 29/29。
- 重建 `token_bucket_take`、`token_bucket_wait`、`token_bucket_take_udp`，使用与参考实现一致的 `last_take + full_time` 虚拟时间算法和原子 CAS。
- `token_bucket.c` 达到 4/4，并新增令牌桶取用/等待/UDP 测试。

## 2026-12-11 续作四：认证 IPC 响应与日志框架

- 重建 `nb_auth_on_ipc_auth_req` / `nb_auth_on_ipc_auth_resp`：worker 侧接收认证结果，回填令牌桶、虚拟 IP、log token、real IP、replace mode、forward、出口网卡和 IP，并触发客户端回调；过期 session 会回送关闭请求。
- 重建 `nb_auth_on_ipc_acl_req` / `nb_auth_on_ipc_acl_resp` 与 `nb_acl_request_msg_free`。
- 重建 `nb_auth_on_ipc_client_close`、`nb_auth_on_ipc_access_log`、`nb_auth_on_ipc_flow_log`、`nb_auth_on_ipc_count_log`。
- 重建认证日志框架：`nb_auth_log_load_config`、`nb_auth_log_init`、`nb_auth_log_check`、`nb_auth_log_free`。
- `x_auth.c` 当前 22/29 已定义，剩余 verify IPC、`x_auth_result_msg_fill_forward`、`x_auth_to_client_close`、`thread_on_auth_ipc`。

## 2026-12-11 续作三：认证启动/完成与服务器生命周期

- 重建 `nb_auth_start_auth` / `nb_auth_finish_auth`：构造 `x_auth_request_msg_t`、复制用户名/密码/目标、检查内网 IP 限制、发送 IPC 请求，并在完成时把结果回送 worker。
- 重建 `nb_auth_start_acl` / `nb_auth_finish_acl`：构造 `x_acl_request_msg_t`、复制 ACL 目标、发送 IPC 请求并回送结果。
- 重建 `nb_server_create`、`nb_server_run`、`nb_server_close`、`on_ev_loop`，补齐 x_server 生命周期。
- 新增 `tools/recovery_status.py` 的 `DECL/TODO` 统计口径，当前全量清单约 115 defined / 49 declared-only / 781 TODO。

## 2026-12-11 续作二：上游链与 DNS 回调

- HTTP/SOCKS5 客户端都补齐了 DNS 回调：`s5_on_dns_resp`、`s5_domain_in_ads`、`http_on_dns_resp`、`http_domain_in_ads`。
- SOCKS5 TCP 入口达到 15/15：包括 SOCKS5/HTTP 上游连接、方法协商、用户名密码认证、CONNECT 应答解析、超时和 agent 回调。
- HTTP 入口补齐 SOCKS5/HTTP 上游链：`http_s5_on_connect_forward`、`http_s5_send_connect`、`http_s5_on_method_resp`、`http_s5_on_auth_resp`、`http_s5_on_connect_resp`、`http_http_on_connect_forward`、`http_http_on_resp`。
- 补齐 `http_cmd_resp`、`http_on_get_header_timeout`、`http_on_first_byte`、`http_on_connect_dst_timeout`。
- 补齐 `x_auth.c` 消息释放和 ACL 生命周期：`nb_auth_request_msg_free`、`nb_auth_result_msg_free`、`nb_auth_acl_init/check/free`。
- 统一 `x_*` 实现命名：静态辅助函数也按 `nb_*` 命名，例如 `nb_target_rule_add_node`、`nb_target_match_add_port_cache`、`nb_target_match_add_ip_rule_cache`、`nb_auth_local_do_auth_callback`。
- 新增 `tools/recovery_status.py`，按参考符号列出 `ref -> nb_` 映射并标记 `OK / DECL / TODO`，用于持续统计剩余能力。

## 命名约定

- 参考二进制中的 `x_*` 函数符号保持不变，便于继续用 DWARF/反汇编工具复核。
- 本仓库 C 实现中所有自研 `x_*` 函数统一改为 `nb_*`（去掉 `x_`，加 `nb_`），例如 `x_target_match_in_cache` → `nb_target_match_in_cache`、`x_server_load_ini_auth_config` → `nb_server_load_ini_auth_config`。
- 非 `x_*` 的模块函数（`s5_*`、`http_*`、`dict*`、`ini_*`、`nproxy_*` 等）保持原名，避免把协议/运行时边界名称与项目命名混在一起。

## 2026-12-11 逆向恢复续作

### 配置

- 完整重建 `x_server_load_ini_auth_config`：按 `auth0..authN` 遍历，解析 `local`、`remote`、`jaguar`、`forward` 四种认证后端。
- 重建 remote 服务器列表拆分（`server_ip` / `server_port` 逗号数量必须一致）、`use_virtual_ip`、`no_merge`、`no_whitelist`、`trans_type`、`pool_size`、`bind_addr`、超时/重试、`stick_key` 正则、出口网卡与出口 IP 轮换参数。
- 重建 forward 后端：`ip2location`、`resource`、`resource_file`、`userN`、`rate_limitN`、`conn_limitN`、`forwardN`；保留 `resource=2` 跳过本地用户、以及 `user_num` 比实际用户多一个空槽的参考行为。
- 重建 `x_server_parse_forward_url`：支持 `http://`、`https://`、`socks5://`、`jaguar://` 与 `user:pass@host:port`。
- 重建 `authN_reportlog`、`authN_flowlog`、`authN_statslog`、`authN_detaillog`、`authN_countlog`、`authN_flowreport`、`authN_statsreport` 配置加载。
- 补齐 `x_config_auth_t` 的 504 字节布局、`x_config_server_t`、remote/forward/log 结构体 ABI 静态断言。

### HTTP

- 重建 `http_on_request_header`：增量读取请求头，跳过 `Proxy-Connection`，解析 `Proxy-Authorization: Basic ...` 并拆分用户名/密码。
- 请求头结束后按方法选择默认端口（CONNECT=443，其余=80），去掉 Host 末尾的点，写入 `acl_match.target_host/target_ip/target_port`，移除客户端读事件后进入认证或免认证回调。

### SOCKS5

- 重建 `s5_on_cmd_connect`：IPv4 请求写入 `dst_addr` 与 `acl_match.target_host/target_ip/target_port`；域名请求保留原始域名字节、端口和 IPv6 目的地址槽位，再按 `auth_by_target` 选择认证或 ACL 回调。
- 修正 `s5_cmd_resp` ABI：参考实现为 `(client, rep, atyp, bnd_addr, bnd_port)`，版本字节固定为 `5`，不再由调用方传入。此前所有 SOCKS5 应答调用因此存在参数错位。
- 重建 `s5_on_auth_acl_resp`：认证/ACL 成功后取消旧 DNS 查询，按 direct 规则、forward 主机或 ads 规则选择 `s5_on_dns_resp` / `s5_domain_in_ads` 回调，并设置转发端口。

### 服务启动

- 重建 `nb_server_start`（参考符号 `x_server_start`）：全局令牌桶、QPS 限速配置、线程数组分配与全局配置复制、local/remote/jaguar/forward 认证对象创建、`do_load_config`/`need_start`/`do_init` 顺序，以及多线程启动。
- `work_thread_start`、事件循环和线程运行时仍以明确命名的 ABI 占位表示。

### 规则解析

- 重建 `x_target_match_fill_cache_by_file` 及其辅助函数。
- 支持 `:8000 - 8002` 端口范围、`#10.0.0.0/8` 与 `10.0.0.0/8` IPv4 CIDR、以及普通域名规则。
- 重建 `x_nat_match_fill_cache_by_file`：`src_ip:nat_ip` 文本映射，复用参考实现的宽松 IPv4 解析（四个点分数字段、不检查 octet 上限）。
- 重建域名后缀树：每个节点只保存一个标签；`any=1` 表示后缀通配，`leaf=1` 表示精确域名。
- 修正 `x_target_match_in_cache` 的域名遍历：按右侧标签逐级下钻，最左标签单独查询，而不是用完整域名直接查询。该修正是本次规则解析测试发现的参考实现细节。

### 验证

- 通过 GCC 16.2.0 `-std=c11 -Wall -Wextra -Werror -fsyntax-only`。
- 新增 `tests/test_config` 的 remote/forward/jaguar 分支断言。
- 新增 `tests/test_match`：端口范围、CIDR、精确域名、后缀通配域名与非命中用例。

## 命名

- 旧品牌标识统一为 `n-proxy`。
- 旧的生成物式文件后缀改为简洁的模块名：
  - `auth_local.c`
  - `match.c`
  - `token_bucket.c`
  - `http_core.c`
  - `socks5.c`
  - `config.c`
  - `n_proxy.h`
- 辅助符号统一为 `nproxy_*`，宏统一为 `N_PROXY_*`。
- 配置节统一读取 `[n-proxy]`；部署时需要把旧节名迁移为 `[n-proxy]`。
- 协议字段 `Proxy-Authorization`、`Proxy-Connection`、`proxy_host` 保持不变，因为它们属于外部协议或现有接口，改名会直接破坏兼容性。

## 修复

### 配置

- 配置加载只接受新的 `[n-proxy]` 节，避免新旧命名同时生效。
- 本地用户解析失败时释放已分配字符串和用户数组，避免半加载状态与内存泄漏。
- 用户名、密码、出口网卡和 IPv6 地址必须全部解析成功才接受整组用户。

### 本地认证

- 认证用户名或密码复制失败时不再返回“成功但无令牌桶”的结果。
- 会话缓存写入失败时返回内部错误。
- 用户配置加载失败会删除本批次已插入的账号并释放字符串，避免部分成功。
- 空数据库、空会话缓存和闭连接路径增加保护。

### 规则热加载

- 目录规则检查增加前缀长度校验，避免越界读取。
- 拼接目录和文件名时检查截断，避免把截断路径当作有效规则文件。
- 缓存字典为空或域后缀节点缺失时安全回退，不继续解引用空指针。

### 网络状态

- `event_handler` 改为真实的 `event_data_t *` 函数指针 ABI，移除不一致的 `void *` 强制转换。
- HTTP 与 SOCKS5 的非阻塞和 `CLOEXEC` 设置失败时立即关闭 socket。
- SOCKS5 IPv4 绑定失败后补齐客户端关闭路径。
- SOCKS5 IPv6 出口地址绑定路径补齐。
- HTTP 目标写入失败不再被忽略。

### 令牌桶

- 拆分到独立 `token_bucket.c`。
- 保留参考实现的微秒填充时间语义。
- 大容量乘法使用饱和处理，避免 `uint64_t` 溢出。

## 验证

已通过：

```text
gcc -std=c11 -Wall -Wextra -Werror -Wno-unused-function \
  -fsyntax-only -Iinclude \
  src/config.c src/match.c src/token_bucket.c \
  src/auth_local.c src/http_core.c src/socks5.c
```

并运行：

- `tests/test_token_bucket`：零速率、正常速率、空指针和整数溢出。
- `tests/test_config`：新配置节、`[authN]` 本地用户、单用户限速、出口网络字段。

结构体大小和关键偏移继续由 `n_proxy.h` 中的 C11 静态断言保护。
