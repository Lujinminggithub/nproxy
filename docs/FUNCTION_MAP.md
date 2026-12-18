# n-proxy 4.5 函数重建清单

地址均为原始 ELF 虚拟地址。源码行号来自 `.debug_line`，二进制中原构建路径为 `/root/code/n-proxy-server/src`。

> 表中的“原函数”列保留参考二进制符号（仍为 `x_*`），便于直接查询二进制。本仓库 C 实现函数统一使用 `nb_*`：`x_*` 前缀被去掉，例如 `x_auth_local_create` → `nb_auth_local_create`。

## 已落地为 C 代码

| 原函数 | 地址 | 大小 | 参考模块 | 实现文件 | 置信度 |
| --- | ---: | ---: | --- | --- | --- |
| `x_auth_local_create` | `0x4274e0` | `0x163` | `x_auth_local.c:302` | `auth_local.c` | 高 |
| `x_auth_local_do_load_config` | `0x426f30` | `0x4a1` | `x_auth_local.c:91` | `auth_local.c` | 高 |
| `x_auth_local_do_check` | `0x4268e0` | `0x10e` | `x_auth_local.c:116` | `auth_local.c` | 高 |
| `x_auth_local_do_init` | `0x426750` | `0x9` | `x_auth_local.c:109` | `auth_local.c` | 高 |
| `x_auth_local_do_free` | `0x426760` | `0x41` | `x_auth_local.c` | `auth_local.c` | 高 |
| `x_auth_local_do_client_close` | `0x426730` | `0x19` | `x_auth_local.c` | `auth_local.c` | 高 |
| `x_auth_local_do_count_log` | `0x4267b0` | `0x61` | `x_auth_local.c` | `auth_local.c` | 高 |
| `x_auth_local_do_flow_log` | `0x426820` | `0xb9` | `x_auth_local.c` | `auth_local.c` | 高 |
| `x_auth_local_do_acl` | `0x4269f0` | `0x172` | `x_auth_local.c:231` | `auth_local.c` | 高 |
| `x_auth_local_do_auth` | `0x4273e0` | `0xf1` | `x_auth_local.c:195` | `auth_local.c` | 高 |
| `x_auth_local_do_auth_callback` | `0x426b70` | `0x3bb` | `x_auth_local.c:141` | `auth_local.c` | 高 |
| `token_bucket_init` | `0x41ced0` | `0x30` | `token_bucket.c:9` | `token_bucket.c` | 高 |
| `x_target_match_in_cache` | `0x44edd0` | `0x1a7` | `x_target_match.c:844` | `match.c` | 高 |
| `x_target_match_member_empty` | `0x44ef80` | `0x91` | `x_target_match.c:1052` | `match.c` | 高 |
| `x_target_match_check` | `0x4517a0` | `0xd1a` | `x_target_match.c:969` | `match.c` | 中高 |
| `x_nat_match_in_cache` | `0x440810` | `0x31` | `x_nat_match.c:93` | `match.c` | 高 |
| `x_nat_match_check` | `0x440850` | `0x283` | `x_nat_match.c:101` | `match.c` | 高 |
| `http_on_request_line` | `0x40bba0` | `0x1f8` | HTTP core:1062 | `http_core.c` | 高 |
| `http_on_auth_resp` | `0x40a480` | `0x4c6` | HTTP core:868 | `http_core.c` | 中高 |
| `http_do_conn_dst` | `0x40a990` | `0x40b` | HTTP core:669 | `http_core.c` | 中高 |
| `http_on_connect_dst` | `0x409410` | `0x601` | HTTP core:203 | `http_core.c` | 中高 |
| `s5_on_handshake` | `0x4162e0` | `0x264` | SOCKS5 core:56 | `socks5.c` | 高 |
| `s5_on_auth` | `0x416550` | `0x1f0` | SOCKS5 core:173 | `socks5.c` | 高 |
| `s5_on_request` | `0x4166f0` | `0x340` | SOCKS5 core:254 | `socks5.c` | 高 |
| `s5_do_conn_dst` | `0x417b70` | `0x4b8` | `socks5_tcp.c:475` | `socks5.c` | 高 |
| `s5_on_connect_dst` | `0x416d20` | `0x3ed` | `socks5_tcp.c:44` | `socks5.c` | 高 |
| `x_server_load_ini_global_config` | `0x441580` | `0x1a4` | `x_server_config.c:828` | `config.c` | 高 |
| `[authN]` 本地分支（从 `x_server_load_ini_auth_config` 拆出） | `0x445290` 起 | 约 `0x300` | `config.c` | `x_config_auth_load_ini_local()` | 高 |
| `x_server_load_ini_auth_config` | `0x444eb0` | `0x29c2` | `x_server_config.c:556` | `config.c` | 高 |
| `x_server_load_ini_fill_servers` | `0x4412a0` | `0x28c` | `x_server_config.c:249` | `config.c` | 高 |
| `x_server_parse_forward_url` | `0x444960` | `0x550` | `x_server_config.c:69` | `config.c` | 高 |
| `x_server_load_ini_auth_log_config.part.0` | `0x4434d0` | `0x2a3` | `x_server_config.c:480` | `config.c` | 高 |
| `x_server_load_ini_auth_log_report_config` | `0x441730` | `0x60f` | `x_server_config.c:508` | `config.c` | 高 |
| `x_target_match_fill_cache_by_file.part.0` | `0x44f020` | `0x84c` | `x_target_match.c:308` | `match.c` | 高 |
| `x_target_match_add_port_cache` | `0x44e0a0` | `0x17c` | `x_target_match.c:191` | `match.c` | 高 |
| `x_target_match_add_ip_rule_cache` | `0x44e730` | `0x5b5` | `x_target_match.c:263` | `match.c` | 高 |
| `x_target_rule_add_node.part.0` | `0x44e510` | `0x211` | `x_target_match.c:155` | `match.c` | 高 |
| `x_target_rule_node_add_cache` | `0x44e220` | `0x2e3` | `x_target_match.c:113` | `match.c` | 高 |
| `x_nat_match_fill_cache_by_file.part.0` | `0x440050` | `0x472` | `x_nat_match.c:28` | `match.c` | 高 |
| `http_on_request_header` | `0x40b680` | `0x51d` | `HTTP core:1016` | `http_core.c` | 高 |
| `s5_on_cmd_connect` | `0x418b50` | `0x2b1` | `socks5_tcp.c:709` | `socks5.c` | 高 |
| `s5_on_auth_acl_resp` | `0x418950` | `0x1f6` | `socks5_tcp.c:668` | `socks5.c` | 高 |
| `s5_on_connect_dst_timeout` | `0x416c70` | `0xa3` | `socks5_tcp.c:22` | `socks5.c` | 高 |
| `s5_s5_on_connect_forward` | `0x417110` | `0x176` | `socks5_tcp.c:444` | `socks5.c` | 高 |
| `s5_http_on_connect_forward` | `0x417290` | `0x25b` | `socks5_tcp.c:196` | `socks5.c` | 高 |
| `s5_domain_in_ads` | `0x4174f0` | `0x243` | `socks5_tcp.c:634` | `socks5.c` | 高 |
| `s5_s5_send_connect` | `0x417740` | `0x17e` | `socks5_tcp.c:327` | `socks5.c` | 高 |
| `s5_s5_on_method_resp` | `0x4178c0` | `0x1c9` | `socks5_tcp.c:396` | `socks5.c` | 高 |
| `s5_s5_on_auth_resp` | `0x417a90` | `0xde` | `socks5_tcp.c:371` | `socks5.c` | 高 |
| `s5_on_dns_resp` | `0x418030` | `0x264` | `socks5_tcp.c:595` | `socks5.c` | 高 |
| `s5_s5_on_connect_resp` | `0x4182a0` | `0x351` | `socks5_tcp.c:255` | `socks5.c` | 高 |
| `s5_http_on_resp` | `0x418600` | `0x2d8` | `socks5_tcp.c:120` | `socks5.c` | 高 |
| `s5_tcp_conn_agent_resp` | `0x4188e0` | `0x70` | `socks5_tcp.c:244` | `socks5.c` | 高 |
| `http_cmd_resp` | `0x409240` | `0xe3` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_on_get_header_timeout` | `0x409330` | `0x22` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_on_connect_dst_timeout` | `0x409360` | `0xa2` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_s5_on_connect_forward` | `0x409a20` | `0x179` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_domain_in_ads` | `0x409ba0` | `0x213` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_http_on_connect_forward` | `0x409dc0` | `0x226` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_s5_send_connect` | `0x409ff0` | `0x169` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_s5_on_method_resp` | `0x40a160` | `0x179` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_s5_on_auth_resp` | `0x40a2e0` | `0xae` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_on_dns_resp` | `0x40ada0` | `0x29d` | `http_proxy.c:786` | `http_core.c` | 高 |
| `http_http_on_resp` | `0x40b040` | `0x309` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_s5_on_connect_resp` | `0x40b350` | `0x2e1` | `http_proxy.c:??` | `http_core.c` | 高 |
| `http_on_first_byte` | `0x40bda0` | `0x13a` | `http_proxy.c:1119` | `http_core.c` | 高 |
| `on_ev_loop` | `0x440b50` | `0x1e` | `x_server.c:185` | `server.c` | 高 |
| `x_server_create` | `0x440b70` | `0xe1` | `x_server.c:20` | `server.c` | 高 |
| `x_server_close` | `0x4410a0` | `0x101` | `x_server.c:116` | `server.c` | 高 |
| `x_server_run` | `0x4411b0` | `0x17` | `x_server.c:150` | `server.c` | 高 |
| `x_auth_request_msg_free` | `0x41f2d0` | `0x41` | `x_auth.c:20` | `auth.c` | 高 |
| `x_auth_result_msg_free` | `0x41f320` | `0x89` | `x_auth.c:39` | `auth.c` | 高 |
| `x_auth_acl_init` | `0x421000` | `0x1b0` | `x_auth.c:600` | `auth.c` | 高 |
| `x_auth_acl_check` | `0x4211b0` | `0x39` | `x_auth.c:615` | `auth.c` | 高 |
| `x_auth_acl_free` | `0x4211f0` | `0x29` | `x_auth.c:623` | `auth.c` | 高 |
| `x_server_start` | `0x440c60` | `0x435` | `src/x_server.c:31` | `server.c` | 中高 |

## 已重建签名和语义，但函数体尚未完整落地

| 原函数 | 地址 | 大小 | 当前结论 |
| --- | ---: | ---: | --- |
| `main` | `0x401ca0` | `0x4f4` | 解析 `-c/-d`，注册信号，初始化内存，创建/加载/启动/运行/关闭 server |
| `x_server_create` | `0x440b70` | `0xe1` | `calloc` server、`srand(time)` |
| `x_server_load_config` | `0x449aa0` | `0x37eb` | 根据扩展名选择 INI/JSON，再进入 `x_server_load_ini_config` |

准确地址可由工具查询：

```powershell
python tools\dwarf_inspect.py artifacts\n-proxy-reference x_server_start --functions
python tools\disasm_function.py artifacts\n-proxy-reference x_server_start
```

## 关键结构体

### `x_client_t`

大小为 `2056` 字节，关键偏移：

| 偏移 | 字段 |
| ---: | --- |
| `0x08` | `x_server_t *server` |
| `0x10` | `work_thread_t *thread` |
| `0x18` | `x_dns_query_t *dns_query` |
| `0x20` | `uint64_t session` |
| `0x30` | `ngx_str_t username` |
| `0x40` | `ngx_str_t password` |
| `0x50` | `x_target_t acl_match` |
| `0x68` | `in_addr_t virtual_ip` |
| `0x90/0x98` | 上/下行令牌桶 |
| `0x110` | `sockaddr_in dst_addr` |
| `0x1f0` | `sockaddr_storage dst_addr_ipv6` |
| `0x2a8` | 出口网卡名 |
| `0x2b8` | IPv4 出口地址 |
| `0x2bc` | IPv6 出口地址 |
| `0x3f0/0x468` | 上行/下行 relay |
| `0x4e0/0x660` | 请求/响应 HTTP parser |
| `0x7e8` | 上游 forward |
| `0x7f0` | 当前需要接收的剩余字节 |
| `0x7f4` | IPv6 标志 |
| `0x7f6` | 监听协议 |
| `0x7f7` | UDP 标志 |

### 本地认证

`x_auth_local_t` 大小为 `896` 字节：

| 偏移 | 字段 |
| ---: | --- |
| `0x0` | `x_auth_base_t base` |
| `0x360` | `x_config_auth_t *conf` |
| `0x368` | `dict *user_db` |
| `0x370` | `dict *session_cache` |
| `0x378` | 上次输出缓存统计的时间 |

`x_auth_user_info_t` 大小为 `120` 字节，令牌桶分别位于 `0x20` 和 `0x38`，出口网卡位于 `0x50`，IPv4/IPv6 出口位于 `0x60/0x64`。

### 规则集

`x_target_ruleset_t` 大小为 `336` 字节：

| 偏移 | 字段 |
| ---: | --- |
| `0x0` | `filename[256]` |
| `0x100` | `prefix[16]` |
| `0x110` | `prefix_len` |
| `0x114` | `is_dir` |
| `0x115` | `need_check` |
| `0x118` | 上次检查时间 |
| `0x120` | 文件修改时间 |
| `0x128` | 目录 `st_nlink` |
| `0x130` | 文件缓存 |
| `0x138` | 域名后缀树 |
| `0x140` | 端口集合 |
| `0x148` | IP 规则链表 |

`x_nat_ruleset_t` 大小为 `288` 字节，核心字段为 `filename[256]`、`is_init`、检查时间、修改时间和 `nat_cache`。

## 关键控制流证据

### 本地认证装载

`x_auth_local_do_load_config` 对每个 `x_config_auth_local_user_t`：

1. 分配 `120` 字节用户对象。
2. 复制用户名和密码。
3. 调用两次 `token_bucket_init(user, rate_limit << 10, rate_limit << 11)`。
4. 可选复制出口网卡和 IP。
5. `dictAdd(user_db, &user->uname, user)`。

任一复制或插入失败即返回失败；重复用户名也按失败处理。

### `merge_rate_limit`

认证成功回调中，如果 `conf->config.local.merge_rate_limit` 为真：

```c
result->bucket_up = &info->bucket_up;
result->bucket_down = &info->bucket_up;
```

否则上下行分别引用两个独立令牌桶。这是账号合并限速行为的根因之一。

### SOCKS5 方法选择

确认顺序不是客户端列表顺序：

```c
if (offered(USER_PASS))
    select(USER_PASS);
else if (offered(NO_AUTH))
    select(NO_AUTH);
else
    reject(0xff);
```

### 域名匹配

后缀树按标签从右向左遍历。例如 `a.b.example` 依次查询 `example`、`b`、`a`，每个节点只保存一个标签；任一层后缀节点 `any=1` 时立即命中；最左标签节点 `any` 或 `leaf` 为真也命中；否则空子字典表示精确规则命中。规则文件使用 `:80 - 90` 表示端口范围、`#10.0.0.0/8` 或 `10.0.0.0/8` 表示 IPv4 CIDR、其他行表示域名规则。

## 后续重建优先级

1. SOCKS5 ACL/DNS 回调与 TCP 上游连接。
2. HTTP 转发链选择、上游响应与 DNS 回调。
4. UDP ASSOCIATE、UDP TUN 与 HTTP/SOCKS5/Jaguar 上游状态机。
