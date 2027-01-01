# argo-c — argo-rust 的纯 C 版

将 [chaox7061/argo-rust](https://github.com/chaox7061/argo-rust) v1.4 的核心协议逻辑
移植到纯 C11，并与 Rust 原实现做字节级差异测试。

完整客户端：网络层在 `main.c`（单线程 poll 事件循环 + mbedTLS + nghttp2，
HTTP/2 服务端角色反转、HA 多连接、重连退避、SIGTERM 注销、内置 VLESS
WS/XHTTP packet-up + 16MB 全局上传预算），功能对齐 argo-rust v1.5。
静态 musl 二进制 amd64 约 688KB / arm64 约 672KB，hk01 空闲 RSS 约 512KB。

v1.1：修复连接关闭时回调内同步 teardown 的 UAF/double-free——edge_close
改为只标记 close_pending，主循环在 nghttp2 mem_recv/mem_send 返回后统一
teardown；假边缘 ASan 复现 RST 控制流 / 控制流坏 DATA / END_STREAM /
GOAWAY 四条路径，修复后全部干净并自动重连。

v1.2：XHTTP 上传预算 held 守卫合并（排空 >64 包不再少算）、seq 距离
上限（>next+30 拒绝）与严格 seq 解析（拒空/符号/空格/溢出）、q_push
返回值全检查（OOM 关流/关会话/关连接，不再静默丢数据）、IP 字面量
目标跳过 getaddrinfo（域名仍同步解析）。

v1.3：借鉴外部审计版——XHTTP 重复 pending seq 首包优先（重传不得改写
已接受字节）、pending 窗口满前置拒绝（只拒该 POST、next 仍可排空）、
seq=UINT64_MAX 拒绝防 next++ 回绕、guard_grow 空指针/溢出检查。


v1.4：借鉴外部审计版——mbedTLS ssl_write WANT_* 后同长度重试
（tls_pending，防未加密字节被报已发送）、h2out 有界 64KB、WS/FORWARD
流窗口背压（目标排空后才还窗口）、半关闭等上行排空、WS 控制帧错误
路径泄漏修复、psa_crypto_init（TLS 1.3）、边缘地址连续失败后重新
发现、安装脚本 systemctl 升级重启。

v1.5：安装脚本可选第 4 参数 HOSTNAME，打印 WS/XHTTP 节点链接。

v1.6：外部审计三项修复——退出注销先 flush 再等（此前消息留在
control 队列里、退出判断只看 h2out，注销发不出去）；XHTTP 上传
预算按每次 send 字节数释放（此前队列不完全排空就不释放，慢目标
持续上传会耗尽 16MB 预算、之后所有会话 503）；--forward 请求头
动态拼接（此前固定 1200 字节行缓冲截断长 Cookie 并丢 CRLF）。

## 模块

| 文件 | 对应 Rust 模块 | 内容 |
|---|---|---|
| `token.c` | `src/token.rs` | base64、JSON 字段提取、token/UUID 解析 |
| `capnp.c` | `src/capnp.rs` | Cap'n Proto 单段构造器 + 多段读器 |
| `rpc.c` | `src/rpc.rs` | Bootstrap/Call/Register/Finish 消息、Return 解析 |
| `dns.c` | `src/dns.rs` | DNS SRV 查询构造与应答解析 |
| `sha1.c` | (ring SHA1) | 手写 SHA1，用于 WebSocket accept |
| `vless.c` | `src/vless.rs` | WS 帧编解码、VLESS 头解析（纯逻辑部分） |
| `xhttp.c` | `src/xhttp.rs` | 乱序重排、上传预算守卫（显式 release 代替 RAII） |
| `main.c` | `src/main.rs` + serve 层 | TLS/h2/事件循环/HA/重连/VLESS WS+XHTTP serve |
| `ca_certs.h` | `assets/ca*.der` | Cloudflare Origin CA 证书（内嵌） |

`test_main.c` 是移植自 Rust 单元测试的测试向量，`dump.c` 用于差异测试的消息导出。

## 验证结果

- `make test`：122 项检查全部通过，测试向量与 Rust 单元测试一致
  （RFC 6455 accept 向量、RFC 6455 masking 示例、DNS 合成应答包等）
- 差异测试：`dump` 与 Rust 原实现对同一固定输入输出的
  bootstrap / register / unregister / finish 四条消息**逐字节相同**
- ASan + UBSan：无内存错误、无未定义行为
- gcc 14 `-Wall -Wextra`：零警告

## 与 Rust 版的几处有意差异

1. `capnp_framed_len` / `cr_parse` 的分段表头长度采用 `((segs + 2) / 2) * 8`
   （正确值），修复了 Rust 版偶数 segment 数下少算 8 字节的问题；
   并为 `capnp_framed_len` 加了 segment 数上限。
2. `random_uuid` 失败返回错误，而不是静默生成全零 UUID。
3. `UploadGuard` 的 RAII 改为显式 `guard_release()`——C 中没有析构函数，
   调用方必须保证每个分支都 release。

## 构建

```
make          # 构建 run_tests 和 dump
make test     # 运行测试
./scripts/build.sh  # 静态 musl 构建（下载 mbedTLS+nghttp2，校验 sha256）
```
