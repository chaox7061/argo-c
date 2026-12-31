# argo-c — argo-rust 的纯 C 实现

[chaox7061/argo-rust](https://github.com/chaox7061/argo-rust) v1.4 的完整 C11
移植：Cloudflare Tunnel (Argo) 客户端，HTTP/2 only，角色反转（ ourselves 作
HTTP/2 server，边缘主动开 stream）。

## 功能

与 Rust v1.4 对应的全部功能：

- Token 解析（base64 + JSON）、UUID 工具
- DNS SRV 边缘发现（`_v2-origintunneld._tcp.argotunnel.com`）
- TCP + TLS 到边缘（SNI `h2.cftunnel.com`，内嵌 Cloudflare Origin CA），ALPN `h2`
- HTTP/2 server 角色反转（nghttp2），HA 多连接、重连退避、ping 保活
- 控制流 Cap'n Proto RPC：Bootstrap / registerConnection / Finish /
  unregisterConnection（手写最小子集，与 Rust 版字节级一致）
- 数据面：HTTP/WebSocket 请求转发到本地 HTTP/1.1 origin，
  `Cf-Cloudflared-Response-Headers` 序列化，WS 101→200 映射
- 内置 VLESS-over-WebSocket 服务（`--uuid` + `--ws-path`）
- 内置 XHTTP packet-up 服务（`--xhttp-path`，GET download + POST upload、
  乱序重排、全局 16MB 上传预算）
- 远程配置下发应答、echo 模式、SIGINT/SIGTERM 优雅注销

未实现（与 Rust v1.4 同）：TCP/UDP 隧道数据面（TCP kind 流直接回 502 而不是
像 Rust PoC 那样错误地转发 HTTP 头）。

## 依赖

- nghttp2（HTTP/2）
- OpenSSL（TLS）
- pthread

Debian/Ubuntu：`apt install libnghttp2-dev libssl-dev`

## 构建

```
make            # 产出 argo-c、run_tests、dump
make test       # 单元测试（与 Rust 单测相同的测试向量）
```

头文件/库不在系统默认路径时：

```
make DEP_INC=-I/opt/include DEP_LIB=-L/opt/lib
```

## 用法

```
./argo-c --token <TUNNEL_TOKEN> --forward 127.0.0.1:18081
# 或内置 VLESS 服务（单进程，无需本地 origin）：
./argo-c --token <TUNNEL_TOKEN> --uuid <UUID> --ws-path /SECRET
# 本地测试用（跳过边缘证书校验，搭配 test_edge.py 的模拟边缘）：
./argo-c --token <TOKEN> --edge 127.0.0.1:17844 --insecure ...
```

参数与 Rust 版一致，另外增加 `--insecure`（仅本地测试）。

## 验证

- `make test`：118 项检查全过，测试向量与 Rust 单测一致
  （RFC 6455 向量、DNS 合成应答包等）
- 差异测试：`dump` 输出的 bootstrap/register/unregister/finish 四条消息与
  Rust 原实现**逐字节相同**
- 端到端（`python3 test_edge.py`，需要 `pip install h2`）：用 Python h2 模拟
  边缘 + 本地 origin，14 项检查全过——ALPN、控制流注册、HTTP 转发与响应头
  序列化、WS 101→200、SIGTERM 优雅注销
- 端到端 VLESS（`python3 test_vless.py`）：5 项检查全过——WS 升级响应、
  VLESS 头解析、目标连接、VLESS 响应帧
- ASan + UBSan：端到端测试全程无内存错误、无未定义行为
- gcc `-Wall -Wextra`：零警告

## 与 Rust 版的实现差异

1. **线程模型**：Rust 用单线程 tokio current_thread + async task；C 版每条
   HA 连接一个会话线程（拥有 nghttp2 session），每个数据流一个 worker 线程，
   通过锁 + 唤醒 pipe 协作。出站走 nghttp2 data provider 拉模式，流控由
   nghttp2 自动处理。
2. **capnp 分段表头**：`((segs + 2) / 2) * 8`，修复 Rust 版偶数 segment 数
   下少算 8 字节的问题；并为帧长度计算加了 segment 数上限。
3. **`random_uuid`** 失败返回错误，不静默生成全零 UUID。
4. **预算守卫**：Rust 的 RAII `UploadGuard` 在 C 中改为显式
   `guard_release()`（内部带锁，多 worker 线程安全）。
5. **TCP kind 流**直接回 502，不转发。
6. 优雅关机时会调用 `SSL_shutdown` 刷新并发送 close_notify。

## 已知限制

- XHTTP 内置服务未覆盖自动化端到端测试（逻辑单测已覆盖重排与预算），建议
  上机实测。
- 出站数据通过 provider 拉取，单个流的出站队列无硬上限（受流控约束）。
- 未在真实 Cloudflare 边缘验证（需要真实隧道 token）。
