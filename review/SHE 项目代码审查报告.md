# SHE 项目代码审查报告

Dec 9, 2026 · @Ming

## 概况

结论：SHE 的核心 HTTP 引擎能正常运行，但认证可被绕过、管理接口没有鉴权，约 100 个 `mod_*` 模块只是模拟数据。

- 项目：C11 单进程 epoll 静态文件服务器（约 3.6 万行 C，140 个 `.c` 文件），外加 React + Express 的 Studio 控制台。
- 真实可用部分：核心引擎约十来个文件。
- 测试：214 条单元断言全部通过，ASAN/UBSAN 无报错；覆盖范围仅限单元测试，不含运行中的服务。
- 方法：把 `c_server` 从源码编译后运行，用 curl/nc 实测；标“实测”的结论经过运行验证，标“读代码”的仅为静态阅读。
- 仓库：`yuolrui/SHE`，当前只有一个提交 “feat: add Phase 40 modules”。

## P0 安全问题

五个问题都能在不改代码的情况下直接利用，应最先修。

| # | 问题 | 位置 | 验证 | 说明 |
| --- | --- | --- | --- | --- |
| 1 | 认证硬编码后门 | `mod_auth.c:145` | 实测 | `demo:she_demo` 永远能通过认证。配置为空时回退到默认口令 `she_secret123`（`mod_auth.c:141`），该口令同时写在 `she.conf` 里，并被 Dockerfile 的 `COPY . .` 打进镜像。 |
| 2 | 用虚拟主机绕过认证 | `mod_auth.c`、`mod_vhost.c` | 实测 | 带 `Host: secure.local` 请求 `/`，无需凭据即返回 200。vhost 把文档根切到 `./www/secure`，而认证只按 URI 前缀 `/secure/` 判断。认证应基于最终落到的文件路径。 |
| 3 | Studio 控制面无鉴权 | `server.ts` | 读代码 | 监听 `0.0.0.0`，没有登录。`POST /api/c-server/config` 可任意改写 `she.conf`，`/compile` 执行 `make`，启动时还会执行 `apt-get install`；`/start`、`/stop`、`/benchmark`、`/download` 同样开放。 |
| 4 | 会改变状态的端点未鉴权 | `mod_self_heal`、`mod_raft`、`mod_pqc` 等 | 实测 | `/self-heal/reload`、`/raft/propose`、`/pqc/encapsulate` 以及各类 `-status` 端点都是匿名 200。 |
| 5 | Basic Auth 跑在明文 HTTP 上 | `she.conf`、`mod_auth.c` | 实测 | 配置里 `ssl.enable=1`，但明文 HTTP 能正常访问，密码明文传输。口令比较用 `strcmp`，不是常量时间。 |

## P1 HTTP 引擎正确性

引擎在 Range、管线化、头部校验和限流内存上存在缺陷，目前都不会直接导致越权，但会造成错误响应或资源耗尽。

| # | 问题 | 验证 | 说明 |
| --- | --- | --- | --- |
| 1 | Range 处理错误 | 实测 | `bytes=5-2` 返回 206，按代码 `range_len` 为 -2，会生成负的 `Content-Length`；`bytes=-0` 返回 206 且内容是整个文件。 |
| 2 | HTTP 管线化被丢弃 | 实测 | 一次发两个请求只回了一个响应，因为 `she_connection_reset` 清空了读缓冲。 |
| 3 | 头部和 Content-Length 校验太松 | 实测 | 超过 64 个头被静默丢弃仍返回 200，应返回 431；`Content-Length: abc` 也返回 200（`atoll` 无校验）。 |
| 4 | 请求走私检查不完整 | 实测 + 读代码 | 只拒绝 `Transfer-Encoding` 与 `Content-Length` 同时出现，单独的 TE 会放行（实测）。POST 被 405 拒绝时不读 body 也不关闭连接，keep-alive 下 body 可能被当成下一个请求（读代码，未实测）。 |
| 5 | 限流表只增不减 | 读代码 | 新 IP 的记录一直不淘汰，只在退出时释放，内存随 IP 数增长。整个服务只支持 IPv4（`sockaddr_in` / `AF_INET`）。 |
| 6 | `validate_uri` 误杀 | 读代码 | 用子串匹配 `/..`，会误杀 `/..foo` 这样的合法路径。真正的路径穿越防护由 `sanitize_path` 完成。 |
| 7 | 编译警告 | 实测 | `mod_indexfile.c:40` 有 `-Wformat-truncation`，2049 字节写入 2048 的缓冲。 |

## P2 架构与工程

最大的工程问题是大量模拟模块与真实功能混在一起，且同一份清单手工维护多处。

| # | 问题 | 验证 | 说明 |
| --- | --- | --- | --- |
| 1 | 约 100 个 `mod_*` 是模拟数据 | 抽样 10 个 | 抽样的模块里没有任何真实的 socket、ioctl、bpf、mmap 调用，状态页返回的是硬编码数据。典型例子是 `mod_qkd` 的 `quantum_entropy_token`，它来自 libc `rand()` 异或 `0x9C`，既不是量子也不是密码学安全随机数，却出现在叫“key consumption”的接口里。建议删除，或挪到 `examples/` 并明确标注为模拟。 |
| 2 | 模块清单手工维护三处 | 读代码 | `Makefile`（单行约 5KB）、`server.ts` 的文件列表、`server.ts` 的插件列表。`server.ts` 共 1597 行，大部分是这些列表。建议用 `wildcard` 生成 Makefile 源文件清单，其他列表从目录或插件注册表动态生成。 |
| 3 | 疑似死代码 | 文件名 + Makefile 对比 | `buffer.c`、`connection.c`、`server.c`、`chunkqueue.c`、`fdevent.c`、`http_parser.c`、`mime_types.c`、`network.c`、`plugin.c` 都有对应的 `she_*.c` 版本，Makefile 只编译 `she_*`。未逐个比对内容。 |
| 4 | 仓库里提交了预编译二进制 | 实测 | `c_server/she` 和 `c_lighttpd` 内容完全相同，各约 640KB。源码本地编译结果为 680,120 字节（提交的为 639,832），无法证明它对应当前源码。`server.ts` 还优先使用已存在的二进制，Studio 跑的是一份无法审计的文件。应加入 `.gitignore`，由 CI 构建。 |
| 5 | Makefile 没有头文件依赖 | 读代码 | 没有 `-MMD`，改 `.h` 不会触发重编。 |
| 6 | 缺少项目基础设施 | 实测 | 根目录没有 README、LICENSE 和 CI，历史只有一个提交。 |
| 7 | 无用依赖与命名遗留 | 读代码 | `@google/genai` 和 `GEMINI_API_KEY` 在 `package.json`、`.env.example` 里声明，但 `server.ts` 和 `src/` 里搜不到任何使用。`package.json` 的 `name` 还是 `react-example`。 |
| 8 | Docker 配置细节 | 读代码 | Dockerfile 健康检查指向 `/healthz`，compose 里是 `/readyz`，不一致；`NET_BIND_SERVICE` 对 8899 端口不需要。 |

## 优点、未验证部分与修复顺序

建议先修 P0 的 1 到 4 项，再修 P1 的 Range、管线化和限流内存，最后清理模块和二进制。

**做得好的地方**

- 路径规范化是对的：`%2e%2e` 穿越实测返回 404。
- 限流有效：30 个突发请求之后返回 429。
- Docker 加固不错：非 root、只读文件系统、`cap_drop ALL`、`no-new-privileges`。

**未验证的部分**

- Slowloris 和 keepalive 超时是否生效。
- 同一端口上是否真的支持 TLS。
- 其余约 100 个模块只抽样看了 10 个。
- 前端 `src/` 和 `she_plugin.c` 没读。

**修复顺序**

1. P0：删除 `demo:she_demo` 和默认口令；认证改为基于最终文件路径判断；给 Studio 控制面和状态类端点加鉴权；强制 HTTPS。
2. P1：修 Range 校验、支持管线化、拒绝非法头部和超限头部、限流表加淘汰。
3. P2：删除或隔离模拟模块，把二进制移出仓库，清单改为自动生成，补 README、LICENSE 和 CI。
