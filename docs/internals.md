# 实现与开发

[← 回到 README](../README.md)

## 代码结构

```
.github/workflows/ci.yml       每个 PR：gofmt、vet、-race 测试、安全门禁、govulncheck
.github/workflows/release.yml  先过同一组门禁，再打 tag、构建内置 guacd、编译并发布 Release
scripts/security-gate.sh    安全门禁：列出必须运行并通过的安全测试，失败、跳过或缺失都算不通过
internal/webasset/          网关自己的页面与脚本在启动时去掉注释（tdewolff/minify，保留模板动作）
cmd/webvpn/main.go          命令行、装配、优雅退出
internal/store/store.go     持久化配置：登录策略、访问策略、书签（管理后台唯一写入点）
internal/webvpn/codec.go    三种 URL 编解码（plain / wrd / subdomain）
internal/webvpn/rewrite.go  HTML / CSS 改写（基于 x/net/html tokenizer，未改动的 token 原样透传）
internal/webvpn/proxy.go    ReverseProxy 装配、请求/响应改写、Cookie 重定域
internal/webvpn/guard.go    目标策略：启动参数硬边界 + 后台站点清单 + 反 DNS 重绑定
internal/webvpn/tls.go      自定义 TLS 拨号：证书验证失败转为询问，确认后按指纹固定信任；可限定 ALPN（WebSocket 握手只用 HTTP/1.1）
internal/auth/passkeys.go   Passkey 存储（独立文件、随机用户句柄、备注、签名计数，整个文件加密）
internal/secret/secret.go   AES-256-GCM 静态加密：整段数据与单个配置字段（绑定字段名）
internal/rdp/guacd.go       guacd 子进程：查找、回环随机端口、就绪探测、日志并入、退避重启、随网关退出（含清理残留进程）
internal/rdp/bundle.go      内置 guacd：解压到私有目录、按清单逐文件校验、不符即整体重新解压（bundle_embed.go 在 guacd_bundle 标签下嵌入）
internal/rdp/protocol.go    Guacamole 协议指令的编码与流式解析（长度按 Unicode 字符计）
internal/rdp/tunnel.go      与 guacd 握手（参数由网关决定）与双向转发过滤（剪贴板方向、丢弃文件与管道）
internal/rdp/handler.go     远程桌面接口：连接卡片数据、凭据票据、会话页、WebSocket 隧道、权限复查与审计
internal/rdp/assets/        会话页、门户连接卡片（connect.js）、guacamole-common-js（由 scripts/ 从 Apache 签名源码构建）
internal/store/rdp.go       预置桌面与直连设置的存储、校验，地址解析
internal/store/sealfields.go 配置中用户名单的整字段加密（绑定字段名与桌面 ID，拒绝密文与明文混放）
scripts/vendor-guacamole-common-js.sh  从 Apache Guacamole 签名源码包构建 guacamole-common.js
scripts/build-guacd-bundle.sh  在 AlmaLinux 8 容器里构建内置 guacd（FreeRDP 取自 SRPM 并带 RHEL 补丁），输出 internal/rdp/bundle/
internal/auth/passkey_auth.go  Passkey 注册与登录（go-webauthn）、仅 Passkey 规则、magic word 退回邮箱验证码、每次增删绑定单个操作的邮件验证码
internal/webvpn/restore.go  请求参数中的网关地址还原为真实地址（SSO 回跳）
internal/webvpn/pages.go    每个浏览器的访问轨迹，用于判定裸网关地址代表哪个站点
internal/webvpn/cookie.go   Cookie 按原始字节改写（不经 Go 的 cookie 解析/序列化）
internal/webvpn/jar.go      域级 Cookie 的服务端存放，按登录会话隔离
internal/webvpn/portal.go   门户页
internal/webvpn/assets/     门户模板与运行期 shim.js
internal/auth/manager.go    验证码、会话、登录与管理接口
internal/auth/setup.go      首次初始化：一次性令牌、初始化表单与测试发信
internal/auth/mailer.go     SMTP / 控制台投递
internal/auth/assets/       初始化页、登录页与管理后台模板
```

## 构建与发布

```bash
go build -o webvpn ./cmd/webvpn
./webvpn -version          # webvpn dev (commit none, built unknown, go1.26.x)
```

打版本时推一个 `v` 开头的 tag，GitHub Actions（`.github/workflows/release.yml`）先跑安全门禁
（gofmt、`go vet`、带 `-race` 的全量测试、`scripts/security-gate.sh`、`govulncheck`），全部通过才打 tag 并
编译 Linux x86_64（amd64）静态二进制、发布 Release（只发布这一个平台）。每个 PR 由 `.github/workflows/ci.yml`
跑同一组检查。新增或改动接口时，要同时更新 `internal/auth/security_test.go`、`internal/rdp/security_test.go`
里审核过的接口清单与字段清单，否则门禁不通过：

```bash
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

产物为 `webvpn_<tag>_linux_amd64.tar.gz` 以及 `SHA256SUMS`，
版本号、commit 与构建时间通过 `-ldflags` 注入，可用 `-version` 查看。
linux/amd64 的产物内置 guacd：工作流先运行 `scripts/build-guacd-bundle.sh`（需要 Docker，在固定摘要的
AlmaLinux 8 镜像里编译），生成 `internal/rdp/bundle/guacd-linux-amd64.tar.gz`（不入库），再用
`-tags guacd_bundle` 编译。本地同样可以：

```bash
scripts/build-guacd-bundle.sh
CGO_ENABLED=0 go build -tags guacd_bundle -o webvpn ./cmd/webvpn
./webvpn -version          # 最后一行：remote desktops: guacd embedded
```

guacd 的第三方许可证与构建信息随压缩包发布在 `third-party/guacd/`。
也可以在 Actions 页面手动触发该工作流：填入版本号，若该 tag 尚不存在，工作流会在指定分支
（默认 `main`）上创建并推送它，再继续构建发布——不需要在本地推 tag。已存在的 tag 则直接补发。

## 测试

```bash
go test ./...
go test ./internal/webvpn -bench BenchmarkHTMLRewrite -run '^$'
```

覆盖：三种 codec 的往返、HTML/CSS/srcset 改写与原样透传、`<base>` 语义、SSRF 判定、
SMTP 配置（校验、密码不回显、留空沿用、显式清除、测试邮件仅发给管理员本人）、
自签名证书流程（询问页、指纹固定、伪造确认被拒、子资源不渲染询问页、返回地址校验）、
Cookie 原始字节保全（非 ASCII / 空格 / 逗号 / 引号值）、域级 Cookie 的服务端回放与会话隔离、
`credentials: "omit"` 请求（凭网关会话放行、不向源站转发 Cookie、不保存响应 Cookie、标记头不外泄）、
WebSocket（握手带站点 Origin 与 Cookie、`ws://` 地址按站点处理、上游启用 HTTP/2 时握手仍走 HTTP/1.1）、
脚本内绝对地址改写（同域命中、他域不动、JSON 转义斜杠、端口、内联脚本不被破坏）、
网关地址配置（模式校验、子域名模式必填泛域名、门户主机须在泛域名内、门户不进目标空间、
端口编码进标签并可往返、超长标签回退路径形式、运行期切换模式即时生效、身份路由只属于门户主机）、
TLS 证书（证书私钥成对校验、私钥不回显、留空沿用、显式清除、证书信息解析）、
SMTP 传输组合（25 端口无认证、明文认证默认拒绝且提示开关、AUTH LOGIN、CRAM-MD5 优先、必须加密）、
反向代理下的客户端 IP 识别（环回对端读 X-Real-IP，远端客户端无法伪造）、
访问策略（黑白名单在主机名与解析地址两个阶段的判定）、附加请求头（按站点匹配、覆盖浏览器同名头、后者优先、保留头与换行注入被拒、XFF 规则仅在透传关闭时生效）、来源 IP 透传关闭时 X-Real-IP 一并去掉、
Passkey（软件认证器跑完整注册与登录、伪造签名/重放挑战/他站源/计数器倒退/移出名单一律拒绝、仅 Passkey 规则与 magic word、每个验证码只对应一次增删且绑定具体操作、路径模式不提供）、端到端代理（含 gzip、跳转、
Cookie 重定域、Referer/Origin 翻译、会话 Cookie 剥离、站点清单拦截）、
登录全流程（含错误码、单次使用、限流、越权与跨站 POST 拒绝）、
登录页不泄露产品名与默认域、配置持久化与校验、
静态数据加密（Passkey 文件、SMTP 密码 / TLS 私钥与用户名单落盘为密文、明文文件就地加密、换密钥 / 改字节 / 两字段互换 / 名单挪到别的字段或别的桌面 / 密文名单旁混入明文名单一律拒绝加载）、
远程桌面（假 guacd 跑完整握手与转发：凭据只进握手、磁盘映射等一律关闭、四种剪贴板方向在两个方向上的过滤、
浏览器的文件与管道指令被丢弃、Guacamole 协议的字符计长与截断/畸形输入、票据绑定账号且只能用一次、Origin 校验、
密码不进日志、退出登录与失去权限即断开、直连受访问策略与后台开关约束；内置 guacd 的解压、校验与重新解压，
拒绝他人可写的目录、越界路径与向外的符号链接）。

## 设计参考

功能形态参考了国内高校常见的 WebVPN 门户（协议选择 + 地址栏 + 资源导航 + 最近访问），
URL 编码形态参考了两种常见方案：路径内嵌加密主机名，以及把主机名编码进泛域名标签
（`.` → `-`，`-` → `--`，https 追加 `-s`）。界面为本项目自行设计，未复制任何产品的视觉。
