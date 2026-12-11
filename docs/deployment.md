# 部署手册

[← 回到 README](../README.md)

本手册适用于 **v0.13.0** 及之后的版本，描述一套生产部署：一台 Linux 服务器，前置 nginx 终止 TLS，
网关以子域名模式运行，同时提供网页代理、Passkey 登录和 WebRDP 远程桌面。

- [1. 架构](#1-架构)
- [2. 准备](#2-准备)
- [3. 安装网关](#3-安装网关)
- [4. 安装 guacd（远程桌面）](#4-安装-guacd远程桌面)
- [5. 数据密钥与 magic word](#5-数据密钥与-magic-word)
- [6. systemd 服务](#6-systemd-服务)
- [7. nginx](#7-nginx)
- [8. 首次启动与初始化](#8-首次启动与初始化)
- [9. 配置远程桌面](#9-配置远程桌面)
- [10. 从 v0.12.x 升级](#10-从-v012x-升级)
- [11. 备份与恢复](#11-备份与恢复)
- [12. 日志与排查](#12-日志与排查)

## 1. 架构

```
                    443 (TLS)                127.0.0.1:8080
  浏览器 ───────────────> nginx ───────────────> webvpn ──────────> 内网网站 (http/https/ws/wss)
  *.wp.corp.com                                    │
                                                   │ 子进程，127.0.0.1:随机端口
                                                   └──> guacd ─────> Windows 主机 :3389 (RDP)
```

| 组件 | 说明 |
| --- | --- |
| `webvpn` | 单个静态二进制。登录、门户、管理后台、网页代理、远程桌面网关都在里面 |
| `guacd` | Apache Guacamole 的代理守护进程，RDP 部分基于 FreeRDP。**由 webvpn 拉起和管理**：只监听 127.0.0.1 上一个每次随机选的端口，崩溃后自动重启，webvpn 退出时一并结束。不需要 Docker，也不需要为它单独配 systemd 服务。不用远程桌面时可以不装 |
| nginx | 终止 TLS、80→443 跳转，转发到 webvpn（含 WebSocket） |

网关运行时读写的文件：

| 文件 | 内容 | 说明 |
| --- | --- | --- |
| `config.json` | 管理后台的全部配置 | SMTP 密码与 TLS 私钥两个字段加密保存，其余明文 |
| `webvpn-passkeys.json` | 用户的 Passkey | 整个文件加密保存 |
| 数据密钥 | 上面两处加密用的 AES-256 密钥 | **与数据分开保管、分开备份** |
| `magic.txt` | magic word | 让配置了 Passkey 的账号退回邮箱验证码登录；不需要这条退路就不放 |

## 2. 准备

**服务器**：Linux x86_64 或 arm64。webvpn 本身也能在 Windows / macOS 上运行，但 guacd 只能装在 Linux 上；
在其他系统上要用远程桌面，只能用 `-guacd-addr` 连接另一台 Linux 上的 guacd（见 [§4.4](#44-使用外部-guacd)）。

**网络**：

- 服务器能访问要代理的内网网站，以及要远程的 Windows 主机的 3389 端口；
- 能访问 SMTP 中继（发验证码邮件）；
- 用户只需要能访问服务器的 443（以及用于跳转的 80）。

**DNS 与证书**（子域名模式）：

- 一条泛域名解析，例如 `*.wp.corp.com` → 服务器地址。门户是 `app.wp.corp.com`，被代理的站点会映射成
  `<编码后的目标>.wp.corp.com`；
- 一张覆盖 `*.wp.corp.com` 的泛域名证书，由**员工浏览器信任的 CA** 签发——Passkey 和远程桌面的剪贴板
  都只在受信任的 HTTPS 页面上可用；
- 这个泛域名由网关独占，不要有其他系统使用它的子域。

**浏览器**：Chrome / Edge（Chromium 内核）体验最完整。全屏时捕获 Win、Alt+Tab、Esc 等系统键用的是 Chromium
的 Keyboard Lock，其他浏览器在全屏时这些键仍会被本机拦截，需改用工具栏上的「组合键」菜单。

## 3. 安装网关

```bash
# 运行网关的系统账号
sudo useradd --system --home /var/lib/webvpn --shell /usr/sbin/nologin webvpn

# 程序与数据目录
sudo install -d -o root   -g root   -m 0755 /opt/webvpn
sudo install -d -o webvpn -g webvpn -m 0700 /var/lib/webvpn
sudo install -d -o root   -g webvpn -m 0750 /etc/webvpn

# 下载并校验（以 linux_amd64 为例；arm64 换成 linux_arm64）
V=v0.13.0
cd /tmp
curl -fLO https://github.com/xiaoxin2016/wvpn/releases/download/$V/webvpn_${V}_linux_amd64.tar.gz
curl -fLO https://github.com/xiaoxin2016/wvpn/releases/download/$V/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing          # 必须输出 OK
sudo tar -xzf webvpn_${V}_linux_amd64.tar.gz -C /opt/webvpn
sudo chmod 0755 /opt/webvpn/webvpn
/opt/webvpn/webvpn -version                       # 确认能运行，打印版本
```

压缩包里只有一个 `webvpn` 可执行文件。

## 4. 安装 guacd（远程桌面）

不用远程桌面可以跳过本节。网关找不到 guacd 时照常运行，管理后台「远程桌面」一节会显示 guacd 不可用。

已验证的版本：

| guacd | 来源 | FreeRDP | 结果 |
| --- | --- | --- | --- |
| 1.3.0 | Ubuntu 24.04 软件源 | 2.x | 通过 |
| 1.6.0 | Apache 官方源码编译 | 2.11.5 | 通过 |
| 1.6.0 | Apache 官方源码编译 | 3.32 | **编译失败**，且其 configure 输出注明 FreeRDP 3.x 支持仍是实验性的、建议使用 2.x |

### 4.1 Ubuntu / Debian 软件源

```bash
sudo apt install guacd libguac-client-rdp0
guacd -v                                          # 打印版本
```

安装包带有一个系统服务 `guacd`（监听 4822）。网关会自己拉起 guacd，**把系统自带的服务停掉并禁用**，
免得多跑一个没人管的、任何本机进程都能连的实例：

```bash
sudo systemctl disable --now guacd
```

### 4.2 从源码编译（需要更新版本，或发行版没有提供时）

以 Ubuntu / Debian 为例，只编译 RDP 支持，装到 `/opt/guacamole`。其他发行版的依赖包名不同，参见
[Apache Guacamole 安装手册](https://guacamole.apache.org/doc/gug/installing-guacamole.html)；网关只需要其中的
**guacd 与 RDP 插件**，不需要 Tomcat、guacamole Web 应用或数据库。

```bash
sudo apt install build-essential pkg-config libcairo2-dev libjpeg-turbo8-dev libpng-dev \
  libtool-bin uuid-dev libssl-dev libwebp-dev freerdp2-dev    # 用 FreeRDP 2.x，见上表

V=1.6.0
curl -fLO https://dlcdn.apache.org/guacamole/$V/source/guacamole-server-$V.tar.gz
curl -fLO https://dlcdn.apache.org/guacamole/$V/source/guacamole-server-$V.tar.gz.sha256
sha256sum -c guacamole-server-$V.tar.gz.sha256      # 必须输出 OK

tar -xzf guacamole-server-$V.tar.gz && cd guacamole-server-$V
./configure --prefix=/opt/guacamole --disable-guacenc --disable-guaclog \
  --without-pango --without-libssh2 --without-libtelnet --without-libvncserver \
  --without-libwebsockets --without-pulse
# 确认输出里有 "freerdp ............. yes (2.x)" 和 "RDP ........... yes"
make -j"$(nproc)" && sudo make install
/opt/guacamole/sbin/guacd -v
```

用 `-guacd /opt/guacamole/sbin/guacd` 告诉网关它的位置。`make install` 已经把库路径写进了 guacd（RUNPATH），
通常不需要再设 `LD_LIBRARY_PATH`；若把安装目录整体挪到了别处，guacd 会找不到自己的库，这时在
[§6 systemd 服务](#6-systemd-服务) 里设置 `LD_LIBRARY_PATH=<新目录>/lib`。

网关给 guacd 的环境变量只有 `PATH`、`LANG`，以及设置了的 `LD_LIBRARY_PATH`、`TZ`；数据密钥等其他环境变量不会传给它。

### 4.3 网关如何找到 guacd

依次查找：`-guacd` 指定的路径 → `$PATH` 中的 `guacd` → `/usr/sbin/guacd`、`/usr/local/sbin/guacd`、
`/opt/guacamole/sbin/guacd`。

已配置预置桌面时，网关启动时就拉起 guacd；否则在管理员打开控制台查看状态、或第一个用户连接时拉起。
日志里会出现：

```
rdp: started /usr/sbin/guacd (pid 9293) on 127.0.0.1:33819
guacd: guacd[9293]: INFO:  Guacamole proxy daemon (guacd) version 1.3.0 started
```

### 4.4 使用外部 guacd

需要把 guacd 放在另一台机器上时，用 `-guacd-addr host:port` 指向它，网关就不再自己启动 guacd。
guacd 没有任何认证，能连上它端口的人就能让它去连任何地方——**只在受控的内部网段里这样做**，并用防火墙
限定只有网关能访问那个端口。

## 5. 数据密钥与 magic word

### 5.1 数据密钥

网关用一把 32 字节的 AES-256 密钥加密 Passkey 文件，以及配置中的 SMTP 密码和 TLS 私钥（AES-256-GCM，
密文被改动一个字节都会拒绝加载）。读取顺序：环境变量 `WVPN_DATA_KEY`（base64）→ `-data-key` 指定的文件
→ `-config` 同目录下的 `webvpn-data.key`。都没有、且还没有任何加密数据时，首次启动会自动生成。

建议**预先生成，放在与数据不同的目录、不同的属主下**——服务账号只能读、不能改，备份也与数据分开：

```bash
openssl rand -base64 32 | sudo tee /etc/webvpn/data.key >/dev/null
sudo chown root:webvpn /etc/webvpn/data.key
sudo chmod 0640 /etc/webvpn/data.key
```

或者由密钥管理系统、systemd `LoadCredential` 等注入环境变量 `WVPN_DATA_KEY`。

**密钥丢失 = 加密数据作废**：Passkey 全部失效（用户需要用 magic word + 邮箱验证码登录后重新添加），
SMTP 密码与 TLS 私钥需要在后台重新填写。数据已经加密、却找不到密钥时，网关**拒绝启动**，而不会新建一把
密钥覆盖——此时恢复原密钥即可。

### 5.2 magic word

已配置 Passkey 的账号只能用 Passkey 登录；设备丢失时，在登录失败页上敲出 magic word，才会退回邮箱验证码。
它是 `magic.txt` 的内容，**只用键盘能直接敲出的 ASCII 字符，越长越随机越好**：

```bash
openssl rand -base64 24 | tr -d '/+=' | sudo tee /etc/webvpn/magic.txt >/dev/null
sudo chown root:webvpn /etc/webvpn/magic.txt
sudo chmod 0640 /etc/webvpn/magic.txt
```

用 `-magic-file /etc/webvpn/magic.txt` 指定（默认找程序所在目录下的 `magic.txt`）。每次比对时现读，改文件
即时生效；文件不存在等于关闭这条退路。详见 [配置 → Passkey](configuration.md#passkey)。

## 6. systemd 服务

`/etc/systemd/system/webvpn.service`：

```ini
[Unit]
Description=WebVPN gateway
After=network-online.target
Wants=network-online.target

[Service]
User=webvpn
Group=webvpn
ExecStart=/opt/webvpn/webvpn \
  -addr 127.0.0.1:8080 \
  -config /var/lib/webvpn/config.json \
  -passkeys /var/lib/webvpn/webvpn-passkeys.json \
  -data-key /etc/webvpn/data.key \
  -magic-file /etc/webvpn/magic.txt \
  -allow-private
# guacd 从源码装在 /opt/guacamole 时，在 ExecStart 里加 -guacd /opt/guacamole/sbin/guacd；
# 只有挪动过安装目录时才需要：
#Environment=LD_LIBRARY_PATH=/opt/guacamole/lib
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
```

- `-allow-private`：允许访问内网地址。内网网关几乎总是需要；**用户在门户地址栏直连远程桌面时同样受它约束**。
- 首次启动的其他初值（管理员、允许登录的账号、SMTP）可以在初始化页面里填，也可以用参数带上，
  见 [配置 → 非交互部署](configuration.md#非交互部署)。
- guacd 是网关的子进程，随网关的服务一起启停，不需要单独的服务。在 Linux 上，网关进程意外退出时内核也会
  结束 guacd。
- 上面的加固选项是常见的保守组合，本项目没有在真实 systemd 主机上逐项验证；若启动失败，先去掉它们排查。

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now webvpn
sudo journalctl -u webvpn -f
```

## 7. nginx

```nginx
server {
    listen 80;
    server_name app.wp.corp.com *.wp.corp.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name app.wp.corp.com *.wp.corp.com;

    ssl_certificate     /etc/ssl/wp.corp.com.crt;      # 泛域名证书
    ssl_certificate_key /etc/ssl/wp.corp.com.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host              $host;      # 子域名模式必须保留原始 Host
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;                          # WebSocket：网页代理与远程桌面都需要
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        "upgrade";
        proxy_read_timeout 3600s;                        # 远程桌面空闲时也不被 60 秒默认超时切断
        proxy_buffering off;
    }
}
```

远程桌面的画面经 WebSocket（`/rdp/tunnel`）传输，`proxy_http_version` 到 `proxy_read_timeout` 这四行缺一不可。
`80 → 443` 的跳转也要保留：登录后的默认跳转在前置代理终止 TLS 时会先落到 `http://`（已知问题），靠它跳回 https。

```bash
sudo nginx -t && sudo systemctl reload nginx
```

## 8. 首次启动与初始化

1. 启动后日志里打印一次性初始化链接（`journalctl -u webvpn`），把其中的 `http://127.0.0.1:8080` 换成
   `https://app.wp.corp.com` 打开；
2. 填写管理员邮箱、默认域、允许登录的账号与 SMTP，可先「发送测试邮件」；
3. 用管理员邮箱收验证码登录，进入「访问控制」（`/admin`）：
   - **网关地址**：URL 模式选「子域名」，泛域名填 `wp.corp.com`，对外协议选 HTTPS；
   - **访问策略**：按需设置允许 / 禁止访问的站点——用户在地址栏直连远程桌面时同样适用；
   - 其余各节按需配置。

## 9. 配置远程桌面

在 `/admin` 的「远程桌面」一节：

- 顶部显示 guacd 状态，正常时为「guacd x.y.z 运行中（由网关管理，127.0.0.1:端口）」。
- **直连主机**：是否允许用户在门户地址栏选 `rdp` 直接输入主机名或 IP；以及这类连接的安全模式、剪贴板方向、
  默认键盘布局、是否忽略服务器证书。能连哪些主机由「访问策略」、`-allow` / `-deny` 和 `-allow-private` 决定。
- **预置桌面**：名称、主机、端口、允许使用的账号（`*` 为所有可登录账号）、默认 Windows 域、安全模式、
  剪贴板方向、默认键盘布局、是否忽略证书、备注。只对允许的账号显示在门户上，不受访问策略约束，
  但仍受命令行 `-allow` / `-deny` 约束。

Windows 侧需要：开启远程桌面、允许所用账号远程登录、防火墙放行网关服务器到 3389。

| 现象（用户页面上的提示） | 处理 |
| --- | --- |
| 远程主机的证书不受信任 | Windows 默认使用自签证书：为这台主机勾选「忽略服务器证书」，或给 Windows 换受网关服务器信任的证书 |
| 安全模式不匹配 | 安全模式改为「自动协商」，或与 Windows 的设置保持一致（域环境通常为 NLA） |
| 用户名或密码不正确 | 核对账号；域账号填写「域」一栏 |
| 无法连接到远程主机 | 网关服务器到 3389 的连通性、主机是否开机、地址是否正确 |
| 访问策略不允许连接这台主机 | 直连的主机不在访问策略允许范围内，或是内网地址而网关没有 `-allow-private` |

用户侧：点门户上的桌面，或在地址栏选 `rdp` 输入地址，弹出登录卡片，只需填用户名、密码、域；显示效果与
键盘布局收在「更多选项」里（默认开启字体平滑、桌面壁纸、窗口主题、无损画质、按屏幕像素密度显示）。
连接后在新标签页打开，工具栏收在顶部中间，鼠标移到顶边展开。

## 10. 从 v0.12.x 升级

v0.13.0 首次启动时会**就地加密**两样东西：`webvpn-passkeys.json` 整个文件，以及 `config.json` 里的 SMTP 密码
与 TLS 私钥。加密之后，**v0.12.x 再也读不懂它们**——所以升级前务必备份，回退时连同备份一起恢复。

```bash
sudo systemctl stop webvpn
sudo cp -a /var/lib/webvpn /var/lib/webvpn.bak-$(date +%F)     # 升级前的明文备份，回退用
# 先准备数据密钥（§5.1）；不准备的话，网关会在 -config 同目录自动生成 webvpn-data.key
sudo tar -xzf webvpn_v0.13.0_linux_amd64.tar.gz -C /opt/webvpn
# 如需远程桌面：安装 guacd（§4），并在服务里加上相应参数
sudo systemctl start webvpn
sudo journalctl -u webvpn -n 50
```

确认：

```bash
sudo grep -c '"sealed:v1:' /var/lib/webvpn/config.json            # 配置了 SMTP 密码 / TLS 私钥时 ≥ 1
sudo grep -c '"format": "wvpn-sealed-v1"' /var/lib/webvpn/webvpn-passkeys.json   # 有 Passkey 文件时为 1
```

升级前的明文备份里有 SMTP 密码和 TLS 私钥，确认新版本运行正常后，按机构规定妥善保管或销毁。

**回退**：停止服务 → 换回 v0.12.x 的二进制 → 用升级前的备份覆盖 `/var/lib/webvpn` → 启动。
升级后新增的 Passkey 与配置改动会丢失。

## 11. 备份与恢复

| 备份项 | 说明 |
| --- | --- |
| `/var/lib/webvpn/config.json` | 配置 |
| `/var/lib/webvpn/webvpn-passkeys.json` | Passkey |
| 数据密钥（`/etc/webvpn/data.key` 或 `WVPN_DATA_KEY` 的来源） | **单独备份、单独保管**：只拿到数据或只拿到密钥，都读不出、也改不了加密内容 |
| `/etc/webvpn/magic.txt` | 可选，也可以恢复时重新生成 |

登录会话只在内存里，重启即全部失效，不需要备份。恢复时把文件放回原位、属主与权限还原后启动即可。

## 12. 日志与排查

网关日志写到标准错误（systemd 下即 `journalctl -u webvpn`），guacd 的日志以 `guacd:` 开头并入其中。

| 关键字 | 含义 |
| --- | --- |
| `rdp: started … on 127.0.0.1:端口` | guacd 已由网关拉起 |
| `rdp: guacd exited (…); restarting in …` | guacd 异常退出，网关按退避间隔重启 |
| `rdp: 用户 → "桌面" (主机:端口) from IP connected as "Windows 账号" (…)` | 远程桌面会话开始；记录了 Windows 账号，**从不记录密码** |
| `rdp: … disconnected after 时长: 原因; up …, down …, copied …, pasted …, refused …` | 会话结束：时长、流量、剪贴板次数与大小（不含内容）、被策略拦截的次数 |
| `rdp: … refused: …` | 连接被拒（权限、策略、guacd 不可用） |
| `rdp: … may not reach 主机: …` | 直连的主机被访问策略拒绝 |
| `created the data key …` | 首次启动生成了数据密钥——**请立即备份** |

常见问题：

- **控制台显示 guacd 不可用：找不到 guacd** —— 没装，或不在查找路径上，用 `-guacd` 指定。
- **guacd 启动后立即退出** —— 用 `guacd -v` 单独运行看报错；多为找不到库（挪动过源码安装目录时设置 `LD_LIBRARY_PATH`，§4.2），
  或端口、权限问题（详见紧接着的 `guacd:` 日志）。
- **远程桌面连上后很快断开、或一直停在「正在连接」** —— 检查 nginx 的 WebSocket 配置（§7）。
- **剪贴板不同步** —— 浏览器首次读取剪贴板会询问权限，需允许；也可以用工具栏「剪贴板」面板手动收发。
  剪贴板方向受管理员设置限制，只传纯文本。
- **网关拒绝启动：… holds sealed data, but the data key … is missing** —— 数据已加密而密钥丢失，恢复密钥文件
  或设置 `WVPN_DATA_KEY`。
- **…cannot be opened: the data key is not the one it was sealed with, or … altered** —— 密钥不对，或文件被改动过。
