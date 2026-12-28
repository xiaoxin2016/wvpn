# 部署手册

[← 回到 README](../README.md)

本手册适用于 **v0.14.0** 及之后的版本（v0.14.0 起 linux_amd64 版内置 guacd），描述一套生产部署：一台 Linux 服务器，前置 nginx 终止 TLS，
网关以子域名模式运行，同时提供网页代理、Passkey 登录和 WebRDP 远程桌面。

- [1. 架构](#1-架构)
- [2. 准备](#2-准备)
- [3. 安装网关](#3-安装网关)
- [4. 远程桌面的 guacd](#4-远程桌面的-guacd)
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
| `guacd` | Apache Guacamole 的代理守护进程，RDP 部分基于 FreeRDP。**linux_amd64 版的 webvpn 内置了编译好的 guacd**，用到时解压到配置目录旁并自己拉起：只监听 127.0.0.1 上一个每次随机选的端口，崩溃后自动重启，webvpn 退出时一并结束。不需要另外安装，不需要 Docker，也不需要为它单独配 systemd 服务 |
| nginx | 终止 TLS、80→443 跳转，转发到 webvpn（含 WebSocket） |

网关运行时读写的文件：

| 文件 | 内容 | 说明 |
| --- | --- | --- |
| `config.json` | 管理后台的全部配置 | SMTP 密码、TLS 私钥与用户名单（允许登录的账号、管理员、预置桌面的使用账号、发件账号）加密保存，其余明文 |
| `webvpn-passkeys.json` | 用户的 Passkey | 整个文件加密保存 |
| 数据密钥 | 上面两处加密用的 AES-256 密钥 | **与数据分开保管、分开备份** |
| `magic.txt` | magic word | 让配置了 Passkey 的账号退回邮箱验证码登录；不需要这条退路就不放 |

## 2. 准备

**服务器**：Linux x86_64，glibc ≥ 2.28（麒麟 V10、统信 UOS、RHEL / AlmaLinux / Rocky 8 及以上、openEuler、
Debian 10 及以上、Ubuntu 20.04 及以上都满足）。这个平台的发行包内置 guacd，**除 webvpn 本身外不需要安装任何东西**。
远程桌面已在 AlmaLinux 8.10、Debian 10、openEuler 22.03（均为未装任何 guacd / FreeRDP 的干净环境）和 Ubuntu 24.04
上实测；麒麟 V10、UOS 未实测，它们的 glibc 同为 2.28。

发行包只提供 Linux x86_64。其他平台需自行用 `go build` 构建，不带 guacd：网页代理照常可用，远程桌面需要
自行安装 guacd（见 [§4.3](#43-其他平台自备-guacd)）。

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

# 下载并校验（发行包只提供 Linux x86_64）
V=v0.14.0
cd /tmp
curl -fLO https://github.com/xiaoxin2016/wvpn/releases/download/$V/webvpn_${V}_linux_amd64.tar.gz
curl -fLO https://github.com/xiaoxin2016/wvpn/releases/download/$V/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing          # 必须输出 OK
sudo tar -xzf webvpn_${V}_linux_amd64.tar.gz -C /opt/webvpn
sudo chmod 0755 /opt/webvpn/webvpn
/opt/webvpn/webvpn -version                       # 确认能运行，打印版本
```

压缩包里是 `webvpn` 可执行文件；linux_amd64 版另有 `third-party/guacd/`，是内置 guacd 及其依赖库的
许可证与构建信息（`BUILDINFO`），运行时不需要。`-version` 的最后一行是 `remote desktops: guacd embedded`。

## 4. 远程桌面的 guacd

### 4.1 内置 guacd（linux_amd64）

不需要任何操作。网关需要 guacd 时（已配置预置桌面则在启动时，否则在管理员查看控制台或第一个用户连接时），
把内置的 guacd 解压到 **`-config` 所在目录下的 `guacd/`**（本手册即 `/var/lib/webvpn/guacd/`，约 14 MB），
从那里启动它。日志里会出现：

```
rdp: using the embedded guacd (guacamole-server 1.6.0; FreeRDP 2.11.7 from freerdp-2.11.7-16.el8_10 (86 patches); AlmaLinux release 8.10 …), unpacked in /var/lib/webvpn/guacd/guacd-539ab63510d25007
rdp: started /var/lib/webvpn/guacd/guacd-539ab63510d25007/sbin/guacd (pid 30220) on 127.0.0.1:45411
guacd: guacd[30220]: INFO:	Guacamole proxy daemon (guacd) version 1.6.0 started
```

- **解压目录**：目录 0700、文件只读，属主为运行网关的账号。每次启动都按随二进制内置的清单逐个校验文件的
  SHA-256，有改动、缺失或多出的文件就整体重新解压；升级后旧版本的目录自动删除。目录不能是其他用户可写的。
- **noexec**：解压目录所在的文件系统不能以 `noexec` 挂载（否则日志会提示 `permission denied … may be mounted
  noexec`）。`/var/lib` 一般没有这个限制；若有，用 `-guacd-dir` 换到可执行的目录，例如 `-guacd-dir /opt/webvpn/guacd`
  （需属于服务账号且权限 0700）。
- **随网关启停**：guacd 和它为每个远程桌面会话派生的进程都随网关结束——正常停止（SIGTERM / SIGINT）时由网关
  结束；网关被 `kill -9` 或崩溃时由内核结束（`PR_SET_PDEATHSIG`）。下次启动前网关还会清理上次残留的、
  从同一目录启动的 guacd。
- **与系统 guacd 无关**：内置 guacd 带着自己的 FreeRDP 与依赖库，只使用系统的 glibc，不读系统的 FreeRDP、
  OpenSSL 等库；服务器上即使装了另一个版本的 guacd / FreeRDP 也互不影响。发行版自带的 `guacd` 服务
  （监听 4822）用不到，建议 `sudo systemctl disable --now guacd`（若装过）。
- 网关给 guacd 的环境变量只有 `PATH`、`LANG`、`TZ` 与库路径；数据密钥等其他环境变量不会传给它。

内置 guacd 的来源（构建脚本 `scripts/build-guacd-bundle.sh`，在发版流水线里每次重新构建）：

| 组件 | 来源 |
| --- | --- |
| guacamole-server 1.6.0 | Apache 官方源码，校验 SHA-256；只编译 RDP 支持。加了三个补丁：每个会话进程在 guacd 结束时随之结束；把屏幕的缩放比例作为 RDP 的 desktopScaleFactor 交给远端（guacamole 原本不传，高分屏上界面会小一半）；新增 `cert-name` 参数，让网关连接检查过的地址时，远端证书仍按主机名校验 |
| FreeRDP 2.11.7 | AlmaLinux 8 的源码包 `freerdp-2.11.7-16.el8_10`，带上 RHEL 的全部 86 个补丁（含安全修复）重新编译；不编译 X11、音频、打印、智能卡、磁盘/串口/USB 重定向等用不到的部分 |
| 依赖库（OpenSSL 1.1.1k、cairo、libjpeg-turbo、libpng、libwebp 等） | AlmaLinux 8.10 软件源的二进制包 |

具体版本见发行包里的 `third-party/guacd/BUILDINFO`。guacd 1.6 默认走 RDP 的 GFX 图形管道，色深固定 32 位，
连接卡片上的「颜色」选项基本不起作用。

### 4.2 指定 guacd

依次查找：`-guacd-addr`（外部 guacd，网关不启动任何进程）→ `-guacd` 指定的可执行文件 → 内置 guacd →
`$PATH` 中的 `guacd` → `/usr/sbin/guacd`、`/usr/local/sbin/guacd`、`/opt/guacamole/sbin/guacd`。

即在 linux_amd64 上，只有显式给出 `-guacd` 或 `-guacd-addr` 时才不用内置 guacd。

### 4.3 其他平台：自备 guacd

不是 linux_amd64 时，自行安装 guacd（只需要 guacd 与 RDP 插件，不需要 Tomcat、guacamole Web 应用或数据库），
网关同样会自己拉起它。已验证的版本：

| guacd | 来源 | FreeRDP | 结果 |
| --- | --- | --- | --- |
| 1.3.0 | Ubuntu 24.04 软件源 | 2.x | 通过 |
| 1.6.0 | Apache 官方源码编译 | 2.11.5 | 通过 |
| 1.6.0 | Apache 官方源码编译 | 3.32 | **编译失败**，且其 configure 输出注明 FreeRDP 3.x 支持仍是实验性的、建议使用 2.x |

Ubuntu / Debian：

```bash
sudo apt install guacd libguac-client-rdp0
sudo systemctl disable --now guacd                # 停掉自带的服务（监听 4822），网关会自己拉起 guacd
```

从源码编译（以 Ubuntu / Debian 为例，装到 `/opt/guacamole`；其他发行版的依赖包名参见
[Apache Guacamole 安装手册](https://guacamole.apache.org/doc/gug/installing-guacamole.html)）：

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
```

不在查找路径上时用 `-guacd /opt/guacamole/sbin/guacd` 指定。若把安装目录整体挪到了别处，guacd 会找不到自己的库，
在 [§6 systemd 服务](#6-systemd-服务) 里设置 `LD_LIBRARY_PATH=<新目录>/lib`。自备的 guacd 在网关正常停止或
异常退出时同样会被结束，但它为会话派生的进程在网关被 `kill -9` 时可能残留到会话结束——这是内置 guacd 打补丁解决的问题。

### 4.4 使用外部 guacd

需要把 guacd 放在另一台机器上时，用 `-guacd-addr host:port` 指向它，网关就不再自己启动 guacd。
guacd 没有任何认证，能连上它端口的人就能让它去连任何地方——**只在受控的内部网段里这样做**，并用防火墙
限定只有网关能访问那个端口。

## 5. 数据密钥与 magic word

### 5.1 数据密钥

网关用一把 32 字节的 AES-256 密钥加密 Passkey 文件，以及配置中的 SMTP 密码、TLS 私钥和用户名单（AES-256-GCM，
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
# linux_amd64 版内置 guacd，解压到 /var/lib/webvpn/guacd，无需任何参数。
# 其他平台自备 guacd 时（§4.3），装在 /opt/guacamole 则在 ExecStart 里加 -guacd /opt/guacamole/sbin/guacd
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
- guacd 是网关的子进程，随网关的服务一起启停，不需要单独的服务（`systemctl stop` 时 systemd 也会结束整个
  cgroup）。不用 systemd、直接 `./webvpn …` 运行时同样如此：Ctrl+C、`kill`、`kill -9` 之后都不会留下 guacd 进程。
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

## 10. 从 v0.12.x / v0.13.x / v0.14.x 升级

**从 v0.14.x 升级**：v0.15.0 首次启动时把 `config.json` 里的用户名单（`allowed_users`、`admins`、`smtp.username`、
`smtp.from`、预置桌面的 `users`）**就地加密**，日志里出现一行 `warning: the user lists in … were in plain text and
are now sealed`——升级时出现一次是正常的。加密之后 **v0.14.x 读不懂这个文件**，所以同样先备份：

```bash
sudo systemctl stop webvpn
sudo cp -a /var/lib/webvpn /var/lib/webvpn.bak-$(date +%F)
sudo tar -xzf webvpn_v0.15.0_linux_amd64.tar.gz -C /opt/webvpn
sudo systemctl start webvpn
sudo grep -E '"(allowed_users|admins)": "sealed:v1:' /var/lib/webvpn/config.json   # 两行都是密文即完成
```

回退：停止服务 → 换回 v0.14.x → 用备份覆盖 `/var/lib/webvpn` → 启动。

**从 v0.13.x 升级**：先按上面的方式备份，换二进制后重启即可；用户名单同样会被就地加密（见上）。v0.14.0 起 linux_amd64 版内置 guacd，此前为远程桌面
安装的系统 guacd 不再使用：去掉服务里的 `-guacd …` 参数（留着它会继续用系统 guacd）、`LD_LIBRARY_PATH` 设置，
确认日志里出现 `rdp: using the embedded guacd` 后，可以卸载系统的 guacd 软件包。

**从 v0.12.x 升级**：v0.13.0 起首次启动时会**就地加密**两样东西：`webvpn-passkeys.json` 整个文件，以及 `config.json` 里的 SMTP 密码
与 TLS 私钥。加密之后，**v0.12.x 再也读不懂它们**——所以升级前务必备份，回退时连同备份一起恢复。

```bash
sudo systemctl stop webvpn
sudo cp -a /var/lib/webvpn /var/lib/webvpn.bak-$(date +%F)     # 升级前的明文备份，回退用
# 先准备数据密钥（§5.1）；不准备的话，网关会在 -config 同目录自动生成 webvpn-data.key
sudo tar -xzf webvpn_v0.14.0_linux_amd64.tar.gz -C /opt/webvpn
# linux_amd64 版内置 guacd；其他平台如需远程桌面：自备 guacd（§4.3）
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
| `rdp: using the embedded guacd (…), unpacked in 目录` | 使用内置 guacd，已解压并校验 |
| `rdp: stopped N guacd process(es) left by an earlier run` | 清理了上次运行残留的内置 guacd 进程 |
| `rdp: started … on 127.0.0.1:端口` | guacd 已由网关拉起 |
| `rdp: guacd exited (…); restarting in …` | guacd 异常退出，网关按退避间隔重启 |
| `rdp: 用户 → "桌面" (主机:端口) from IP connected as "Windows 账号" (…)` | 远程桌面会话开始；记录了 Windows 账号，**从不记录密码** |
| `rdp: … disconnected after 时长: 原因; up …, down …, copied …, pasted …, refused …` | 会话结束：时长、流量、剪贴板次数与大小（不含内容）、被策略拦截的次数 |
| `rdp: … refused: …` | 连接被拒（权限、策略、guacd 不可用） |
| `rdp: … may not reach 主机: …` | 直连的主机被访问策略拒绝 |
| `created the data key …` | 首次启动生成了数据密钥——**请立即备份** |

常见问题：

- **`… permission denied: the file system under … may be mounted noexec`** —— 解压目录所在分区是 noexec，
  用 `-guacd-dir` 换个目录（§4.1）。
- **`… is writable by other users` / 解压失败** —— 解压目录（或其上层的 `guacd/`）的权限或属主不对，应为服务账号、0700；
  也可以删掉整个 `guacd/` 目录，下次启动重新解压。
- **控制台显示 guacd 不可用：找不到 guacd** —— 非 linux_amd64 平台没装 guacd，或不在查找路径上，用 `-guacd` 指定。
- **guacd 启动后立即退出** —— 看紧接着的 `guacd:` 日志；自备的 guacd 可单独运行 `guacd -v` 看报错，多为找不到库
  （挪动过源码安装目录时设置 `LD_LIBRARY_PATH`，§4.3）。
- **远程桌面连上后很快断开、或一直停在「正在连接」** —— 检查 nginx 的 WebSocket 配置（§7）。
- **剪贴板不同步** —— 浏览器首次读取剪贴板会询问权限，需允许；也可以用工具栏「剪贴板」面板手动收发。
  剪贴板方向受管理员设置限制，只传纯文本。
- **网关拒绝启动：… holds sealed data, but the data key … is missing** —— 数据已加密而密钥丢失，恢复密钥文件
  或设置 `WVPN_DATA_KEY`。
- **…cannot be opened: the data key is not the one it was sealed with, or … altered** —— 密钥不对，或文件被改动过。
