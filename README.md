# tuntap

Windows TUN 透明代理工具，基于 wintun + gVisor netstack，配合本地 v2ray/xray 代理实现全局流量分流。

## 功能

- 拦截所有 TCP 流量，按规则分流（PROXY / DIRECT / BLOCK）
- 支持 HTTP / SOCKS5 代理
- 内置 DNS 服务，防止 DNS 泄漏
- 支持 bypass_domains：节点域名自动走直连，防止路由循环
- 支持注册为 Windows 系统服务，开机自启，后台无感运行
- 代理地址自动重定向（本机 IP → 127.0.0.1），无需手动配置

## 依赖

- [wintun.dll](https://wintun.net)：放在 `tuntap.exe` 同目录下
- 本地运行的 v2ray / xray（监听 HTTP 或 SOCKS5 端口）
- 管理员权限

## 快速开始

### 1. 准备文件

```
tuntap\
├── tuntap.exe
├── wintun.dll       ← 从 https://wintun.net 下载，解压取 amd64\wintun.dll
└── config.yaml
```

### 2. 配置文件

复制 `config.yaml.example` 为 `config.yaml`，按需修改：

```yaml
tun:
  name: tuntap0        # TUN 网卡名
  ip: 10.8.0.100/24   # TUN 网卡 IP
  mtu: 1500

proxy:
  type: http           # http 或 socks5
  addr: 127.0.0.1:10808  # 本地代理地址（也可填本机 IP，会自动重定向到 127.0.0.1）
  bypass_domains:      # 代理节点域名，自动走直连防止路由循环
    - cloud.example.com

dns:
  listen: 127.0.0.1:15353
  servers:
    - 8.8.8.8
    - 114.114.114.114

rules:
  - type: geoip
    value: CN
    action: DIRECT
  - type: default
    action: PROXY

log:
  file: tuntap.log     # 日志文件路径，留空则输出到控制台
```

### 3. 前台运行（测试用）

以管理员身份运行 PowerShell：

```powershell
.\tuntap.exe
# 或指定配置文件
.\tuntap.exe -config C:\path\to\config.yaml
```

按 `Ctrl+C` 退出。

### 4. 注册为系统服务（推荐）

以管理员身份运行 PowerShell：

```powershell
# 安装服务（使用当前目录的 config.yaml）
.\tuntap.exe install

# 启动服务
.\tuntap.exe start

# 查看状态
.\tuntap.exe status

# 停止服务
.\tuntap.exe stop

# 卸载服务
.\tuntap.exe uninstall
```

服务安装后会设置为**延迟自动启动**（系统启动后等网络就绪再启动），崩溃后自动重启。

服务日志写入 `config.yaml` 中 `log.file` 指定的路径（默认 `tuntap.log`，在 exe 同目录）。

## 路由规则

规则按顺序匹配，支持以下类型：

| 类型 | 示例 | 说明 |
|------|------|------|
| `cidr` | `192.168.0.0/16` | IP 段匹配 |
| `geoip` | `CN` | 国家/地区（基于内置 IP 库） |
| `default` | — | 兜底规则 |

动作：`PROXY`（走代理）、`DIRECT`（直连）、`BLOCK`（丢弃）

## 工作原理

1. 创建 wintun 虚拟网卡，添加公网 IP 路由指向 TUN
2. gVisor netstack 接管 TCP 连接
3. 按规则决定走代理还是直连
4. 代理连接走 `127.0.0.1:port`（loopback），直连走绑定物理网卡 IP 的 dialer
5. 启动/退出时自动恢复 loopback 路由（wintun PnP 枚举会清掉 `127.0.0.1/32`）

## 编译

需要 Linux 环境 + Docker：

```bash
docker run --rm \
  -e GOPROXY=https://goproxy.cn,direct \
  -v $(pwd):/app -w /app \
  golang:1.22-alpine \
  sh -c "GOOS=windows GOARCH=amd64 go build -o tuntap.exe ./cmd/tuntap/"
```

## 注意事项

- 必须以**管理员权限**运行（wintun 驱动安装需要）
- `wintun.dll` 必须和 `tuntap.exe` 在同一目录
- 服务模式下 `config.yaml` 路径相对于 `tuntap.exe` 所在目录
- 退出时会自动清理 TUN 路由，恢复网络状态
- 不支持 UDP 代理（仅 TCP）

## License

MIT
