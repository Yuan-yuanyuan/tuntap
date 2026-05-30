//go:build windows

package tun

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.zx2c4.com/wintun"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"tuntap/internal/dns"
	"tuntap/internal/proxy"
	"tuntap/internal/rules"
)

const (
	nicID = tcpip.NICID(1)
)

// Config TUN 配置
type Config struct {
	Name            string
	IP              string // CIDR，如 10.8.0.100/24
	MTU             int
	DNSAddr         string     // 本地 DNS 监听地址
	ProxyIP         string     // 代理服务器 IP，启动时加 host route 绕过 TUN
	DirectDialer    *net.Dialer // 绑定物理网卡的 dialer，DIRECT 和代理连接都用它，避免路由循环
	PhysicalGateway string     // 物理网关 IP（如 192.168.2.1），启动前检测，避免 TUN 路由干扰
	PhysicalIfaceIP string     // 物理网卡 IP（如 192.168.2.234），启动前检测
}

// Device TUN 设备
type Device struct {
	cfg      Config
	adapter  *wintun.Adapter
	session  wintun.Session
	tunIP    net.IP
	network  *net.IPNet
	rules    *rules.Engine
	proxyDlr *proxy.Dialer
	dnsServ  *dns.Server
	resolver *dns.Resolver

	// TUN 接口索引，用于精确删除路由
	tunIfaceIdx string

	// 绑定到物理网卡的 dialer，用于 DIRECT 连接，避免走 TUN 路由循环
	directDialer *net.Dialer

	// usedNetsh 标记 configureInterface 是否用了 netsh fallback（需要 refreshPhysicalIface）
	usedNetsh bool

	// gVisor netstack
	ns       *stack.Stack
	endpoint *channel.Endpoint

	// 关闭完成信号
	done chan struct{}
}

func New(cfg Config, engine *rules.Engine, pd *proxy.Dialer, dnsServ *dns.Server, resolver *dns.Resolver) (*Device, error) {
	ip, network, err := net.ParseCIDR(cfg.IP)
	if err != nil {
		return nil, fmt.Errorf("parse TUN IP %s: %w", cfg.IP, err)
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1500
	}
	return &Device{
		cfg:      cfg,
		tunIP:    ip,
		network:  network,
		rules:    engine,
		proxyDlr: pd,
		dnsServ:  dnsServ,
		resolver: resolver,
		done:     make(chan struct{}),
	}, nil
}

func (d *Device) Start(ctx context.Context) error {
	// 预检查 wintun.dll
	if err := checkWintunDLL(); err != nil {
		return err
	}

	// 固定 GUID，确保每次复用同一个虚拟网卡
	// 这样网卡名字不会变成 tuntap0 #2, #3...
	guid := windows.GUID{
		Data1: 0x12345678,
		Data2: 0x1234,
		Data3: 0x5678,
		Data4: [8]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0},
	}

	// 先尝试打开已存在的适配器
	adapter, err := wintun.OpenAdapter(d.cfg.Name)
	if err != nil {
		// 不存在则创建新的
		adapter, err = wintun.CreateAdapter(d.cfg.Name, "Wintun", &guid)
		if err != nil {
			return fmt.Errorf("create wintun adapter: %w", err)
		}
		log.Printf("[tun] created new adapter %s", d.cfg.Name)
	} else {
		log.Printf("[tun] reusing existing adapter %s", d.cfg.Name)
	}
	d.adapter = adapter

	session, err := adapter.StartSession(0x400000)
	if err != nil {
		adapter.Close()
		return fmt.Errorf("start wintun session: %w", err)
	}
	d.session = session

	// 配置网卡 IP 和路由
	// 先清理可能残留的旧路由
	d.cleanupRoutes()
	if err := d.configureInterface(); err != nil {
		session.End()
		adapter.Close()
		return err
	}
	// wintun CreateAdapter 会触发网卡枚举导致物理路由消失
	// 路由恢复由 main.go 的 restoreRoutes() 在 Start() 返回后处理

	// 初始化 gVisor netstack
	if err := d.initNetstack(); err != nil {
		session.End()
		adapter.Close()
		return err
	}

	log.Printf("[tun] adapter %s started, IP=%s", d.cfg.Name, d.cfg.IP)

	// 启动 TCP/UDP handler
	go d.handleTCP(ctx)
	go d.handleUDP(ctx)

	// 启动 wintun -> netstack 读包循环
	go d.readLoop(ctx)

	// 启动 netstack -> wintun 写包循环
	go d.writeLoop(ctx)

	// 后台监控物理网卡 IP（已禁用：IP 不会消失）
	// go d.watchPhysicalIP(ctx)

	go func() {
		<-ctx.Done()
		session.End()
		d.cleanupRoutes()
		// 恢复 TUN 接口 DNS 为 DHCP，防止关闭后 DNS 失效
		exec.Command("netsh", "interface", "ip", "set", "dns",
			"name="+d.cfg.Name, "source=dhcp",
		).CombinedOutput()
		// 刷新系统 DNS 缓存
		exec.Command("ipconfig", "/flushdns").CombinedOutput()
		// 关闭 adapter
		adapter.Close()
		log.Printf("[tun] adapter %s closed", d.cfg.Name)
		close(d.done)
	}()

	return nil
}

func (d *Device) configureInterface() error {
	ip, ipNet, _ := net.ParseCIDR(d.cfg.IP)
	mask := ipNet.Mask

	// 用 Win32 AddIPAddress API 直接设置 TUN 网卡 IP
	// 相比 netsh，不触发 Windows PnP 网卡重新枚举，物理网卡路由不会被清除
	iface, err := net.InterfaceByName(d.cfg.Name)
	if err != nil {
		return fmt.Errorf("get interface %s: %w", d.cfg.Name, err)
	}
	if apiErr := addIPAddress(uint32(iface.Index), ip, net.IP(mask)); apiErr != nil {
		// fallback: netsh（会触发 PnP 枚举，但至少能工作）
		log.Printf("[tun] AddIPAddress API failed (%v), falling back to netsh", apiErr)
		out, err := exec.Command("netsh", "interface", "ip", "set", "address",
			"name="+d.cfg.Name, "source=static",
			"addr="+ip.String(),
			fmt.Sprintf("mask=%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3]),
		).CombinedOutput()
		if err != nil {
			return fmt.Errorf("set IP: %w (%s)", err, out)
		}
		d.usedNetsh = true // 标记：需要 refreshPhysicalIface
	}


	exec.Command("netsh", "interface", "ipv4", "set", "subinterface",
		d.cfg.Name, fmt.Sprintf("mtu=%d", d.cfg.MTU), "store=persistent",
	).CombinedOutput()

	// 设置 DNS 为本地劫持地址
	dnsIP := "127.0.0.1"
	if d.cfg.DNSAddr != "" {
		h, _, _ := net.SplitHostPort(d.cfg.DNSAddr)
		if h != "" {
			dnsIP = h
		}
	}
	exec.Command("netsh", "interface", "ip", "set", "dns",
		"name="+d.cfg.Name, "source=static", "addr="+dnsIP,
	).CombinedOutput()

	// 获取 TUN 网卡的接口索引
	iface2, err2 := net.InterfaceByName(d.cfg.Name)
	if err2 != nil {
		return fmt.Errorf("get interface %s: %w", d.cfg.Name, err2)
	}
	ifaceIdx := fmt.Sprintf("%d", iface2.Index)
	d.tunIfaceIdx = ifaceIdx // 保存供 cleanupRoutes 使用，先把代理 IP 加一条 host route 走物理网关
	// 这样代理服务器的流量不会被 TUN 拦截，避免路由循环
	// 注意：如果代理 IP 是 loopback 或本机 IP，不需要加 host route
	if d.cfg.ProxyIP != "" {
		proxyIP := net.ParseIP(d.cfg.ProxyIP)
		if proxyIP != nil && proxyIP.IsLoopback() {
			// loopback 不需要 host route
			log.Printf("[tun] proxy IP %s is loopback, skipping host route", d.cfg.ProxyIP)
		} else if proxyIP != nil {
			// 无论是本机 IP 还是远程 IP，都需要加 host route 指向物理网卡
			// 本机 IP（如 192.168.2.234）同样会被 TUN 路由截获，必须加 /32 host route 绕过
			// 优先用启动前检测到的网关（避免此时 getDefaultGateway 读到 TUN 残留路由）
			gw := d.cfg.PhysicalGateway
			physicalIfaceIP := d.cfg.PhysicalIfaceIP
			if gw == "" || physicalIfaceIP == "" {
				gw, physicalIfaceIP = getDefaultGateway()
			}
			physicalIfaceIdx := getIfaceIndexByIP(physicalIfaceIP)
			if physicalIfaceIdx != "" && gw != "" {
				// 用真实网关（如 192.168.2.1）作为 next hop，指向物理网卡接口
				out, err := exec.Command("route", "add", d.cfg.ProxyIP, "mask", "255.255.255.255",
					gw, "metric", "1", "if", physicalIfaceIdx).CombinedOutput()
				if err != nil {
					log.Printf("[tun] add proxy host route failed: %v (%s)", err, out)
				} else {
					log.Printf("[tun] proxy host route added: %s via gw=%s (if=%s)", d.cfg.ProxyIP, gw, physicalIfaceIdx)
				}
			} else {
				log.Printf("[tun] warning: could not detect physical interface/gateway, proxy may not work")
			}
		}
	}

	// 添加 TUN 路由，覆盖所有公网 IP，排除以下网段：
	// 127.0.0.0/8  loopback
	// 10.0.0.0/8   私有网段
	// 172.16.0.0/12 私有网段
	// 192.168.0.0/16 私有网段
	tunRoutes := []struct{ dst, mask string }{
		// 0.0.0.0/8 - 9.255.255.255（排除 10.0.0.0/8）
		{"0.0.0.0", "255.0.0.0"},     // 0.x.x.x
		{"1.0.0.0", "255.0.0.0"},     // 1.x.x.x
		{"2.0.0.0", "254.0.0.0"},     // 2-3.x.x.x
		{"4.0.0.0", "252.0.0.0"},     // 4-7.x.x.x
		{"8.0.0.0", "254.0.0.0"},     // 8-9.x.x.x
		// 10.0.0.0/8 跳过（私有网段）
		{"11.0.0.0", "255.0.0.0"},    // 11.x.x.x
		{"12.0.0.0", "252.0.0.0"},    // 12-15.x.x.x
		{"16.0.0.0", "240.0.0.0"},    // 16-31.x.x.x
		{"32.0.0.0", "224.0.0.0"},    // 32-63.x.x.x
		{"64.0.0.0", "224.0.0.0"},    // 64-95.x.x.x
		{"96.0.0.0", "240.0.0.0"},    // 96-111.x.x.x
		{"112.0.0.0", "248.0.0.0"},   // 112-119.x.x.x
		{"120.0.0.0", "252.0.0.0"},   // 120-123.x.x.x
		{"124.0.0.0", "254.0.0.0"},   // 124-125.x.x.x
		{"126.0.0.0", "255.0.0.0"},   // 126.x.x.x
		// 127.0.0.0/8 跳过（loopback）
		{"128.0.0.0", "255.0.0.0"},   // 128.x.x.x
		{"129.0.0.0", "255.0.0.0"},   // 129.x.x.x
		{"130.0.0.0", "254.0.0.0"},   // 130-131.x.x.x
		{"132.0.0.0", "252.0.0.0"},   // 132-135.x.x.x
		{"136.0.0.0", "248.0.0.0"},   // 136-143.x.x.x
		{"144.0.0.0", "240.0.0.0"},   // 144-159.x.x.x
		{"160.0.0.0", "248.0.0.0"},   // 160-167.x.x.x
		{"168.0.0.0", "255.0.0.0"},   // 168.x.x.x
		// 169.0.0.0/255.0.0.0 拆分，排除 169.254.0.0/16（link-local，AWS/Azure metadata 等）
		{"169.0.0.0", "255.254.0.0"}, // 169.0-1.x.x
		{"169.2.0.0", "255.254.0.0"}, // 169.2-3.x.x
		{"169.4.0.0", "255.252.0.0"}, // 169.4-7.x.x
		{"169.8.0.0", "255.248.0.0"}, // 169.8-15.x.x
		{"169.16.0.0", "255.240.0.0"},// 169.16-31.x.x
		{"169.32.0.0", "255.224.0.0"},// 169.32-63.x.x
		{"169.64.0.0", "255.192.0.0"},// 169.64-127.x.x
		{"169.128.0.0", "255.128.0.0"},// 169.128-253.x.x（169.254 跳过）
		// 169.254.0.0/16 跳过（link-local）
		{"169.255.0.0", "255.255.0.0"},// 169.255.x.x
		{"170.0.0.0", "254.0.0.0"},   // 170-171.x.x.x
		// 172.16.0.0/12 跳过（私有网段 172.16-31.x.x）
		{"172.0.0.0", "255.240.0.0"}, // 172.0-15.x.x
		{"172.32.0.0", "255.224.0.0"},// 172.32-63.x.x
		{"172.64.0.0", "255.192.0.0"},// 172.64-127.x.x
		{"172.128.0.0", "255.128.0.0"},// 172.128-255.x.x
		{"173.0.0.0", "255.0.0.0"},   // 173.x.x.x
		{"174.0.0.0", "254.0.0.0"},   // 174-175.x.x.x
		{"176.0.0.0", "248.0.0.0"},   // 176-183.x.x.x
		{"184.0.0.0", "248.0.0.0"},   // 184-191.x.x.x
		// 192.0.0.0/8 拆分，排除 192.168.0.0/16
		{"192.0.0.0", "255.255.0.0"}, // 192.0.x.x
		{"192.1.0.0", "255.255.0.0"}, // 192.1.x.x
		{"192.2.0.0", "255.254.0.0"}, // 192.2-3.x.x
		{"192.4.0.0", "255.252.0.0"}, // 192.4-7.x.x
		{"192.8.0.0", "255.248.0.0"}, // 192.8-15.x.x
		{"192.16.0.0", "255.240.0.0"},// 192.16-31.x.x
		{"192.32.0.0", "255.224.0.0"},// 192.32-63.x.x
		{"192.64.0.0", "255.192.0.0"},// 192.64-127.x.x
		{"192.128.0.0", "255.128.0.0"},// 192.128-255.x.x（含192.169-255，跳过192.168）
		// 192.168.0.0/16 跳过（私有网段）
		{"193.0.0.0", "255.0.0.0"},   // 193.x.x.x
		{"194.0.0.0", "254.0.0.0"},   // 194-195.x.x.x
		{"196.0.0.0", "252.0.0.0"},   // 196-199.x.x.x
		{"200.0.0.0", "252.0.0.0"},   // 200-203.x.x.x
		{"204.0.0.0", "252.0.0.0"},   // 204-207.x.x.x
		{"208.0.0.0", "248.0.0.0"},   // 208-215.x.x.x
		{"216.0.0.0", "248.0.0.0"},   // 216-223.x.x.x
		// 224+ 组播/保留，不需要走 TUN
	}
	for _, r := range tunRoutes {
		routeOut, routeErr := exec.Command("route", "add", r.dst, "mask", r.mask, ip.String(), "metric", "1", "if", ifaceIdx).CombinedOutput()
		if routeErr != nil {
			log.Printf("[tun] add route %s/%s failed: %v (%s)", r.dst, r.mask, routeErr, routeOut)
		}
	}
	log.Printf("[tun] routes added via interface %s (idx=%s)", d.cfg.Name, ifaceIdx)
	log.Printf("[tun] interface configured: IP=%s, DNS=%s", d.cfg.IP, dnsIP)

	// 使用传入的 directDialer（已绑定物理网卡 IP），确保 DIRECT 流量不走 TUN
	if d.cfg.DirectDialer != nil {
		d.directDialer = d.cfg.DirectDialer
	} else {
		d.directDialer = &net.Dialer{Timeout: 10 * time.Second}
		log.Printf("[tun] warning: no directDialer provided, DIRECT may loop")
	}
	return nil
}

func (d *Device) cleanupRoutes() {
	d.CleanupRoutes()
}
func (d *Device) Wait() {
	<-d.done
}
func (d *Device) CleanupRoutes() {
	ip, _, _ := net.ParseCIDR(d.cfg.IP)
	if ip == nil {
		return
	}
	gw := ip.String()
	// 删除所有 TUN 路由（与 configureInterface 里的路由列表保持一致）
	tunRoutes := []struct{ dst, mask string }{
		{"0.0.0.0", "255.0.0.0"},
		{"1.0.0.0", "255.0.0.0"},
		{"2.0.0.0", "254.0.0.0"},
		{"4.0.0.0", "252.0.0.0"},
		{"8.0.0.0", "254.0.0.0"},
		{"11.0.0.0", "255.0.0.0"},
		{"12.0.0.0", "252.0.0.0"},
		{"16.0.0.0", "240.0.0.0"},
		{"32.0.0.0", "224.0.0.0"},
		{"64.0.0.0", "224.0.0.0"},
		{"96.0.0.0", "240.0.0.0"},
		{"112.0.0.0", "248.0.0.0"},
		{"120.0.0.0", "252.0.0.0"},
		{"124.0.0.0", "254.0.0.0"},
		{"126.0.0.0", "255.0.0.0"},
		{"128.0.0.0", "255.0.0.0"},
		{"129.0.0.0", "255.0.0.0"},
		{"130.0.0.0", "254.0.0.0"},
		{"132.0.0.0", "252.0.0.0"},
		{"136.0.0.0", "248.0.0.0"},
		{"144.0.0.0", "240.0.0.0"},
		{"160.0.0.0", "248.0.0.0"},
		{"168.0.0.0", "255.0.0.0"},
		{"169.0.0.0", "255.0.0.0"},
		{"170.0.0.0", "254.0.0.0"},
		{"172.0.0.0", "255.240.0.0"},
		{"172.32.0.0", "255.224.0.0"},
		{"172.64.0.0", "255.192.0.0"},
		{"172.128.0.0", "255.128.0.0"},
		{"173.0.0.0", "255.0.0.0"},
		{"174.0.0.0", "254.0.0.0"},
		{"176.0.0.0", "248.0.0.0"},
		{"184.0.0.0", "248.0.0.0"},
		{"192.0.0.0", "255.255.0.0"},
		{"192.1.0.0", "255.255.0.0"},
		{"192.2.0.0", "255.254.0.0"},
		{"192.4.0.0", "255.252.0.0"},
		{"192.8.0.0", "255.248.0.0"},
		{"192.16.0.0", "255.240.0.0"},
		{"192.32.0.0", "255.224.0.0"},
		{"192.64.0.0", "255.192.0.0"},
		{"192.128.0.0", "255.128.0.0"},
		{"193.0.0.0", "255.0.0.0"},
		{"194.0.0.0", "254.0.0.0"},
		{"196.0.0.0", "252.0.0.0"},
		{"200.0.0.0", "252.0.0.0"},
		{"204.0.0.0", "252.0.0.0"},
		{"208.0.0.0", "248.0.0.0"},
		{"216.0.0.0", "248.0.0.0"},
	}
	for _, r := range tunRoutes {
		exec.Command("route", "delete", r.dst, "mask", r.mask, gw, "if", d.tunIfaceIdx).CombinedOutput()
	}
	// 删除代理 host route
	if d.cfg.ProxyIP != "" {
		exec.Command("route", "delete", d.cfg.ProxyIP, "mask", "255.255.255.255").CombinedOutput()
	}
	log.Printf("[tun] routes cleaned up")
}

// getDefaultGateway 获取当前系统默认网关和接口 IP
// 返回 (网关IP, 接口IP)，例如 ("192.168.1.1", "192.168.1.98")
func getDefaultGateway() (gw string, ifaceIP string) {
	out, err := exec.Command("route", "print", "0.0.0.0").CombinedOutput()
	if err != nil {
		return "", ""
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		// 格式: 网络目标 网络掩码 网关 接口IP 跃点数
		if len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			candidate := fields[2]
			iface := fields[3]
			// 排除 TUN 自身（在链路上 / On-link）
			if candidate != "在链路上" && candidate != "On-link" && net.ParseIP(candidate) != nil {
				return candidate, iface
			}
		}
	}
	return "", ""
}

// getIfaceIndexByIP 根据接口 IP 查找接口编号（用于 route add ... if <n>）
func getIfaceIndexByIP(ifaceIP string) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if ipnet.IP.String() == ifaceIP {
					return fmt.Sprintf("%d", iface.Index)
				}
			}
		}
	}
	return ""
}

// initNetstack 初始化 gVisor netstack
func (d *Device) initNetstack() error {
	// channel endpoint：内存队列，连接 wintun 和 netstack
	d.endpoint = channel.New(512, uint32(d.cfg.MTU), "")

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	d.ns = s

	// 创建 NIC
	if tcpErr := s.CreateNIC(nicID, d.endpoint); tcpErr != nil {
		return fmt.Errorf("create NIC: %v", tcpErr)
	}

	// 添加 IP 地址
	protoAddr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(d.tunIP.To4()),
			PrefixLen: 0, // 接受所有目标 IP
		},
	}
	if tcpErr := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); tcpErr != nil {
		return fmt.Errorf("add address: %v", tcpErr)
	}

	// 默认路由：所有流量都走 NIC
	s.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		NIC:         nicID,
	}})

	// 开启 IP 转发（让 netstack 接受非本机 IP 的包）
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)

	// 设置 TCP Forwarder（拦截所有 TCP 连接）
	tcpFwd := tcp.NewForwarder(s, 0, 1024, d.handleTCPRequest)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	return nil
}

// readLoop wintun -> netstack
func (d *Device) readLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		pkt, err := d.session.ReceivePacket()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				time.Sleep(time.Millisecond)
				continue
			}
		}

		data := make([]byte, len(pkt))
		copy(data, pkt)
		d.session.ReleaseReceivePacket(pkt)

		// 喂给 netstack
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(data),
		})
		d.endpoint.InjectInbound(header.IPv4ProtocolNumber, pkb)
		pkb.DecRef()
	}
}

// writeLoop netstack -> wintun
func (d *Device) writeLoop(ctx context.Context) {
	for {
		pkt := d.endpoint.ReadContext(ctx)
		if pkt == nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}

		data := pkt.ToView().AsSlice()
		if len(data) > 0 {
			send, err := d.session.AllocateSendPacket(len(data))
			if err == nil {
				copy(send, data)
				d.session.SendPacket(send)
			}
		}
		pkt.DecRef()
	}
}

// handleTCPRequest TCP Forwarder 回调（每个新连接都会调用）
func (d *Device) handleTCPRequest(r *tcp.ForwarderRequest) {
	// 获取连接信息
	reqDetails := r.ID()
	
	// 创建 endpoint
	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true) // RST
		return
	}

	// 转换为 net.Conn
	conn := gonet.NewTCPConn(&wq, ep)
	r.Complete(false) // ACK

	go d.handleTCPConn(context.Background(), conn, reqDetails)
}

// handleTCP 占位，TCP 由 Forwarder 处理
func (d *Device) handleTCP(ctx context.Context) {
	<-ctx.Done()
}

func (d *Device) handleTCPConn(ctx context.Context, conn net.Conn, reqDetails stack.TransportEndpointID) {
	defer conn.Close()

	// 目标地址
	dstIP := reqDetails.LocalAddress.String()
	dstPort := reqDetails.LocalPort
	dstAddr := fmt.Sprintf("%s:%d", dstIP, dstPort)

	// loopback 流量：必须用默认 dialer（不绑定物理网卡），否则绑定了物理网卡 IP 的 dialer 无法连接 127.0.0.1
	parsedDstIP := net.ParseIP(dstIP)
	if parsedDstIP != nil && parsedDstIP.IsLoopback() {
		remote, err := net.DialTimeout("tcp", dstAddr, 10*time.Second)
		if err != nil {
			log.Printf("[tun] loopback dial %s failed: %v", dstAddr, err)
			return
		}
		defer remote.Close()
		log.Printf("[tun] loopback relay: %s", dstAddr)
		relay(ctx, conn, remote)
		return
	}

	// 查找域名（从 DNS 缓存反查）
	displayHost := dstIP
	if h, ok := d.dnsServ.LookupHost(dstIP); ok {
		displayHost = h
	}

	// 规则匹配
	action := d.rules.MatchAddr(displayHost)

	srcIP := reqDetails.RemoteAddress.String()
	srcPort := reqDetails.RemotePort

	// 如果来源 IP 是物理网卡 IP（即 v2ray 的 SendThrough 出站流量），强制 DIRECT
	// 防止 v2ray 出站 -> TUN 拦截 -> 再发给 v2ray 的死循环
	if d.directDialer != nil && d.directDialer.LocalAddr != nil {
		if tcpAddr, ok := d.directDialer.LocalAddr.(*net.TCPAddr); ok {
			if tcpAddr.IP.String() == srcIP {
				action = rules.ActionDirect
				log.Printf("[tun] TCP %s:%d -> %s:%d [%s] action=DIRECT (physical NIC src, bypass loop)",
					srcIP, srcPort, dstIP, dstPort, displayHost)
			}
		}
	}

	if action != rules.ActionDirect {
		log.Printf("[tun] TCP %s:%d -> %s:%d [%s] action=%s",
			srcIP, srcPort, dstIP, dstPort, displayHost, action)
	}

	switch action {
	case rules.ActionBlock:
		return

	case rules.ActionDirect:
		var remote net.Conn
		var err error
		if d.directDialer != nil {
			remote, err = d.directDialer.DialContext(ctx, "tcp", dstAddr)
		} else {
			remote, err = net.DialTimeout("tcp", dstAddr, 10*time.Second)
		}
		if err != nil {
			log.Printf("[tun] direct dial %s failed: %v", dstAddr, err)
			return
		}
		defer remote.Close()
		relay(ctx, conn, remote)

	case rules.ActionProxy:
		target := fmt.Sprintf("%s:%d", displayHost, dstPort)
		ctx2, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		remote, err := d.proxyDlr.Dial(ctx2, "tcp", target)
		if err != nil {
			log.Printf("[tun] proxy dial %s failed: %v", target, err)
			return
		}
		defer remote.Close()
		relay(ctx, conn, remote)
	}
}

// handleUDP 监听 netstack 的 UDP（主要处理 DNS）
func (d *Device) handleUDP(ctx context.Context) {
	// 监听 UDP 53
	conn, err := gonet.DialUDP(d.ns,
		&tcpip.FullAddress{NIC: nicID, Port: 53},
		nil,
		ipv4.ProtocolNumber,
	)
	if err != nil {
		log.Printf("[tun] UDP/53 listen failed: %v", err)
		return
	}
	defer conn.Close()

	log.Printf("[tun] UDP/53 handler started")
	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}

		query := make([]byte, n)
		copy(query, buf[:n])
		go d.handleDNSQuery(ctx, conn, addr, query)
	}
}

func (d *Device) handleDNSQuery(ctx context.Context, conn net.PacketConn, addr net.Addr, query []byte) {
	domain := extractDNSDomain(query)
	if domain == "" {
		return
	}

	action := d.rules.MatchDomain(domain)
	var ips []net.IP

	if action == rules.ActionBlock {
		ips = nil
	} else {
		ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var err error
		ips, err = d.resolver.Resolve(ctx2, domain)
		if err != nil {
			return
		}
		// 记录 IP -> 域名（写入 dns.Server 的 ipToHost map）
		for _, ip := range ips {
			d.dnsServ.StoreMapping(ip.String(), domain)
		}
	}

	resp, err := dns.BuildDNSResponse(query, ips)
	if err != nil {
		return
	}
	conn.WriteTo(resp, addr)
}

// relay 双向转发，ctx 取消时强制关闭连接
func relay(ctx context.Context, a, b net.Conn) {
	// ctx 取消时关闭两端连接，强制中断 io.Copy
	go func() {
		<-ctx.Done()
		a.Close()
		b.Close()
	}()
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
}

// extractDNSDomain 从 DNS 查询包中提取域名
func extractDNSDomain(payload []byte) string {
	if len(payload) < 12 {
		return ""
	}
	pos := 12
	var labels []string
	for pos < len(payload) {
		length := int(payload[pos])
		if length == 0 {
			break
		}
		pos++
		if pos+length > len(payload) {
			return ""
		}
		labels = append(labels, string(payload[pos:pos+length]))
		pos += length
	}
	return strings.Join(labels, ".")
}

// checkWintunDLL 预检查 wintun.dll 是否存在
func checkWintunDLL() error {
	// 只检查文件是否存在，不调用 RunningVersion()
	// 因为 RunningVersion() 需要驱动已安装，而驱动会在 CreateAdapter 时自动安装
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取 exe 路径失败: %w", err)
	}
	exeDir := filepath.Dir(exePath)
	dllPath := filepath.Join(exeDir, "wintun.dll")

	if _, err := os.Stat(dllPath); err != nil {
		return fmt.Errorf("wintun.dll 不存在于 %s\n请从 https://wintun.net/builds/wintun-0.14.1.zip 下载 amd64 版本并放到 exe 同目录", exeDir)
	}

	log.Printf("[tun] wintun.dll 路径: %s", dllPath)
	return nil
}

// UsedNetsh 返回是否使用了 netsh fallback 设置 IP（即是否需要 refreshPhysicalIface）
func (d *Device) UsedNetsh() bool {
	return d.usedNetsh
}

// addIPAddress 用 Win32 IP Helper API 直接给网卡添加 IP 地址
// 不触发 PnP 网卡重新枚举，物理网卡路由不受影响
// 参考：https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-addipaddress
func addIPAddress(ifaceIndex uint32, ip net.IP, mask net.IP) error {
	iphlpapi := windows.NewLazySystemDLL("iphlpapi.dll")
	addIPAddr := iphlpapi.NewProc("AddIPAddress")

	ip4 := ip.To4()
	mask4 := mask.To4()
	if ip4 == nil || mask4 == nil {
		return fmt.Errorf("only IPv4 supported")
	}

	// Windows API 用小端序 uint32
	ipVal := uint32(ip4[0]) | uint32(ip4[1])<<8 | uint32(ip4[2])<<16 | uint32(ip4[3])<<24
	maskVal := uint32(mask4[0]) | uint32(mask4[1])<<8 | uint32(mask4[2])<<16 | uint32(mask4[3])<<24

	var nteContext, nteInstance uint32
	ret, _, _ := addIPAddr.Call(
		uintptr(ipVal),
		uintptr(maskVal),
		uintptr(ifaceIndex),
		uintptr(unsafe.Pointer(&nteContext)),
		uintptr(unsafe.Pointer(&nteInstance)),
	)
	if ret != 0 {
		return fmt.Errorf("AddIPAddress failed: error code %d", ret)
	}
	return nil
}
