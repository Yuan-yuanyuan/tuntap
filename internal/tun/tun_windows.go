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

	// fake-ip 模式：TUN 路由只覆盖 198.18.0.0/15（fake-ip 段）
	// 所有域名 DNS 返回这个段的假 IP，真实公网流量不进 TUN，直连/代理都不会有回包路由问题
	// 全量路由模式：添加覆盖所有公网 IP 的路由，排除私有网段
	// 直连流量绑定物理网卡 IP，回包走物理网卡，不进 TUN
	tunRoutes := []struct{ dst, mask string }{
		{"0.0.0.0", "128.0.0.0"},      // 0.0.0.0/1
		{"128.0.0.0", "192.0.0.0"},    // 128.0.0.0/2
		{"192.0.0.0", "224.0.0.0"},    // 192.0.0.0/3
		{"224.0.0.0", "240.0.0.0"},    // 224.0.0.0/4 (组播，实际不需要，但保持完整)
	}
	for _, r := range tunRoutes {
		exec.Command("route", "add", r.dst, "mask", r.mask,
			ip.String(), "metric", "1", "if", ifaceIdx).CombinedOutput()
	}
	log.Printf("[tun] full-route mode: added %d routes", len(tunRoutes))
	log.Printf("[tun] interface configured: IP=%s, DNS=%s", d.cfg.IP, dnsIP)

	// 全量路由模式：直连流量绑定物理网卡 IP，回包走物理网卡，不进 TUN
	physicalIP := d.cfg.PhysicalIfaceIP
	if physicalIP == "" {
		_, physicalIP = getDefaultGateway()
	}
	d.directDialer = &net.Dialer{
		Timeout:   10 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(physicalIP)},
	}
	log.Printf("[tun] direct dialer bound to physical IP: %s", physicalIP)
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
	// 删除全量路由
	for _, r := range []struct{ dst, mask string }{
		{"0.0.0.0", "128.0.0.0"},
		{"128.0.0.0", "192.0.0.0"},
		{"192.0.0.0", "224.0.0.0"},
		{"224.0.0.0", "240.0.0.0"},
	} {
		exec.Command("route", "delete", r.dst, "mask", r.mask, gw).CombinedOutput()
	}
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

	// 添加 TUN IP 地址，PrefixLen=0 让 gVisor 接受所有目标 IP（混杂模式）
	protoAddr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(d.tunIP.To4()),
			PrefixLen: 0,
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

		// 诊断日志：记录所有进入 TUN 的包
		if len(data) > 20 {
			proto := data[9]
			srcIP := net.IP(data[12:16]).String()
			dstIP := net.IP(data[16:20]).String()
			if proto == 6 { // TCP
				dstPort := uint16(data[22])<<8 | uint16(data[23])
				log.Printf("[tun] readLoop: TCP %s -> %s:%d len=%d", srcIP, dstIP, dstPort, len(data))
			} else if proto == 17 { // UDP
				dstPort := uint16(data[22])<<8 | uint16(data[23])
				if dstPort == 53 {
					log.Printf("[tun] readLoop: UDP/53 %s -> %s len=%d", srcIP, dstIP, len(data))
				}
			}
		}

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

	// DNS 缓存未命中时，对 443 端口尝试 SNI 嗅探
	var sniPeek []byte
	if displayHost == dstIP && dstPort == 443 {
		if sni, peek, err := peekSNI(conn); err == nil && sni != "" {
			displayHost = sni
			sniPeek = peek
			// 顺便缓存 IP→域名
			d.dnsServ.Pool().StoreMapping(dstIP, sni)
		} else if peek != nil {
			sniPeek = peek
		}
	}

	// 规则匹配：先用域名匹配，再用 IP 匹配，取更严格的结果
	// 这样 DOMAIN-SUFFIX 规则即使 DNS 缓存没命中，也能通过反向解析补救
	action := d.rules.MatchAddr(displayHost)

	// 如果域名匹配走了 FINAL（即没有命中任何域名规则），且 displayHost 还是 IP
	// 尝试反向 DNS 解析补一次域名，避免因 DNS 缓存未命中导致直连规则失效
	if displayHost == dstIP {
		if names, err := net.LookupAddr(dstIP); err == nil && len(names) > 0 {
			// LookupAddr 返回的域名带尾点，去掉
			rdnsHost := strings.TrimSuffix(names[0], ".")
			rdnsAction := d.rules.MatchAddr(rdnsHost)
			// 如果反向解析的域名命中了更具体的规则（非 FINAL），用它
			if rdnsAction != d.rules.FinalAction() {
				action = rdnsAction
				displayHost = rdnsHost
			}
		}
	}

	srcIP := reqDetails.RemoteAddress.String()
	srcPort := reqDetails.RemotePort

	log.Printf("[tun] TCP %s:%d -> %s:%d [%s] action=%s",
		srcIP, srcPort, dstIP, dstPort, displayHost, action)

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
		// SNI 嗅探读了部分字节，relay 时拼回客户端读流
		if len(sniPeek) > 0 {
			relayWithPeek(ctx, conn, remote, sniPeek)
		} else {
			relay(ctx, conn, remote)
		}

	case rules.ActionProxy:
		proxyHost := displayHost
		if proxyHost == dstIP {
			if names, err := net.LookupAddr(dstIP); err == nil && len(names) > 0 {
				proxyHost = strings.TrimSuffix(names[0], ".")
			}
		}
		target := fmt.Sprintf("%s:%d", proxyHost, dstPort)
		ctx2, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		remote, err := d.proxyDlr.Dial(ctx2, "tcp", target)
		if err != nil {
			log.Printf("[tun] proxy dial %s failed: %v", target, err)
			return
		}
		defer remote.Close()
		// SNI 嗅探读了部分字节，relay 时拼回客户端读流
		if len(sniPeek) > 0 {
			relayWithPeek(ctx, conn, remote, sniPeek)
		} else {
			relay(ctx, conn, remote)
		}
	}
}

// handleUDP 监听 127.0.0.1:53，拦截系统 DNS 查询，做真实解析并缓存 IP→域名 映射
func (d *Device) handleUDP(ctx context.Context) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		log.Printf("[tun] UDP/53 listen failed: %v", err)
		return
	}
	defer pc.Close()

	log.Printf("[tun] UDP/53 handler started on %s", pc.LocalAddr())
	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		log.Printf("[tun] UDP/53 got %d bytes from %s", n, addr)
		query := make([]byte, n)
		copy(query, buf[:n])
		go d.dnsServ.ServeQuery(ctx, pc, addr, query)
	}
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

// relayWithPeek 与 relay 相同，但先把 peek 字节发给 b，再双向转发
// 用于 SNI 嗅探后：peek 是从 a（客户端）读出的字节，需要先转发给 b（远端）
func relayWithPeek(ctx context.Context, a, b net.Conn, peek []byte) {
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
		// 先把 peek 字节写给 b，再继续转发 a 的后续数据
		if len(peek) > 0 {
			b.Write(peek)
		}
		io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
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

// peekSNI 从 TLS ClientHello 中提取 SNI，返回 (sni, 已读字节, error)
// 已读字节必须拼回连接前端，否则 TLS 握手会失败
func peekSNI(conn net.Conn) (string, []byte, error) {
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	defer conn.SetReadDeadline(time.Time{})

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if n == 0 {
		return "", nil, err
	}
	peek := buf[:n]

	// TLS ClientHello: ContentType=0x16, Version>=0x0301, Handshake=0x01
	if n < 5 || peek[0] != 0x16 || peek[1] < 0x03 {
		return "", peek, nil
	}

	// 跳过 TLS record header (5 bytes) + Handshake header (4 bytes) + client_version (2) + random (32) + session_id_len (1)
	pos := 5 + 4 + 2 + 32
	if pos >= n {
		return "", peek, nil
	}
	sessionIDLen := int(peek[pos])
	pos += 1 + sessionIDLen

	// cipher_suites_length
	if pos+2 > n {
		return "", peek, nil
	}
	cipherLen := int(peek[pos])<<8 | int(peek[pos+1])
	pos += 2 + cipherLen

	// compression_methods_length
	if pos+1 > n {
		return "", peek, nil
	}
	compLen := int(peek[pos])
	pos += 1 + compLen

	// extensions_length
	if pos+2 > n {
		return "", peek, nil
	}
	extLen := int(peek[pos])<<8 | int(peek[pos+1])
	pos += 2
	end := pos + extLen

	for pos+4 <= end && pos+4 <= n {
		extType := int(peek[pos])<<8 | int(peek[pos+1])
		extDataLen := int(peek[pos+2])<<8 | int(peek[pos+3])
		pos += 4
		if extType == 0x0000 { // SNI extension
			// server_name_list_length (2) + name_type (1) + name_length (2)
			if pos+5 > n {
				break
			}
			nameLen := int(peek[pos+3])<<8 | int(peek[pos+4])
			if pos+5+nameLen > n {
				break
			}
			return string(peek[pos+5 : pos+5+nameLen]), peek, nil
		}
		pos += extDataLen
	}
	return "", peek, nil
}
