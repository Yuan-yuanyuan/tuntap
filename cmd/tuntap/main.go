package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"tuntap/internal/config"
	"tuntap/internal/dns"
	"tuntap/internal/proxy"
	"tuntap/internal/rules"
	"tuntap/internal/tun"

	"golang.org/x/sys/windows/svc"
)

func main() {
	// 判断是否由 Windows SCM 启动（服务模式）
	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatalf("failed to detect service mode: %v", err)
	}
	if isService {
		runWindowsService()
		return
	}

	// 交互式命令行模式
	cmd := ""
	if len(os.Args) >= 2 {
		cmd = strings.ToLower(os.Args[1])
	}

	cfgPath := flag.String("config", "config.yaml", "Path to config file")

	switch cmd {
	case "install":
		flag.CommandLine.Parse(os.Args[2:])
		if err := installService(*cfgPath); err != nil {
			log.Fatalf("install service: %v", err)
		}
		log.Println("service installed successfully")
		log.Println("start with: tuntap.exe start")

	case "uninstall":
		if err := uninstallService(); err != nil {
			log.Fatalf("uninstall service: %v", err)
		}
		log.Println("service uninstalled successfully")

	case "start":
		if err := startService(); err != nil {
			log.Fatalf("start service: %v", err)
		}
		log.Println("service started")

	case "stop":
		if err := stopService(); err != nil {
			log.Fatalf("stop service: %v", err)
		}
		log.Println("service stopped")

	case "status":
		if err := statusService(); err != nil {
			log.Fatalf("query service: %v", err)
		}

	default:
		// 直接前台运行
		flag.Parse()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sig
			log.Println("[main] shutting down...")
			cancel()
		}()

		if err := runProxy(ctx, *cfgPath); err != nil {
			log.Fatalf("run: %v", err)
		}
	}
}

// runProxy 是核心业务逻辑，供前台模式和服务模式共用
func runProxy(ctx context.Context, cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// 配置日志：服务模式下必须写文件，否则日志丢失
	if cfg.Log.File != "" {
		f, err := os.OpenFile(cfg.Log.File, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return fmt.Errorf("open log file: %w", err)
		}
		defer f.Close()
		log.SetOutput(f)
	}
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	// 初始化规则引擎
	engine, err := rules.NewEngine(cfg.Rules)
	if err != nil {
		return fmt.Errorf("init rules: %w", err)
	}

	// 启动前检测物理网卡信息（TUN 未启动，路由表干净）
	physicalIP := detectPhysicalIP()
	physicalGateway := detectPhysicalGateway()
	physicalIface := detectIfaceByIP(physicalIP)
	log.Printf("[main] physical: IP=%s gateway=%s iface=%s", physicalIP, physicalGateway, physicalIface)

	// baseDialer 绑定物理网卡 IP，确保 DIRECT 流量不走 TUN
	var baseDialer *net.Dialer
	if physicalIP != "" {
		baseDialer = &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(physicalIP)}}
	} else {
		baseDialer = &net.Dialer{}
		log.Printf("[main] warning: could not detect physical IP, DIRECT traffic may loop")
	}

	// 如果代理地址是本机 IP，替换为 127.0.0.1
	// v2ray 监听 0.0.0.0，127.0.0.1 可以连通，且不会有路由问题
	proxyAddr := cfg.Proxy.Addr
	if physicalIP != "" {
		if host, port, err := net.SplitHostPort(proxyAddr); err == nil && host == physicalIP {
			proxyAddr = "127.0.0.1:" + port
			log.Printf("[main] proxy addr redirected: %s -> %s", cfg.Proxy.Addr, proxyAddr)
		}
	}

	pd, err := proxy.NewDialerWithBase(proxy.Config{
		Type:     cfg.Proxy.Type,
		Addr:     proxyAddr,
		Username: cfg.Proxy.Username,
		Password: cfg.Proxy.Password,
	}, baseDialer)
	if err != nil {
		return fmt.Errorf("init proxy: %w", err)
	}
	log.Printf("[main] proxy: %s://%s", cfg.Proxy.Type, proxyAddr)

	// 初始化 DNS
	resolver := dns.NewResolver(cfg.DNS.Servers, physicalIP)
	dnsServ := dns.NewServer(cfg.DNS.Listen, resolver, engine)

	// 解析代理 IP（用重定向后的地址，确保 tun 层 host route 和实际连接地址一致）
	proxyIP := ""
	if host, _, err := net.SplitHostPort(proxyAddr); err == nil {
		proxyIP = host
	}

	// 解析 bypass_domains，把节点域名的 IP 提前加进 DIRECT 规则，防止路由循环
	for _, domain := range cfg.Proxy.BypassDomains {
		ips, err := net.LookupHost(domain)
		if err != nil {
			log.Printf("[main] bypass_domain %s resolve failed: %v", domain, err)
			continue
		}
		for _, ipStr := range ips {
			ip := net.ParseIP(ipStr)
			if ip == nil || ip.To4() == nil {
				continue
			}
			engine.AddDirectIP(ip)
			log.Printf("[main] bypass_domain %s -> %s (DIRECT)", domain, ipStr)
		}
	}

	// 启动 DNS 服务
	go func() {
		if err := dnsServ.Run(ctx); err != nil {
			log.Printf("[main] DNS server error: %v", err)
		}
	}()
	log.Printf("[main] DNS server on %s", cfg.DNS.Listen)

	dev, err := tun.New(tun.Config{
		Name:            cfg.TUN.Name,
		IP:              cfg.TUN.IP,
		MTU:             cfg.TUN.MTU,
		DNSAddr:         cfg.DNS.Listen,
		ProxyIP:         proxyIP,
		DirectDialer:    baseDialer,
		PhysicalGateway: physicalGateway,
		PhysicalIfaceIP: physicalIP,
	}, engine, pd, dnsServ, resolver)
	if err != nil {
		return fmt.Errorf("init TUN: %w", err)
	}

	if err := dev.Start(ctx); err != nil {
		return fmt.Errorf("start TUN: %w", err)
	}
	log.Printf("[main] TUN started: %s IP=%s", cfg.TUN.Name, cfg.TUN.IP)

	// wintun.CreateAdapter 触发 Windows PnP 网卡枚举，导致 loopback 路由被清除
	// proxy 已重定向到 127.0.0.1，只需恢复 loopback 路由即可（毫秒级，无感）
	restoreLoopback()

	// 全量路由模式：把物理网卡 DNS 改成 127.0.0.1
	// handleUDP 监听 127.0.0.1:53，做真实解析并缓存 IP→域名 映射
	if physicalIface != "" {
		exec.Command("netsh", "interface", "ip", "set", "dns",
			"name="+physicalIface, "source=static", "addr=127.0.0.1").CombinedOutput()
		log.Printf("[main] physical NIC DNS set to 127.0.0.1")
	}

	// 添加防火墙规则放行 DNS 端口
	if _, port, err := net.SplitHostPort(cfg.DNS.Listen); err == nil {
		exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name=tuntap-dns", "protocol=UDP", "dir=in",
			"localport="+port, "action=allow").CombinedOutput()
	}

	// 等待 ctx 取消（前台模式由信号触发，服务模式由 SCM Stop 触发）
	<-ctx.Done()

	log.Printf("[main] shutting down...")
	dev.Wait()

	// 删除防火墙规则
	exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=tuntap-dns").CombinedOutput()

	// 恢复物理网卡 DNS 为 DHCP
	if physicalIface != "" {
		exec.Command("netsh", "interface", "ip", "set", "dns",
			"name="+physicalIface, "source=dhcp").CombinedOutput()
		log.Printf("[main] physical NIC DNS restored to DHCP")
	}

	// 退出后恢复 loopback 路由
	restoreLoopback()
	log.Printf("[main] bye")
	return nil
}

// restoreLoopback 恢复 loopback 网卡路由
// wintun PnP 枚举会清掉 127.0.0.1/32，需要重新设置
func restoreLoopback() {
	exec.Command("netsh", "interface", "ip", "set", "address",
		"name=Loopback Pseudo-Interface 1", "source=static",
		"addr=127.0.0.1", "mask=255.0.0.0").CombinedOutput()
}

// detectPhysicalIP 通过 UDP dial 检测物理出口 IP（不实际发包）
func detectPhysicalIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr := conn.LocalAddr().(*net.UDPAddr)
	if addr.IP.IsLoopback() || addr.IP.IsUnspecified() {
		return ""
	}
	return addr.IP.String()
}

// detectPhysicalGateway 通过路由表检测物理网关 IP，必须在 TUN 启动前调用
func detectPhysicalGateway() string {
	out, err := exec.Command("route", "print", "0.0.0.0").CombinedOutput()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			candidate := fields[2]
			if candidate != "在链路上" && candidate != "On-link" && net.ParseIP(candidate) != nil {
				return candidate
			}
		}
	}
	return ""
}

// detectIfaceByIP 通过 IP 地址反查网卡名称
func detectIfaceByIP(ip string) string {
	if ip == "" {
		return ""
	}
	target := net.ParseIP(ip)
	if target == nil {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.Equal(target) {
				return iface.Name
			}
		}
	}
	return ""
}
