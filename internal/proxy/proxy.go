package proxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"golang.org/x/net/proxy"
)

// Config 代理配置
type Config struct {
	Type     string // "http" or "socks5"
	Addr     string
	Username string
	Password string
}

// Dialer 代理拨号器
type Dialer struct {
	cfg        Config
	dialer     proxy.Dialer
	baseDialer *net.Dialer // 绑定物理网卡的底层 dialer，避免连接代理服务器时被 TUN 截获
}

func NewDialer(cfg Config) (*Dialer, error) {
	return NewDialerWithBase(cfg, &net.Dialer{})
}

// NewDialerWithBase 使用指定的底层 dialer 创建代理拨号器
// baseDialer 应绑定到物理网卡 IP，防止连接代理服务器的流量被 TUN 截获
func NewDialerWithBase(cfg Config, baseDialer *net.Dialer) (*Dialer, error) {
	d := &Dialer{cfg: cfg, baseDialer: baseDialer}
	switch cfg.Type {
	case "socks5":
		var auth *proxy.Auth
		if cfg.Username != "" {
			auth = &proxy.Auth{User: cfg.Username, Password: cfg.Password}
		}
		sd, err := proxy.SOCKS5("tcp", cfg.Addr, auth, baseDialer)
		if err != nil {
			return nil, fmt.Errorf("socks5 dialer: %w", err)
		}
		d.dialer = sd
	case "http", "":
		// HTTP 代理通过 CONNECT 方法实现，手动处理
		d.dialer = nil
	default:
		return nil, fmt.Errorf("unsupported proxy type: %s", cfg.Type)
	}
	return d, nil
}

// Dial 通过代理连接目标地址
func (d *Dialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	switch d.cfg.Type {
	case "socks5":
		if cd, ok := d.dialer.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, network, addr)
		}
		return d.dialer.Dial(network, addr)
	case "http", "":
		return d.dialHTTPProxy(ctx, addr)
	}
	return nil, fmt.Errorf("unsupported proxy type: %s", d.cfg.Type)
}

// dialHTTPProxy 通过 HTTP CONNECT 隧道连接目标
func (d *Dialer) dialHTTPProxy(ctx context.Context, addr string) (net.Conn, error) {
	// 如果代理地址是 loopback（127.x），不能用绑定了物理网卡 IP 的 baseDialer
	// Windows 不允许绑定物理网卡 IP 连接 loopback 地址
	dialerToUse := d.baseDialer
	if host, _, err := net.SplitHostPort(d.cfg.Addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			dialerToUse = &net.Dialer{}
		}
	}
	conn, err := dialerToUse.DialContext(ctx, "tcp", d.cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("connect to proxy %s: %w", d.cfg.Addr, err)
	}

	// 发送 CONNECT 请求
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: make(http.Header),
	}
	// 添加认证头
	if d.cfg.Username != "" {
		auth := d.cfg.Username + ":" + d.cfg.Password
		encoded := base64.StdEncoding.EncodeToString([]byte(auth))
		req.Header.Set("Proxy-Authorization", "Basic "+encoded)
	}
	req.Header.Set("User-Agent", "tuntap/1.0")

	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("write CONNECT request: %w", err)
	}

	// 读取响应
	br := newBufReader(conn)
	resp, err := http.ReadResponse(br.r, req)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT failed: %s", resp.Status)
	}

	return conn, nil
}

// ProxyURL 返回代理的 URL（供 http.Transport 使用）
func (d *Dialer) ProxyURL() *url.URL {
	scheme := d.cfg.Type
	if scheme == "" {
		scheme = "http"
	}
	u := &url.URL{
		Scheme: scheme,
		Host:   d.cfg.Addr,
	}
	if d.cfg.Username != "" {
		u.User = url.UserPassword(d.cfg.Username, d.cfg.Password)
	}
	return u
}
