package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Resolver DNS 解析器，带缓存
type Resolver struct {
	servers    []string
	cache      sync.Map // domain -> cacheEntry
	localAddr  string   // 绑定的本地 IP（物理网卡 IP），避免 DNS 查询进 TUN
}

type cacheEntry struct {
	ips     []net.IP
	expires time.Time
}

func NewResolver(servers []string, localAddr string) *Resolver {
	return &Resolver{servers: servers, localAddr: localAddr}
}

// Resolve 解析域名，返回 IP 列表
func (r *Resolver) Resolve(ctx context.Context, domain string) ([]net.IP, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))

	// 查缓存
	if v, ok := r.cache.Load(domain); ok {
		e := v.(cacheEntry)
		if time.Now().Before(e.expires) {
			return e.ips, nil
		}
		r.cache.Delete(domain)
	}

	ips, ttl, err := r.queryUpstream(ctx, domain)
	if err != nil {
		return nil, err
	}

	// 写缓存
	if ttl < 30 {
		ttl = 30
	}
	r.cache.Store(domain, cacheEntry{
		ips:     ips,
		expires: time.Now().Add(time.Duration(ttl) * time.Second),
	})
	return ips, nil
}

func (r *Resolver) queryUpstream(ctx context.Context, domain string) ([]net.IP, uint32, error) {
	if !strings.HasSuffix(domain, ".") {
		domain += "."
	}

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               1,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  dnsmessage.MustNewName(domain),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}

	var lastErr error
	for _, server := range r.servers {
		if !strings.Contains(server, ":") {
			server += ":53"
		}
		ips, ttl, err := r.queryServer(ctx, server, packed)
		if err == nil {
			return ips, ttl, nil
		}
		lastErr = err
	}
	return nil, 0, fmt.Errorf("all DNS servers failed: %w", lastErr)
}

func (r *Resolver) queryServer(ctx context.Context, server string, query []byte) ([]net.IP, uint32, error) {
	d := net.Dialer{}
	// 绑定物理网卡 IP，让 DNS 查询直接走物理网卡，不进 TUN
	if r.localAddr != "" {
		d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(r.localAddr)}
	}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	conn.SetDeadline(deadline)

	if _, err := conn.Write(query); err != nil {
		return nil, 0, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, err
	}

	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:n]); err != nil {
		return nil, 0, err
	}

	var ips []net.IP
	var ttl uint32
	for _, ans := range resp.Answers {
		if a, ok := ans.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, net.IP(a.A[:]))
			if ans.Header.TTL > ttl {
				ttl = ans.Header.TTL
			}
		}
	}
	return ips, ttl, nil
}
