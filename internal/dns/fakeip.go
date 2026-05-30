package dns

import (
	"net"
	"sync"
)

// IPHostMap IP→域名 映射表，用于 TUN 层规则匹配
// 全量路由模式下，DNS 解析真实 IP 后存入，SNI 嗅探后也存入
type FakeIPPool struct {
	mu       sync.RWMutex
	ipToHost map[string]string
}

// NewFakeIPPool 创建映射表
func NewFakeIPPool() *FakeIPPool {
	return &FakeIPPool{
		ipToHost: make(map[string]string),
	}
}

// LookupHost 根据 IP 反查域名
func (p *FakeIPPool) LookupHost(ip string) (string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	h, ok := p.ipToHost[ip]
	return h, ok
}

// StoreMapping 存储 IP→域名 映射
func (p *FakeIPPool) StoreMapping(ip, domain string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ipToHost[ip] = domain
}

// LookupIP 根据域名正查 IP（返回第一个已知 IP）
func (p *FakeIPPool) LookupIP(domain string) (net.IP, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for ip, h := range p.ipToHost {
		if h == domain {
			return net.ParseIP(ip), true
		}
	}
	return nil, false
}
