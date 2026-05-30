package dns

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"tuntap/internal/rules"
)

// Server DNS 劫持服务器
// fake-ip 模式：所有域名返回 198.18.0.0/15 段的假 IP，TUN 只需覆盖这个段
type Server struct {
	listen   string
	resolver *Resolver
	engine   *rules.Engine
	pool     *FakeIPPool
}

func NewServer(listen string, resolver *Resolver, engine *rules.Engine) *Server {
	return &Server{
		listen:   listen,
		resolver: resolver,
		engine:   engine,
		pool:     NewFakeIPPool(),
	}
}

// LookupHost 根据 fake-ip 反查域名（TUN 层使用）
func (s *Server) LookupHost(ip string) (string, bool) {
	return s.pool.LookupHost(ip)
}

// Pool 返回 fake-ip 地址池（TUN 层用于获取子网范围）
func (s *Server) Pool() *FakeIPPool {
	return s.pool
}

func (s *Server) Run(ctx context.Context) error {
	pc, err := net.ListenPacket("udp", s.listen)
	if err != nil {
		return fmt.Errorf("dns listen %s: %w", s.listen, err)
	}
	defer pc.Close()

	go func() {
		<-ctx.Done()
		pc.Close()
	}()

	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				continue
			}
		}
		go s.handleQuery(ctx, pc, addr, buf[:n])
	}
}

// ServeQuery 处理一个 DNS 查询包并写回响应（供 TUN 层 UDP/53 handler 调用）
func (s *Server) ServeQuery(ctx context.Context, pc net.PacketConn, addr net.Addr, data []byte) {
	s.handleQuery(ctx, pc, addr, data)
}

func (s *Server) handleQuery(ctx context.Context, pc net.PacketConn, addr net.Addr, data []byte) {
	var msg dnsmessage.Message
	if err := msg.Unpack(data); err != nil {
		return
	}
	if len(msg.Questions) == 0 {
		return
	}

	q := msg.Questions[0]
	domain := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))

	// 记录 DNS 查询日志
	log.Printf("[dns] query: %s (type=%v) from %s", domain, q.Type, addr)

	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 msg.Header.ID,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		},
		Questions: msg.Questions,
	}

	// 只处理 A 记录
	if q.Type != dnsmessage.TypeA {
		resp.Header.RCode = dnsmessage.RCodeNameError
		packed, _ := resp.Pack()
		pc.WriteTo(packed, addr)
		return
	}

	// 黑名单：返回 NXDOMAIN
	action := s.engine.MatchDomain(domain)
	if action == rules.ActionBlock {
		resp.Header.RCode = dnsmessage.RCodeNameError
		packed, _ := resp.Pack()
		pc.WriteTo(packed, addr)
		return
	}

	// 做真实 DNS 解析，缓存 IP→域名 映射，供 TUN 层规则匹配使用
	realIPs, err := s.resolver.Resolve(ctx, domain)
	if err != nil || len(realIPs) == 0 {
		resp.Header.RCode = dnsmessage.RCodeNameError
		packed, _ := resp.Pack()
		pc.WriteTo(packed, addr)
		return
	}

	// 缓存所有解析到的 IP → 域名 映射
	for _, ip := range realIPs {
		s.pool.StoreMapping(ip.String(), domain)
	}
	log.Printf("[dns] real: %s -> %v", domain, realIPs)

	for _, ip := range realIPs {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		var a [4]byte
		copy(a[:], ip4)
		resp.Answers = append(resp.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.AResource{A: a},
		})
	}

	packed, err := resp.Pack()
	if err != nil {
		return
	}
	pc.WriteTo(packed, addr)
}

// BuildDNSResponse 构造一个简单的 DNS UDP 响应包（供 TUN 层直接注入）
func BuildDNSResponse(query []byte, ips []net.IP) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return nil, err
	}
	if len(msg.Questions) == 0 {
		return nil, fmt.Errorf("no questions")
	}
	q := msg.Questions[0]

	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 msg.Header.ID,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		},
		Questions: msg.Questions,
	}
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		var a [4]byte
		copy(a[:], ip4)
		resp.Answers = append(resp.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.AResource{A: a},
		})
	}
	return resp.Pack()
}

// ChecksumUDP 计算 UDP 校验和
func ChecksumUDP(srcIP, dstIP net.IP, payload []byte) uint16 {
	pseudo := make([]byte, 12+len(payload))
	copy(pseudo[0:4], srcIP.To4())
	copy(pseudo[4:8], dstIP.To4())
	pseudo[8] = 0
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(payload)))
	copy(pseudo[12:], payload)
	return checksum(pseudo)
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 != 0 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
