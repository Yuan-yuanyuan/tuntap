package rules

import (
	"bufio"
	"net"
	"os"
	"strings"
)

// Action 规则动作
type Action int

const (
	ActionProxy  Action = iota // 走代理
	ActionDirect               // 直连
	ActionBlock                // 拦截
)

func (a Action) String() string {
	switch a {
	case ActionProxy:
		return "PROXY"
	case ActionDirect:
		return "DIRECT"
	case ActionBlock:
		return "BLOCK"
	}
	return "UNKNOWN"
}

// Rule 单条规则
type Rule struct {
	Type   string // IP-CIDR / DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / GEOIP / FINAL
	Value  string
	Action Action
	cidr   *net.IPNet // 预解析的 CIDR
}

// Engine 规则引擎
type Engine struct {
	rules       []*Rule
	domainBlack map[string]bool // 黑名单域名（精确）
	domainWhite map[string]bool // 白名单域名（精确）
	finalAction Action
}

func NewEngine(ruleStrs []string) (*Engine, error) {
	e := &Engine{
		domainBlack: make(map[string]bool),
		domainWhite: make(map[string]bool),
		finalAction: ActionProxy, // 默认走代理
	}
	for _, s := range ruleStrs {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if err := e.addRule(s); err != nil {
			return nil, err
		}
	}
	return e, nil
}

func (e *Engine) addRule(s string) error {
	parts := strings.SplitN(s, ",", 3)
	if len(parts) < 2 {
		return nil
	}
	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))

	// FINAL 只有两段
	if ruleType == "FINAL" {
		e.finalAction = parseAction(strings.TrimSpace(parts[1]))
		return nil
	}
	if len(parts) < 3 {
		return nil
	}
	value := strings.TrimSpace(parts[1])
	action := parseAction(strings.TrimSpace(parts[2]))

	r := &Rule{Type: ruleType, Value: value, Action: action}

	if ruleType == "IP-CIDR" {
		_, cidr, err := net.ParseCIDR(value)
		if err != nil {
			return err
		}
		r.cidr = cidr
	}

	// 黑白名单快速索引
	if ruleType == "DOMAIN" {
		if action == ActionBlock {
			e.domainBlack[value] = true
		} else if action == ActionDirect {
			e.domainWhite[value] = true
		}
	}

	e.rules = append(e.rules, r)
	return nil
}

// LoadFile 从文件加载规则（每行一条）
func (e *Engine) LoadFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := e.addRule(line); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// AddDirectIP 动态添加一条 IP-CIDR DIRECT 规则（插入到规则列表最前面）
func (e *Engine) AddDirectIP(ip net.IP) {
	cidrStr := ip.String() + "/32"
	_, cidr, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return
	}
	r := &Rule{Type: "IP-CIDR", Value: cidrStr, Action: ActionDirect, cidr: cidr}
	// 插到最前面，优先匹配
	e.rules = append([]*Rule{r}, e.rules...)
}

// MatchIP 根据目标 IP 匹配规则
func (e *Engine) MatchIP(ip net.IP) Action {
	for _, r := range e.rules {
		switch r.Type {
		case "IP-CIDR":
			if r.cidr.Contains(ip) {
				return r.Action
			}
		}
	}
	return e.finalAction
}

// MatchDomain 根据域名匹配规则
func (e *Engine) MatchDomain(domain string) Action {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))

	// 黑名单优先
	if e.domainBlack[domain] {
		return ActionBlock
	}
	if e.domainWhite[domain] {
		return ActionDirect
	}

	for _, r := range e.rules {
		switch r.Type {
		case "DOMAIN":
			if domain == strings.ToLower(r.Value) {
				return r.Action
			}
		case "DOMAIN-SUFFIX":
			suffix := strings.ToLower(r.Value)
			if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
				return r.Action
			}
		case "DOMAIN-KEYWORD":
			if strings.Contains(domain, strings.ToLower(r.Value)) {
				return r.Action
			}
		}
	}
	return e.finalAction
}

// FinalAction 返回兜底动作（用于判断是否命中了具体规则）
func (e *Engine) FinalAction() Action {
	return e.finalAction
}

// MatchAddr 根据 host:port 匹配（host 可以是 IP 或域名）
func (e *Engine) MatchAddr(host string) Action {
	if ip := net.ParseIP(host); ip != nil {
		return e.MatchIP(ip)
	}
	return e.MatchDomain(host)
}

func parseAction(s string) Action {
	switch strings.ToUpper(s) {
	case "PROXY":
		return ActionProxy
	case "DIRECT":
		return ActionDirect
	case "BLOCK", "REJECT":
		return ActionBlock
	}
	return ActionProxy
}
