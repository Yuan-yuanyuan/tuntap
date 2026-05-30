package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	TUN       TUNConfig   `yaml:"tun"`
	Proxy     ProxyConfig `yaml:"proxy"`
	Rules     []string    `yaml:"rules"`
	RuleFiles []string    `yaml:"rule_files"` // 规则文件路径，每行一条规则，支持 # 注释
	DNS       DNSConfig   `yaml:"dns"`
	Log       LogConfig   `yaml:"log"`
}

type TUNConfig struct {
	Name          string `yaml:"name"`           // TUN 网卡名称
	IP            string `yaml:"ip"`             // 如 10.8.0.100/24
	MTU           int    `yaml:"mtu"`            // 默认 1500
	PhysicalIface string `yaml:"physical_iface"` // 物理网卡名称，如 WLAN；设置后启动/退出时自动重启该网卡
}

type ProxyConfig struct {
	Type          string   `yaml:"type"`           // http / socks5
	Addr          string   `yaml:"addr"`           // host:port
	Username      string   `yaml:"username"`       // 可选
	Password      string   `yaml:"password"`       // 可选
	BypassDomains []string `yaml:"bypass_domains"` // 代理节点域名，启动时自动解析 IP 加进 DIRECT
}

type DNSConfig struct {
	Listen  string   `yaml:"listen"`   // DNS 监听地址，如 127.0.0.1:53
	Servers []string `yaml:"servers"`  // 上游 DNS
}

type LogConfig struct {
	Level string `yaml:"level"` // debug / info / warn / error
	File  string `yaml:"file"`  // 日志文件路径，空则输出到 stderr
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.setDefaults()

	// 加载规则文件，追加到 Rules 列表
	configDir := filepath.Dir(path)
	for _, rf := range cfg.RuleFiles {
		if !filepath.IsAbs(rf) {
			rf = filepath.Join(configDir, rf)
		}
		lines, err := loadRuleFile(rf)
		if err != nil {
			return nil, fmt.Errorf("load rule_file %s: %w", rf, err)
		}
		cfg.Rules = append(cfg.Rules, lines...)
	}

	return cfg, nil
}

// loadRuleFile 读取规则文件，每行一条规则，# 开头为注释
func loadRuleFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rules []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, line)
	}
	return rules, scanner.Err()
}

func (c *Config) setDefaults() {
	if c.TUN.Name == "" {
		c.TUN.Name = "tuntap0"
	}
	if c.TUN.IP == "" {
		c.TUN.IP = "10.8.0.1/24"
	}
	if c.TUN.MTU == 0 {
		c.TUN.MTU = 1500
	}
	if c.DNS.Listen == "" {
		c.DNS.Listen = "127.0.0.1:15353"
	}
	if len(c.DNS.Servers) == 0 {
		c.DNS.Servers = []string{"8.8.8.8:53", "1.1.1.1:53"}
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Proxy.Type == "" {
		c.Proxy.Type = "http"
	}
	// 补全代理地址端口
	if c.Proxy.Addr != "" && !strings.Contains(c.Proxy.Addr, ":") {
		c.Proxy.Addr += ":8080"
	}
}
