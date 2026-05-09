package share

import (
	"fmt"
	"io/ioutil"
	"os"
	"strings"

	"gopkg.in/yaml.v2"
)

type Config struct {
	Listen            string `yaml:"listen"`
	Connect           string `yaml:"connect"`
	Secret            string `yaml:"secret"`
	Upstream          string `yaml:"upstream"`
	Downstream        string `yaml:"downstream"`
	TlsEnable         bool   `yaml:"tls_enable"`
	Domain            string `yaml:"domain"`
	CertFile          string `yaml:"cert_file"`
	KeyFile           string `yaml:"key_file"`
	Smtp              bool   `yaml:"smtp"`
	SmtpDomain        string `yaml:"smtp_domain"`
	SmtpJitter        uint64 `yaml:"smtp_jitter"`
	WsPath            string `yaml:"ws_path"`
	WsProtocol        string `yaml:"ws_protocol"`
	Bandwidth         string `yaml:"bandwidth"`
	LogLevel          string `yaml:"log_level"`
	LogFile           string `yaml:"log_file"`
	Heartbeat         bool   `yaml:"heartbeat"`
	HeartbeatInterval uint64 `yaml:"heartbeat_interval"`
	Reconnect         uint64 `yaml:"reconnect"`
	Delay             uint64 `yaml:"delay"`
	Procname          string `yaml:"procname"`
	ShellTimeout      uint64 `yaml:"shell_timeout"`
	GraceTimeout      uint64 `yaml:"grace_timeout"`
	Socks5Proxy       string `yaml:"socks5_proxy"`
	Socks5ProxyU      string `yaml:"socks5_proxyu"`
	Socks5ProxyP      string `yaml:"socks5_proxyp"`
	HttpProxy         string `yaml:"http_proxy"`
	Rehost            string `yaml:"rehost"`
	Report            string `yaml:"report"`
	Cs                string `yaml:"cs"`
	TrojanPass        string `yaml:"trojan_pass"`
	TrojanSNI         string `yaml:"trojan_sni"`
	VMessUUID         string `yaml:"vmess_uuid"`
	VMessAlterID      uint64 `yaml:"vmess_alterid"`
	VMessSecurity     string `yaml:"vmess_security"`
	VlessUUID         string `yaml:"vless_uuid"`
	VlessFlow         string `yaml:"vless_flow"`
	SSHProxyJump      string `yaml:"ssh_proxyjump"`
	SSHOverHTTPS      bool   `yaml:"ssh_over_https"`
	SSHCertPath       string `yaml:"ssh_cert"`
	SSHMux            bool   `yaml:"ssh_mux"`
	WGPrivateKey      string `yaml:"wg_privatekey"`
	WGPublicKey       string `yaml:"wg_publickey"`
	WGEndpoint        string `yaml:"wg_endpoint"`
	WGAllowedIPs      string `yaml:"wg_allowedips"`
	WGListenPort      int    `yaml:"wg_listenport"`
	WGKeepAlive       int    `yaml:"wg_keepalive"`
	IPSecPSK          string `yaml:"ipsec_presharedkey"`
	IPSecLeftCert     string `yaml:"ipsec_leftcert"`
	IPSecRightCert    string `yaml:"ipsec_rightcert"`
	IPSecIKE          string `yaml:"ipsec_ike"`
	IPSecESP          string `yaml:"ipsec_esp"`
	ICMPServer        string `yaml:"icmp_server"`
	ICMPPktSize       int    `yaml:"icmp_size"`
	DNSDomain         string `yaml:"dns_domain"`
	DNSDoH            bool   `yaml:"dns_doh"`
	DNSDoT            bool   `yaml:"dns_dot"`
	DNSUpstream       string `yaml:"dns_upstream"`
}

// LoadConfig loads a YAML configuration file from the specified path and returns a Config object
func LoadConfig(path string) (*Config, error) {
	data, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}
	var config Config
	err = yaml.Unmarshal(data, &config)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}
	return &config, nil
}

// ParseBandwidth parses a bandwidth string (e.g. "100KB", "1MB") and returns bytes per second
func ParseBandwidth(bw string) uint64 {
	if bw == "" {
		return 0
	}
	bw = strings.TrimSpace(bw)
	bwUpper := strings.ToUpper(bw)
	var multiplier uint64 = 1
	var numStr string
	if strings.HasSuffix(bwUpper, "GB") {
		multiplier = 1024 * 1024 * 1024
		numStr = bw[:len(bw)-2]
	} else if strings.HasSuffix(bwUpper, "MB") {
		multiplier = 1024 * 1024
		numStr = bw[:len(bw)-2]
	} else if strings.HasSuffix(bwUpper, "KB") {
		multiplier = 1024
		numStr = bw[:len(bw)-2]
	} else if strings.HasSuffix(bwUpper, "B") {
		multiplier = 1
		numStr = bw[:len(bw)-1]
	} else {
		numStr = bw
	}
	var num uint64
	fmt.Sscanf(numStr, "%d", &num)
	return num * multiplier
}

// ConfigFileExists checks whether the configuration file exists
func ConfigFileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
