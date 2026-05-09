//go:build !windows

package initial

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	"Goaway/admin/printer"
	"Goaway/global"
	"Goaway/protocol"
	"Goaway/share"

	"github.com/nsf/termbox-go"
)

const (
	NORMAL_ACTIVE = iota
	NORMAL_PASSIVE
	SOCKS5_PROXY_ACTIVE
	HTTP_PROXY_ACTIVE
)

type Options struct {
	Mode              uint8
	Secret            string
	Listen            string
	Connect           string
	Socks5Proxy       string
	Socks5ProxyU      string
	Socks5ProxyP      string
	HttpProxy         string
	Downstream        string
	Domain            string
	TlsEnable         bool
	Heartbeat         bool
	Smtp              bool
	HeartbeatInterval uint64
	CertFile          string
	KeyFile           string
	SmtpDomain        string
	SmtpJitter        uint64
	WsPath            string
	WsProtocol        string
	Config            string
	Bandwidth         string
	LogLevel          string
	LogFile           string
	GraceTimeout      uint64
	Update            bool
	TrojanPass        string
	TrojanSNI         string
	VMessUUID         string
	VMessAlterID      uint64
	VMessSecurity     string
	VlessUUID         string
	VlessFlow         string
	SSHProxyJump      string
	SSHOverHTTPS      bool
	SSHCertPath       string
	SSHMux            bool
	WGPrivateKey      string
	WGPublicKey       string
	WGEndpoint        string
	WGAllowedIPs      string
	WGListenPort      int
	WGKeepAlive       int
	IPSecPSK          string
	IPSecLeftCert     string
	IPSecRightCert    string
	IPSecIKE          string
	IPSecESP          string
	ICMPServer        string
	ICMPPktSize       int
	DNSDomain         string
	DNSDoH            bool
	DNSDoT            bool
	DNSUpstream       string
}

var args *Options

func init() {
	args = new(Options)

	flag.StringVar(&args.Secret, "s", "", "Communication secret")
	flag.StringVar(&args.Listen, "l", "", "Listen port")
	flag.StringVar(&args.Connect, "c", "", "The node address when you actively connect to it")
	flag.StringVar(&args.Socks5Proxy, "socks5-proxy", "", "The socks5 server ip:port you want to use")
	flag.StringVar(&args.Socks5ProxyU, "socks5-proxyu", "", "socks5 username")
	flag.StringVar(&args.Socks5ProxyP, "socks5-proxyp", "", "socks5 password")
	flag.StringVar(&args.HttpProxy, "http-proxy", "", "The http proxy server ip:port you want to use")
	flag.StringVar(&args.Downstream, "down", "raw", "Downstream data type you want to use")
	flag.StringVar(&args.Domain, "domain", "", "Domain name for TLS SNI/WS")
	flag.BoolVar(&args.TlsEnable, "tls-enable", false, "Encrypt connection by TLS")
	flag.BoolVar(&args.Heartbeat, "heartbeat", false, "Send heartbeat packet to first agent")
	flag.BoolVar(&args.Smtp, "smtp", false, "Use SMTP disguise for downstream (equivalent to --down smtp)")
	flag.Uint64Var(&args.HeartbeatInterval, "heartbeat-interval", 10, "Heartbeat interval in seconds (must use with --heartbeat)")
	flag.StringVar(&args.CertFile, "cert", "", "TLS certificate file path")
	flag.StringVar(&args.KeyFile, "key", "", "TLS key file path")
	flag.StringVar(&args.SmtpDomain, "smtp-domain", "", "SMTP domain for disguise")
	flag.Uint64Var(&args.SmtpJitter, "smtp-jitter", 60, "SMTP send jitter in ms (default: 60)")
	flag.StringVar(&args.WsPath, "ws-path", "/api/v1/stream", "WebSocket upgrade path")
	flag.StringVar(&args.WsProtocol, "ws-protocol", "", "WebSocket sub-protocol")
	flag.StringVar(&args.Config, "config", "", "YAML config file path")
	flag.StringVar(&args.Bandwidth, "bandwidth", "", "Bandwidth limit (e.g. 100KB, 1MB)")
	flag.StringVar(&args.LogLevel, "log-level", "info", "Log level: silent/error/warn/info/debug")
	flag.StringVar(&args.LogFile, "log-file", "", "Log file path")
	flag.Uint64Var(&args.GraceTimeout, "grace-timeout", 5, "Graceful shutdown timeout in seconds")
	flag.BoolVar(&args.Update, "update", false, "Check for updates")
	flag.StringVar(&args.TrojanPass, "trojan-pass", "", "Trojan protocol password")
	flag.StringVar(&args.TrojanSNI, "trojan-sni", "", "Trojan TLS SNI domain")
	flag.StringVar(&args.VMessUUID, "vmess-uuid", "", "VMess protocol UUID")
	flag.Uint64Var(&args.VMessAlterID, "vmess-alterid", 0, "VMess alter ID")
	flag.StringVar(&args.VMessSecurity, "vmess-security", "auto", "VMess security: aes-128-gcm/chacha20-poly1305/auto")
	flag.StringVar(&args.VlessUUID, "vless-uuid", "", "VLESS protocol UUID")
	flag.StringVar(&args.VlessFlow, "vless-flow", "", "VLESS flow control (e.g. xtls-rprx-vision)")
	flag.StringVar(&args.SSHProxyJump, "ssh-proxyjump", "", "SSH ProxyJump chain (user@host:port,...)")
	flag.BoolVar(&args.SSHOverHTTPS, "ssh-over-https", false, "Wrap SSH in HTTPS tunnel")
	flag.StringVar(&args.SSHCertPath, "ssh-cert", "", "SSH certificate file path")
	flag.BoolVar(&args.SSHMux, "ssh-mux", false, "Enable SSH ControlMaster multiplexing")
	flag.StringVar(&args.WGPrivateKey, "wg-privatekey", "", "WireGuard private key")
	flag.StringVar(&args.WGPublicKey, "wg-publickey", "", "WireGuard peer public key")
	flag.StringVar(&args.WGEndpoint, "wg-endpoint", "", "WireGuard peer endpoint address")
	flag.StringVar(&args.WGAllowedIPs, "wg-allowedips", "0.0.0.0/0", "WireGuard allowed IPs")
	flag.IntVar(&args.WGListenPort, "wg-listenport", 0, "WireGuard local listen port")
	flag.IntVar(&args.WGKeepAlive, "wg-keepalive", 25, "WireGuard keepalive interval in seconds")
	flag.StringVar(&args.IPSecPSK, "ipsec-presharedkey", "", "IPSec pre-shared key")
	flag.StringVar(&args.IPSecLeftCert, "ipsec-leftcert", "", "IPSec left certificate path")
	flag.StringVar(&args.IPSecRightCert, "ipsec-rightcert", "", "IPSec right certificate path")
	flag.StringVar(&args.IPSecIKE, "ipsec-ike", "aes256gcm16-sha2_256-modp2048", "IPSec IKE proposal")
	flag.StringVar(&args.IPSecESP, "ipsec-esp", "aes256gcm16-sha2_256", "IPSec ESP proposal")
	flag.StringVar(&args.ICMPServer, "icmp-server", "", "ICMP tunnel server address")
	flag.IntVar(&args.ICMPPktSize, "icmp-size", 1024, "ICMP tunnel packet size")
	flag.StringVar(&args.DNSDomain, "dns-domain", "", "DNS tunnel domain name")
	flag.BoolVar(&args.DNSDoH, "dns-doh", false, "Use DNS over HTTPS")
	flag.BoolVar(&args.DNSDoT, "dns-dot", false, "Use DNS over TLS")
	flag.StringVar(&args.DNSUpstream, "dns-upstream", "", "DNS upstream server address")

	flag.Usage = newUsage
}

func newUsage() {
	termbox.Close()

	fmt.Fprintf(os.Stderr, `
Usages:
	>> ./goaway_admin -l <port> -s [secret]
	>> ./goaway_admin -c <ip:port> -s [secret]
	>> ./goaway_admin -c <ip:port> -s [secret] --socks5-proxy <ip:port> --socks5-proxyu [username] --socks5-proxyp [password]

Added options:
	-smtp                       Use SMTP disguise for downstream (equivalent to --down smtp)
	-heartbeat-interval <sec>   Heartbeat interval in seconds (default: 10, must use with --heartbeat)
	-cert <path>                TLS certificate file path
	-key <path>                 TLS key file path
	-smtp-domain <domain>       SMTP domain for disguise
	-smtp-jitter <ms>           SMTP send jitter in ms (default: 60)
	-ws-path <path>             WebSocket upgrade path (default: /api/v1/stream)
	-ws-protocol <proto>        WebSocket sub-protocol
	-config <path>              YAML config file path
	-bandwidth <rate>           Bandwidth limit (e.g. 100KB, 1MB)
	-log-level <level>          Log level: silent/error/warn/info/debug
	-log-file <path>            Log file path
	-grace-timeout <sec>        Graceful shutdown timeout in seconds
	-update                     Check for updates
`)
	flag.PrintDefaults()
}

// applyYamlConfig applies YAML config values to args for flags not explicitly set by user
func applyYamlConfig(cfg *share.Config, visited map[string]bool) {
	if cfg.Listen != "" && !visited["l"] {
		args.Listen = cfg.Listen
	}
	if cfg.Connect != "" && !visited["c"] {
		args.Connect = cfg.Connect
	}
	if cfg.Secret != "" && !visited["s"] {
		args.Secret = cfg.Secret
	}
	if cfg.Socks5Proxy != "" && !visited["socks5-proxy"] {
		args.Socks5Proxy = cfg.Socks5Proxy
	}
	if cfg.Socks5ProxyU != "" && !visited["socks5-proxyu"] {
		args.Socks5ProxyU = cfg.Socks5ProxyU
	}
	if cfg.Socks5ProxyP != "" && !visited["socks5-proxyp"] {
		args.Socks5ProxyP = cfg.Socks5ProxyP
	}
	if cfg.HttpProxy != "" && !visited["http-proxy"] {
		args.HttpProxy = cfg.HttpProxy
	}
	if cfg.Downstream != "" && !visited["down"] {
		args.Downstream = cfg.Downstream
	}
	if cfg.Domain != "" && !visited["domain"] {
		args.Domain = cfg.Domain
	}
	if cfg.TlsEnable && !visited["tls-enable"] {
		args.TlsEnable = cfg.TlsEnable
	}
	if cfg.Heartbeat && !visited["heartbeat"] {
		args.Heartbeat = cfg.Heartbeat
	}
	if cfg.Smtp && !visited["smtp"] {
		args.Smtp = cfg.Smtp
	}
	if cfg.HeartbeatInterval != 0 && !visited["heartbeat-interval"] {
		args.HeartbeatInterval = cfg.HeartbeatInterval
	}
	if cfg.CertFile != "" && !visited["cert"] {
		args.CertFile = cfg.CertFile
	}
	if cfg.KeyFile != "" && !visited["key"] {
		args.KeyFile = cfg.KeyFile
	}
	if cfg.SmtpDomain != "" && !visited["smtp-domain"] {
		args.SmtpDomain = cfg.SmtpDomain
	}
	if cfg.SmtpJitter != 0 && !visited["smtp-jitter"] {
		args.SmtpJitter = cfg.SmtpJitter
	}
	if cfg.WsPath != "" && !visited["ws-path"] {
		args.WsPath = cfg.WsPath
	}
	if cfg.WsProtocol != "" && !visited["ws-protocol"] {
		args.WsProtocol = cfg.WsProtocol
	}
	if cfg.Bandwidth != "" && !visited["bandwidth"] {
		args.Bandwidth = cfg.Bandwidth
	}
	if cfg.LogLevel != "" && !visited["log-level"] {
		args.LogLevel = cfg.LogLevel
	}
	if cfg.LogFile != "" && !visited["log-file"] {
		args.LogFile = cfg.LogFile
	}
	if cfg.GraceTimeout != 0 && !visited["grace-timeout"] {
		args.GraceTimeout = cfg.GraceTimeout
	}
	if cfg.TrojanPass != "" && !visited["trojan-pass"] {
		args.TrojanPass = cfg.TrojanPass
	}
	if cfg.TrojanSNI != "" && !visited["trojan-sni"] {
		args.TrojanSNI = cfg.TrojanSNI
	}
	if cfg.VMessUUID != "" && !visited["vmess-uuid"] {
		args.VMessUUID = cfg.VMessUUID
	}
	if cfg.VMessAlterID != 0 && !visited["vmess-alterid"] {
		args.VMessAlterID = cfg.VMessAlterID
	}
	if cfg.VMessSecurity != "" && !visited["vmess-security"] {
		args.VMessSecurity = cfg.VMessSecurity
	}
	if cfg.VlessUUID != "" && !visited["vless-uuid"] {
		args.VlessUUID = cfg.VlessUUID
	}
	if cfg.VlessFlow != "" && !visited["vless-flow"] {
		args.VlessFlow = cfg.VlessFlow
	}
	if cfg.SSHProxyJump != "" && !visited["ssh-proxyjump"] {
		args.SSHProxyJump = cfg.SSHProxyJump
	}
	if cfg.SSHOverHTTPS && !visited["ssh-over-https"] {
		args.SSHOverHTTPS = cfg.SSHOverHTTPS
	}
	if cfg.SSHCertPath != "" && !visited["ssh-cert"] {
		args.SSHCertPath = cfg.SSHCertPath
	}
	if cfg.SSHMux && !visited["ssh-mux"] {
		args.SSHMux = cfg.SSHMux
	}
	if cfg.WGPrivateKey != "" && !visited["wg-privatekey"] {
		args.WGPrivateKey = cfg.WGPrivateKey
	}
	if cfg.WGPublicKey != "" && !visited["wg-publickey"] {
		args.WGPublicKey = cfg.WGPublicKey
	}
	if cfg.WGEndpoint != "" && !visited["wg-endpoint"] {
		args.WGEndpoint = cfg.WGEndpoint
	}
	if cfg.WGAllowedIPs != "" && !visited["wg-allowedips"] {
		args.WGAllowedIPs = cfg.WGAllowedIPs
	}
	if cfg.WGListenPort != 0 && !visited["wg-listenport"] {
		args.WGListenPort = cfg.WGListenPort
	}
	if cfg.WGKeepAlive != 0 && !visited["wg-keepalive"] {
		args.WGKeepAlive = cfg.WGKeepAlive
	}
	if cfg.IPSecPSK != "" && !visited["ipsec-presharedkey"] {
		args.IPSecPSK = cfg.IPSecPSK
	}
	if cfg.IPSecLeftCert != "" && !visited["ipsec-leftcert"] {
		args.IPSecLeftCert = cfg.IPSecLeftCert
	}
	if cfg.IPSecRightCert != "" && !visited["ipsec-rightcert"] {
		args.IPSecRightCert = cfg.IPSecRightCert
	}
	if cfg.IPSecIKE != "" && !visited["ipsec-ike"] {
		args.IPSecIKE = cfg.IPSecIKE
	}
	if cfg.IPSecESP != "" && !visited["ipsec-esp"] {
		args.IPSecESP = cfg.IPSecESP
	}
	if cfg.ICMPServer != "" && !visited["icmp-server"] {
		args.ICMPServer = cfg.ICMPServer
	}
	if cfg.ICMPPktSize != 0 && !visited["icmp-size"] {
		args.ICMPPktSize = cfg.ICMPPktSize
	}
	if cfg.DNSDomain != "" && !visited["dns-domain"] {
		args.DNSDomain = cfg.DNSDomain
	}
	if cfg.DNSDoH && !visited["dns-doh"] {
		args.DNSDoH = cfg.DNSDoH
	}
	if cfg.DNSDoT && !visited["dns-dot"] {
		args.DNSDoT = cfg.DNSDoT
	}
	if cfg.DNSUpstream != "" && !visited["dns-upstream"] {
		args.DNSUpstream = cfg.DNSUpstream
	}
}

// ParseOptions parses user options
func ParseOptions() *Options {
	flag.Parse()

	if args.Config != "" {
		cfg, err := share.LoadConfig(args.Config)
		if err != nil {
			termbox.Close()
			printer.Fail("[*] Failed to load config file: %s\r\n", err.Error())
			os.Exit(0)
		}
		visited := make(map[string]bool)
		flag.Visit(func(f *flag.Flag) {
			visited[f.Name] = true
		})
		applyYamlConfig(cfg, visited)
	}

	protocol.SmtpDomain = args.SmtpDomain
	protocol.SmtpJitter = args.SmtpJitter
	protocol.WsPath = args.WsPath
	protocol.WsProtocol = args.WsProtocol
	protocol.TrojanPassword = args.TrojanPass
	protocol.TrojanSNI = args.TrojanSNI
	protocol.VMessUUID = args.VMessUUID
	protocol.VMessAlterID = uint16(args.VMessAlterID)
	protocol.VMessSecurity = args.VMessSecurity
	protocol.VlessUUID = args.VlessUUID
	protocol.VlessFlow = args.VlessFlow
	protocol.SSHProxyJump = args.SSHProxyJump
	protocol.SSHOverHTTPS = args.SSHOverHTTPS
	protocol.SSHCertPath = args.SSHCertPath
	protocol.SSHMuxEnabled = args.SSHMux
	protocol.WGPrivateKey = args.WGPrivateKey
	protocol.WGPublicKey = args.WGPublicKey
	protocol.WGEndpoint = args.WGEndpoint
	protocol.WGAllowedIPs = args.WGAllowedIPs
	protocol.WGListenPort = args.WGListenPort
	protocol.WGKeepAlive = args.WGKeepAlive
	protocol.IPSecPreSharedKey = args.IPSecPSK
	protocol.IPSecLeftCert = args.IPSecLeftCert
	protocol.IPSecRightCert = args.IPSecRightCert
	protocol.IPSecIKE = args.IPSecIKE
	protocol.IPSecESP = args.IPSecESP
	protocol.ICMPServer = args.ICMPServer
	protocol.ICMPPacketSize = args.ICMPPktSize
	protocol.DNSDomain = args.DNSDomain
	protocol.DNSUseDoH = args.DNSDoH
	protocol.DNSUseDoT = args.DNSDoT
	protocol.DNSUpstream = args.DNSUpstream

	share.InitLogger(args.LogLevel, args.LogFile)

	global.InitRateLimiter(share.ParseBandwidth(args.Bandwidth))
	global.G_GraceTimeout = args.GraceTimeout

	share.StartAutoReport()

	if args.Update {
		share.CheckUpdate()
	}

	if args.Smtp {
		args.Downstream = "smtp"
	}

	if args.Listen != "" && args.Connect == "" && args.Socks5Proxy == "" && args.HttpProxy == "" {
		args.Mode = NORMAL_PASSIVE
		printer.Warning("[*] Starting admin node on port %s\r\n", args.Listen)
	} else if args.Connect != "" && args.Listen == "" && args.Socks5Proxy == "" && args.HttpProxy == "" {
		args.Mode = NORMAL_ACTIVE
		printer.Warning("[*] Trying to connect node actively")
	} else if args.Connect != "" && args.Listen == "" && args.Socks5Proxy != "" && args.HttpProxy == "" {
		args.Mode = SOCKS5_PROXY_ACTIVE
		printer.Warning("[*] Trying to connect node actively via socks5 proxy %s\r\n", args.Socks5Proxy)
	} else if args.Connect != "" && args.Listen == "" && args.Socks5Proxy == "" && args.HttpProxy != "" {
		args.Mode = HTTP_PROXY_ACTIVE
		printer.Warning("[*] Trying to connect node actively via http proxy %s\r\n", args.HttpProxy)
	} else {
		flag.Usage()
		os.Exit(0)
	}

	if args.Domain == "" && args.Connect != "" {
		addrSlice := strings.SplitN(args.Connect, ":", 2)
		args.Domain = addrSlice[0]
	}

	if err := checkOptions(args); err != nil {
		termbox.Close()
		printer.Fail("[*] Options err: %s\r\n", err.Error())
		os.Exit(0)
	}

	return args
}

// checkOptions validates user options
func checkOptions(option *Options) error {
	var err error

	if args.Connect != "" {
		_, err = net.ResolveTCPAddr("", option.Connect)
	}

	if args.Socks5Proxy != "" {
		_, err = net.ResolveTCPAddr("", option.Socks5Proxy)
	}

	if args.HttpProxy != "" {
		_, err = net.ResolveTCPAddr("", option.HttpProxy)
	}

	return err
}
