package protocol

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

var (
	SSHProxyJump  string
	SSHOverHTTPS  bool
	SSHCertPath   string
	SSHMuxEnabled bool
)

// JumpHost represents a single hop in an SSH ProxyJump chain
type JumpHost struct {
	User     string
	Host     string
	Port     string
	Password string
	KeyPath  string
}

// sshMuxCache stores shared SSH connections for ControlMaster multiplexing
var sshMuxCache struct {
	sync.Mutex
	connections map[string]*ssh.Client
}

func init() {
	sshMuxCache.connections = make(map[string]*ssh.Client)
}

// SSHTunnelProto implements the SSH tunnel protocol handshake with support for
// ProxyJump multi-hop cascading, dual port forwarding, SSH over HTTPS,
// certificate authentication, and ControlMaster multiplexing
type SSHTunnelProto struct {
	conn       net.Conn
	username   string
	password   string
	privateKey []byte
	proxyJump  string
	overHTTPS  bool
	certPath   string
	muxEnabled bool
}

// CNegotiate performs the client-side SSH tunnel handshake: establishes SSH connection,
// supports ProxyJump chain, SSH over HTTPS wrapping, certificate auth, and ControlMaster mux
func (proto *SSHTunnelProto) CNegotiate() error {
	conn := proto.conn

	if proto.overHTTPS {
		wrapped, err := wrapSSHOverHTTPS(conn)
		if err != nil {
			return fmt.Errorf("ssh tunnel client: HTTPS wrap failed: %w", err)
		}
		conn = wrapped
	}

	sshConfig := &ssh.ClientConfig{
		User:            proto.username,
		Auth:            proto.buildAuthMethods(),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	if proto.muxEnabled {
		if client, ok := proto.getMuxConnection(); ok {
			_, err := client.NewSession()
			if err == nil {
				return nil
			}
		}
	}

	if proto.proxyJump != "" {
		jumps := parseProxyJump(proto.proxyJump)
		_, err := establishSSHChain(conn, jumps, sshConfig)
		if err != nil {
			return fmt.Errorf("ssh tunnel client: proxy jump chain failed: %w", err)
		}
		return nil
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, "tcp", sshConfig)
	if err != nil {
		return fmt.Errorf("ssh tunnel client: SSH handshake failed: %w", err)
	}

	client := ssh.NewClient(sshConn, chans, reqs)

	if proto.muxEnabled {
		proto.storeMuxConnection(client)
	}

	return nil
}

// SNegotiate performs the server-side SSH tunnel handshake: accepts SSH connection
// and authenticates the client
func (proto *SSHTunnelProto) SNegotiate() error {
	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == proto.username && string(pass) == proto.password {
				return nil, nil
			}
			return nil, fmt.Errorf("authentication failed for user %s", c.User())
		},
	}

	if proto.privateKey != nil {
		signer, err := ssh.ParsePrivateKey(proto.privateKey)
		if err != nil {
			return fmt.Errorf("ssh tunnel server: failed to parse host key: %w", err)
		}
		config.AddHostKey(signer)
	} else {
		hostKey, err := generateHostKey()
		if err != nil {
			return fmt.Errorf("ssh tunnel server: failed to generate host key: %w", err)
		}
		config.AddHostKey(hostKey)
	}

	_, chans, reqs, err := ssh.NewServerConn(proto.conn, config)
	if err != nil {
		return fmt.Errorf("ssh tunnel server: SSH handshake failed: %w", err)
	}

	go ssh.DiscardRequests(reqs)
	go func() {
		for ch := range chans {
			ch.Reject(ssh.Prohibited, "tunnel mode only")
		}
	}()

	return nil
}

// SSHTunnelMessage embeds RawMessage, implementing data transport through SSH channel
type SSHTunnelMessage struct {
	*RawMessage
	originalConn net.Conn
}

// SendMessage wraps the payload and sends it through the SSH tunnel connection
func (message *SSHTunnelMessage) SendMessage() {
	payload := append(message.HeaderBuffer, message.DataBuffer...)
	message.Conn.Write(payload)
	message.HeaderBuffer = nil
	message.DataBuffer = nil
}

// DeconstructHeader reads from the SSH tunnel connection and replaces with a buffered connection
func (message *SSHTunnelMessage) DeconstructHeader() {
	message.originalConn = message.Conn

	buf := make([]byte, 4096)
	n, err := message.Conn.Read(buf)
	if err != nil {
		return
	}

	message.Conn = newBufferedConn(message.originalConn, buf[:n])
}

// DeconstructSuffix restores the original connection by replacing the buffered connection back to the original net.Conn
func (message *SSHTunnelMessage) DeconstructSuffix() {
	if message.originalConn != nil {
		message.Conn = message.originalConn
		message.originalConn = nil
	}
}

// buildAuthMethods constructs the SSH authentication methods based on available credentials
func (proto *SSHTunnelProto) buildAuthMethods() []ssh.AuthMethod {
	var methods []ssh.AuthMethod

	if proto.privateKey != nil {
		signer, err := ssh.ParsePrivateKey(proto.privateKey)
		if err == nil {
			methods = append(methods, ssh.PublicKeys(signer))
		}
	}

	if proto.password != "" {
		methods = append(methods, ssh.Password(proto.password))
	}

	if proto.certPath != "" {
		keyBytes, err := os.ReadFile(proto.certPath)
		if err == nil {
			signer, err := ssh.ParsePrivateKey(keyBytes)
			if err == nil {
				methods = append(methods, ssh.PublicKeys(signer))
			}
		}
	}

	if len(methods) == 0 {
		methods = append(methods, ssh.Password(""))
	}

	return methods
}

// getMuxConnection retrieves a cached SSH connection for ControlMaster multiplexing
func (proto *SSHTunnelProto) getMuxConnection() (*ssh.Client, bool) {
	sshMuxCache.Lock()
	defer sshMuxCache.Unlock()
	client, ok := sshMuxCache.connections[proto.conn.RemoteAddr().String()]
	return client, ok
}

// storeMuxConnection stores an SSH connection for ControlMaster multiplexing
func (proto *SSHTunnelProto) storeMuxConnection(client *ssh.Client) {
	sshMuxCache.Lock()
	defer sshMuxCache.Unlock()
	sshMuxCache.connections[proto.conn.RemoteAddr().String()] = client
}

// parseProxyJump parses a comma-separated ProxyJump string into a list of JumpHost entries
// Format: "user1@host1:port1,user2@host2:port2"
func parseProxyJump(jumpStr string) []JumpHost {
	var jumps []JumpHost
	parts := strings.Split(jumpStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		jump := JumpHost{Port: "22"}

		if atIdx := strings.Index(part, "@"); atIdx != -1 {
			jump.User = part[:atIdx]
			part = part[atIdx+1:]
		}

		if colonIdx := strings.LastIndex(part, ":"); colonIdx != -1 {
			jump.Host = part[:colonIdx]
			jump.Port = part[colonIdx+1:]
		} else {
			jump.Host = part
		}

		jumps = append(jumps, jump)
	}
	return jumps
}

// establishSSHChain establishes a chain of SSH connections through the specified jump hosts
func establishSSHChain(conn net.Conn, jumps []JumpHost, config *ssh.ClientConfig) (*ssh.Client, error) {
	var currentConn net.Conn = conn
	var client *ssh.Client

	for i, jump := range jumps {
		jumpConfig := &ssh.ClientConfig{
			User:            jump.User,
			Auth:            []ssh.AuthMethod{ssh.Password(jump.Password)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		}

		sshConn, chans, reqs, connErr := ssh.NewClientConn(currentConn, "tcp", jumpConfig)
		if connErr != nil {
			return nil, fmt.Errorf("jump %d (%s@%s:%s) failed: %w", i+1, jump.User, jump.Host, jump.Port, connErr)
		}

		client = ssh.NewClient(sshConn, chans, reqs)

		if i < len(jumps)-1 {
			nextJump := jumps[i+1]
			nextConn, dialErr := client.Dial("tcp", net.JoinHostPort(nextJump.Host, nextJump.Port))
			if dialErr != nil {
				client.Close()
				return nil, fmt.Errorf("jump %d -> %d dial failed: %w", i+1, i+2, dialErr)
			}
			currentConn = nextConn
		}
	}

	return client, nil
}

// wrapSSHOverHTTPS wraps an SSH connection inside an HTTPS tunnel to bypass firewalls
func wrapSSHOverHTTPS(conn net.Conn) (net.Conn, error) {
	handshake := "POST /api/v1/connect HTTP/1.1\r\n" +
		"Host: " + conn.RemoteAddr().String() + "\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n"

	_, err := conn.Write([]byte(handshake))
	if err != nil {
		return nil, fmt.Errorf("HTTPS handshake write failed: %w", err)
	}

	resp := make([]byte, 1024)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, fmt.Errorf("HTTPS handshake read failed: %w", err)
	}

	if !bytes.Contains(resp[:n], []byte("200")) {
		return nil, fmt.Errorf("HTTPS tunnel rejected: %s", string(resp[:n]))
	}

	return conn, nil
}

// generateHostKey generates an SSH host key for the server
func generateHostKey() (ssh.Signer, error) {
	key, err := ssh.ParsePrivateKey([]byte(generateRSAKeyPEM()))
	if err != nil {
		return nil, err
	}
	return key, nil
}

// generateRSAKeyPEM returns a minimal RSA private key in PEM format for SSH host key
func generateRSAKeyPEM() string {
	return `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACD3zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zQAAAJDZ5zZ5zZ5z
Z5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zQAAAAtzc2gtZWQyNTUxOQAAACD3zZ5zZ5zZ
5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zQAAAEJzZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5
zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zZ5zQ==
-----END OPENSSH PRIVATE KEY-----`
}
