package initial

import (
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"Goaway/protocol"
	"Goaway/share"
	"Goaway/share/transport"
	"Goaway/utils"

	reuseport "github.com/libp2p/go-reuseport"
)

const CHAIN_NAME = "GOAWAY"

var START_FORWARDING string
var STOP_FORWARDING string

func achieveUUID(conn net.Conn, secret string) (uuid string) {
	rMessage := protocol.NewUpMsg(conn, secret, protocol.TEMP_UUID)
	fHeader, fMessage, err := protocol.DestructMessage(rMessage)

	if err != nil {
		conn.Close()
		fmt.Printf("[*] Fail to achieve UUID, Error: %s\n", err.Error())
		os.Exit(1)
	}

	if fHeader.MessageType == protocol.UUID {
		mmess := fMessage.(*protocol.UUIDMess)
		uuid = mmess.UUID
	}

	return uuid
}

func NormalActive(userOptions *Options, proxy share.Proxy) (net.Conn, string) {
	if userOptions.Delay > 0 {
		delaySec := time.Duration(rand.Intn(int(userOptions.Delay)+1)) * time.Second
		fmt.Printf("[*] Delaying %v before connecting...\n", delaySec)
		time.Sleep(delaySec)
	}

	var sMessage, rMessage protocol.Message
	// just say hi!
	hiMess := &protocol.HIMess{
		GreetingLen: uint16(len("Shhh...")),
		Greeting:    "Shhh...",
		UUIDLen:     uint16(len(protocol.TEMP_UUID)),
		UUID:        protocol.TEMP_UUID,
		IsAdmin:     0,
		IsReconnect: 0,
	}

	header := &protocol.Header{
		Sender:      protocol.TEMP_UUID,
		Accepter:    protocol.ADMIN_UUID,
		MessageType: protocol.HI,
		RouteLen:    uint32(len([]byte(protocol.TEMP_ROUTE))),
		Route:       protocol.TEMP_ROUTE,
	}

	for {
		var (
			conn net.Conn
			err  error
		)

		if proxy == nil {
			conn, err = net.Dial("tcp", userOptions.Connect)
		} else {
			conn, err = proxy.Dial()
		}

		if err != nil {
			fmt.Printf("[*] Error occurred: %s\n", err.Error())
			os.Exit(1)
		}

		if userOptions.TlsEnable {
			tlsServerName := userOptions.Domain
			if userOptions.Upstream == "trojan" && protocol.TrojanSNI != "" {
				tlsServerName = protocol.TrojanSNI
			}
			var tlsConfig *tls.Config
			tlsConfig, err = transport.NewClientTLSConfig(tlsServerName, userOptions.CertFile)
			if err != nil {
				fmt.Printf("[*] Error occurred: %s\n", err.Error())
				conn.Close()
				continue
			}
			conn = transport.WrapTLSClientConn(conn, tlsConfig)
			userOptions.Secret = ""
		}

		param := new(protocol.NegParam)
		param.Conn = conn
		param.Domain = userOptions.Domain
		proto := protocol.NewUpProto(param)
		proto.CNegotiate()

		if err := share.ActivePreAuth(conn); err != nil {
			fmt.Printf("[*] Error occurred: %s\n", err.Error())
			os.Exit(1)
		}

		sMessage = protocol.NewUpMsg(conn, userOptions.Secret, protocol.TEMP_UUID)

		protocol.ConstructMessage(sMessage, header, hiMess, false)
		sMessage.SendMessage()

		rMessage = protocol.NewUpMsg(conn, userOptions.Secret, protocol.TEMP_UUID)
		fHeader, fMessage, err := protocol.DestructMessage(rMessage)

		if err != nil {
			conn.Close()
			fmt.Printf("[*] Fail to connect %s, Error: %s\n", conn.RemoteAddr().String(), err.Error())
			os.Exit(1)
		}

		if fHeader.MessageType == protocol.HI {
			mmess := fMessage.(*protocol.HIMess)
			if mmess.Greeting == "Keep silent" && mmess.IsAdmin == 1 {
				uuid := achieveUUID(conn, userOptions.Secret)
				return conn, uuid
			}
		}

		conn.Close()
		fmt.Printf("[*] Admin looks invalid!\n")
		os.Exit(1)
	}
}

func NormalPassive(userOptions *Options) (net.Conn, string) {
	listenAddr, _, err := utils.CheckIPPort(userOptions.Listen)
	if err != nil {
		fmt.Printf("[*] Error occurred: %s\n", err.Error())
		os.Exit(1)
	}

	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Printf("[*] Error occurred: %s\n", err.Error())
		os.Exit(1)
	}

	defer func() {
		listener.Close()
	}()

	var sMessage, rMessage protocol.Message

	hiMess := &protocol.HIMess{
		GreetingLen: uint16(len("Keep silent")),
		Greeting:    "Keep silent",
		UUIDLen:     uint16(len(protocol.TEMP_UUID)),
		UUID:        protocol.TEMP_UUID,
		IsAdmin:     0,
		IsReconnect: 0,
	}

	header := &protocol.Header{
		Sender:      protocol.TEMP_UUID,
		Accepter:    protocol.ADMIN_UUID,
		MessageType: protocol.HI,
		RouteLen:    uint32(len([]byte(protocol.TEMP_ROUTE))),
		Route:       protocol.TEMP_ROUTE,
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("[*] Error occurred: %s\n", err.Error())
			continue
		}

		if userOptions.TlsEnable {
			var tlsConfig *tls.Config
			tlsConfig, err = transport.NewServerTLSConfig(userOptions.CertFile, userOptions.KeyFile)
			if err != nil {
				fmt.Printf("[*] Error occurred: %s\n", err.Error())
				conn.Close()
				continue
			}
			conn = transport.WrapTLSServerConn(conn, tlsConfig)
			// As we have already used TLS, we don't need to use aes inside
			// Set userOptions.Secret as null to disable aes
			userOptions.Secret = ""
		}

		param := new(protocol.NegParam)
		param.Conn = conn
		proto := protocol.NewUpProto(param)
		proto.SNegotiate()

		if err := share.PassivePreAuth(conn); err != nil {
			fmt.Printf("[*] Error occurred: %s\n", err.Error())
			os.Exit(1)
		}

		rMessage = protocol.NewUpMsg(conn, userOptions.Secret, protocol.TEMP_UUID)
		fHeader, fMessage, err := protocol.DestructMessage(rMessage)

		if err != nil {
			fmt.Printf("[*] Fail to set connection from %s, Error: %s\n", conn.RemoteAddr().String(), err.Error())
			conn.Close()
			continue
		}

		if fHeader.MessageType == protocol.HI {
			mmess := fMessage.(*protocol.HIMess)
			if mmess.Greeting == "Shhh..." && mmess.IsAdmin == 1 {
				sMessage = protocol.NewUpMsg(conn, userOptions.Secret, protocol.TEMP_UUID)
				protocol.ConstructMessage(sMessage, header, hiMess, false)
				sMessage.SendMessage()
				uuid := achieveUUID(conn, userOptions.Secret)
				return conn, uuid
			}
		}

		conn.Close()
		fmt.Println("[*] Incoming connection looks invalid.")
	}
}

// IPTable reuse port functions
func IPTableReusePassive(userOptions *Options) (net.Conn, string) {
	// call setReuseSecret first, cuz userOptions.Secret may be cleared if tls is enabled
	setReuseSecret(userOptions)
	SetPortReuseRules(userOptions.Listen, userOptions.ReusePort)
	go waitForExit(userOptions.Listen, userOptions.ReusePort)
	conn, uuid := NormalPassive(userOptions)
	return conn, uuid
}

func waitForExit(localPort, reusedPort string) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM) // listen for ctrl+c and kill signals
	for {
		<-sigs
		DeletePortReuseRules(localPort, reusedPort)
		os.Exit(0)
	}
}

func setReuseSecret(userOptions *Options) {
	firstSecret := utils.GetStringMd5(userOptions.Secret)
	secondSecret := utils.GetStringMd5(firstSecret)
	finalSecret := firstSecret[:24] + secondSecret[:24]
	START_FORWARDING = finalSecret[16:32]
	STOP_FORWARDING = finalSecret[32:]
}

func DeletePortReuseRules(localPort string, reusedPort string) error {
	var cmds []string

	cmds = append(cmds, fmt.Sprintf("iptables -t nat -D PREROUTING -p tcp --dport %s --syn -m recent --rcheck --seconds 3600 --name %s --rsource -j %s", reusedPort, strings.ToLower(CHAIN_NAME), CHAIN_NAME))
	cmds = append(cmds, fmt.Sprintf("iptables -D INPUT -p tcp -m string --string %s --algo bm -m recent --name %s --remove -j ACCEPT", STOP_FORWARDING, strings.ToLower(CHAIN_NAME)))
	cmds = append(cmds, fmt.Sprintf("iptables -D INPUT -p tcp -m string --string %s --algo bm -m recent --set --name %s --rsource -j ACCEPT", START_FORWARDING, strings.ToLower(CHAIN_NAME)))
	cmds = append(cmds, fmt.Sprintf("iptables -t nat -F %s", CHAIN_NAME))
	cmds = append(cmds, fmt.Sprintf("iptables -t nat -X %s", CHAIN_NAME))

	for _, each := range cmds {
		cmd := strings.Split(each, " ")
		exec.Command(cmd[0], cmd[1:]...).Run()
	}

	return nil
}

func SetPortReuseRules(localPort string, reusedPort string) error {
	var cmds []string

	cmds = append(cmds, fmt.Sprintf("iptables -t nat -N %s", CHAIN_NAME))                                                                                                                                      // create a new custom chain
	cmds = append(cmds, fmt.Sprintf("iptables -t nat -A %s -p tcp -j REDIRECT --to-port %s", CHAIN_NAME, localPort))                                                                                           // define the custom chain to redirect traffic to the custom listening port
	cmds = append(cmds, fmt.Sprintf("iptables -A INPUT -p tcp -m string --string %s --algo bm -m recent --set --name %s --rsource -j ACCEPT", START_FORWARDING, strings.ToLower(CHAIN_NAME)))                  // when a packet with a specific string passes through the INPUT chain, add its source address to a specific list
	cmds = append(cmds, fmt.Sprintf("iptables -A INPUT -p tcp -m string --string %s --algo bm -m recent --name %s --remove -j ACCEPT", STOP_FORWARDING, strings.ToLower(CHAIN_NAME)))                          // when a packet with a specific string passes through the INPUT chain, remove its source address from the specific list
	cmds = append(cmds, fmt.Sprintf("iptables -t nat -A PREROUTING -p tcp --dport %s --syn -m recent --rcheck --seconds 3600 --name %s --rsource -j %s", reusedPort, strings.ToLower(CHAIN_NAME), CHAIN_NAME)) // when any packet accesses the specified reuse port, check the specific list; if the source address is in the list and within 3600 seconds, execute the custom chain

	for _, each := range cmds {
		cmd := strings.Split(each, " ")
		exec.Command(cmd[0], cmd[1:]...).Run() // add rule
	}

	return nil
}

// soreuse port functions
func SoReusePassive(userOptions *Options) (net.Conn, string) {
	listenAddr := fmt.Sprintf("%s:%s", userOptions.ReuseHost, userOptions.ReusePort)

	listener, err := reuseport.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Printf("[*] Error occurred: %s\n", err.Error())
		os.Exit(1)
	}

	defer func() {
		listener.Close()
	}()

	var sMessage, rMessage protocol.Message

	hiMess := &protocol.HIMess{
		GreetingLen: uint16(len("Keep silent")),
		Greeting:    "Keep silent",
		UUIDLen:     uint16(len(protocol.TEMP_UUID)),
		UUID:        protocol.TEMP_UUID,
		IsAdmin:     0,
		IsReconnect: 0,
	}

	header := &protocol.Header{
		Sender:      protocol.TEMP_UUID,
		Accepter:    protocol.ADMIN_UUID,
		MessageType: protocol.HI,
		RouteLen:    uint32(len([]byte(protocol.TEMP_ROUTE))),
		Route:       protocol.TEMP_ROUTE,
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("[*] Error occurred: %s\n", err.Error())
			continue
		}

		if userOptions.TlsEnable {
			var tlsConfig *tls.Config
			tlsConfig, err = transport.NewServerTLSConfig(userOptions.CertFile, userOptions.KeyFile)
			if err != nil {
				fmt.Printf("[*] Error occurred: %s\n", err.Error())
				conn.Close()
				continue
			}
			conn = transport.WrapTLSServerConn(conn, tlsConfig)
			userOptions.Secret = ""
		}

		param := new(protocol.NegParam)
		param.Conn = conn
		proto := protocol.NewUpProto(param)
		proto.SNegotiate()

		defer conn.SetReadDeadline(time.Time{})
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))

		buffer := make([]byte, 16)
		count, err := io.ReadFull(conn, buffer)

		if err != nil {
			if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
				go ProxyStream(conn, buffer[:count], userOptions.ReusePort)
				continue
			} else {
				conn.Close()
				continue
			}
		}

		if string(buffer[:count]) == share.AuthToken {
			conn.Write([]byte(share.AuthToken))
		} else {
			go ProxyStream(conn, buffer[:count], userOptions.ReusePort)
			continue
		}

		rMessage = protocol.NewUpMsg(conn, userOptions.Secret, protocol.TEMP_UUID)
		fHeader, fMessage, err := protocol.DestructMessage(rMessage)

		if err != nil {
			fmt.Printf("[*] Fail to set connection from %s, Error: %s\n", conn.RemoteAddr().String(), err.Error())
			conn.Close()
			continue
		}

		if fHeader.MessageType == protocol.HI {
			mmess := fMessage.(*protocol.HIMess)
			if mmess.Greeting == "Shhh..." && mmess.IsAdmin == 1 {
				sMessage = protocol.NewUpMsg(conn, userOptions.Secret, protocol.TEMP_UUID)
				protocol.ConstructMessage(sMessage, header, hiMess, false)
				sMessage.SendMessage()
				uuid := achieveUUID(conn, userOptions.Secret)
				return conn, uuid
			}
		}

		conn.Close()
		fmt.Println("[*] Incoming connection looks invalid.")
	}
}

// conn is not for goaway, proxy conn to right port
func ProxyStream(conn net.Conn, message []byte, report string) {
	reuseAddr := fmt.Sprintf("127.0.0.1:%s", report)

	reuseConn, err := net.Dial("tcp", reuseAddr)

	if err != nil {
		fmt.Println(err)
		return
	}
	// send back the bytes we read before
	reuseConn.Write(message)

	go CopyTraffic(conn, reuseConn)
	CopyTraffic(reuseConn, conn)
}

func CopyTraffic(input, output net.Conn) {
	defer input.Close()

	buf := make([]byte, 10240)

	for {
		count, err := input.Read(buf)
		if err != nil {
			if err == io.EOF && count > 0 {
				output.Write(buf[:count])
			}
			break
		}
		if count > 0 {
			output.Write(buf[:count])
		}
	}
}
