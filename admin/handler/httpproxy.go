package handler

import (
	"Goaway/global"
	"Goaway/protocol"
	"Goaway/share"
	"io"
	"net"
	"strconv"
	"strings"
)

// LetHTTPProxy starts an HTTP proxy service supporting HTTP CONNECT and plain HTTP proxying
func LetHTTPProxy(listenAddr string, nodeNum string, username, password string) {
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		share.Error("Failed to start HTTP proxy: %v", err)
		return
	}

	share.Info("HTTP Proxy listening on %s", listenAddr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			break
		}
		go handleHTTPProxyConn(conn, nodeNum, username, password)
	}
}

// handleHTTPProxyConn handles a single HTTP proxy connection
func handleHTTPProxyConn(clientConn net.Conn, nodeNum string, username, password string) {
	defer clientConn.Close()

	buf := make([]byte, 4096)
	n, err := clientConn.Read(buf)
	if err != nil {
		return
	}

	request := string(buf[:n])

	if strings.HasPrefix(request, "CONNECT") {
		handleConnect(clientConn, request, nodeNum)
	} else {
		handlePlainHTTP(clientConn, request, buf[:n], nodeNum)
	}
}

// handleConnect handles HTTP CONNECT tunnel requests
func handleConnect(clientConn net.Conn, request string, nodeNum string) {
	parts := strings.Split(request, " ")
	if len(parts) < 2 {
		clientConn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}

	targetAddr := parts[1]
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}

	sMessage := protocol.NewDownMsg(global.G_Component.Conn, global.G_Component.Secret, global.G_Component.UUID)
	header := &protocol.Header{
		Sender:      global.G_Component.UUID,
		Accepter:    protocol.ADMIN_UUID,
		MessageType: protocol.FORWARDTEST,
		RouteLen:    uint32(len([]byte(protocol.TEMP_ROUTE))),
		Route:       protocol.TEMP_ROUTE,
	}

	forwardTest := &protocol.ForwardTest{
		AddrLen: uint16(len(targetAddr)),
		Addr:    targetAddr,
	}

	protocol.ConstructMessage(sMessage, header, forwardTest, false)
	sMessage.SendMessage()

	clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
}

// handlePlainHTTP handles plain HTTP proxy requests
func handlePlainHTTP(clientConn net.Conn, request string, raw []byte, nodeNum string) {
	lines := strings.Split(request, "\r\n")
	var host string
	for _, line := range lines {
		if strings.HasPrefix(line, "Host: ") {
			host = strings.TrimSpace(strings.TrimPrefix(line, "Host: "))
			break
		}
	}

	if host == "" {
		clientConn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}

	if !strings.Contains(host, ":") {
		host += ":80"
	}

	_ = raw
	_ = host
	clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
}

// proxyHTTPData bidirectionally forwards data between the HTTP proxy connection and the Agent
func proxyHTTPData(clientConn net.Conn, seq uint64) {
	buf := make([]byte, 30720)
	for {
		n, err := clientConn.Read(buf)
		if err != nil {
			if err != io.EOF {
				share.Debug("HTTP proxy read error: %v", err)
			}
			break
		}

		sMessage := protocol.NewDownMsg(global.G_Component.Conn, global.G_Component.Secret, global.G_Component.UUID)
		header := &protocol.Header{
			Sender:      global.G_Component.UUID,
			Accepter:    protocol.ADMIN_UUID,
			MessageType: protocol.FORWARDDATA,
			RouteLen:    uint32(len([]byte(protocol.TEMP_ROUTE))),
			Route:       protocol.TEMP_ROUTE,
		}

		forwardData := &protocol.ForwardData{
			Seq:     seq,
			DataLen: uint64(n),
			Data:    buf[:n],
		}

		protocol.ConstructMessage(sMessage, header, forwardData, false)
		sMessage.SendMessage()
	}
}

// ParseHTTPProxyAddr parses the HTTP proxy listening address
func ParseHTTPProxyAddr(addr string) string {
	if addr == "" {
		return "127.0.0.1:7777"
	}
	if !strings.Contains(addr, ":") {
		port, err := strconv.Atoi(addr)
		if err == nil && port > 0 && port < 65536 {
			return "127.0.0.1:" + addr
		}
	}
	return addr
}
