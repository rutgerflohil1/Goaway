package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"Goaway/agent/initial"
	"Goaway/agent/process"
	"Goaway/global"
	"Goaway/protocol"
	"Goaway/share"
)

func init() {
	runtime.GOMAXPROCS(runtime.NumCPU())
}

func main() {
	options := initial.ParseOptions()

	share.GeneratePreAuthToken(options.Secret)

	agent := process.NewAgent(options)

	protocol.SetUpDownStream(options.Upstream, options.Downstream)

	var conn net.Conn
	switch options.Mode {
	case initial.NORMAL_PASSIVE:
		conn, agent.UUID = initial.NormalPassive(options)
	case initial.NORMAL_RECONNECT_ACTIVE:
		fallthrough
	case initial.NORMAL_ACTIVE:
		conn, agent.UUID = initial.NormalActive(options, nil)
	case initial.SOCKS5_PROXY_RECONNECT_ACTIVE:
		fallthrough
	case initial.SOCKS5_PROXY_ACTIVE:
		proxy := share.NewSocks5Proxy(options.Connect, options.Socks5Proxy, options.Socks5ProxyU, options.Socks5ProxyP)
		conn, agent.UUID = initial.NormalActive(options, proxy)
	case initial.HTTP_PROXY_RECONNECT_ACTIVE:
		fallthrough
	case initial.HTTP_PROXY_ACTIVE:
		proxy := share.NewHTTPProxy(options.Connect, options.HttpProxy)
		conn, agent.UUID = initial.NormalActive(options, proxy)
	case initial.IPTABLES_REUSE_PASSIVE:
		defer initial.DeletePortReuseRules(options.Listen, options.ReusePort)
		conn, agent.UUID = initial.IPTableReusePassive(options)
	case initial.SO_REUSE_PASSIVE:
		conn, agent.UUID = initial.SoReusePassive(options)
	default:
		fmt.Printf("[*] Unknown Mode\n")
		os.Exit(1)
	}

	global.InitialGComponent(conn, options.Secret, agent.UUID)
	global.G_TLSEnable = options.TlsEnable

	go listenSignal()

	agent.Run()
}

func listenSignal() {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	<-sigs
	gracefulShutdown()
	os.Exit(0)
}

func gracefulShutdown() {
	if global.G_Component != nil && global.G_Component.Conn != nil {
		global.G_Component.Conn.Close()
	}
	if global.G_GraceTimeout > 0 {
		time.Sleep(time.Duration(global.G_GraceTimeout) * time.Second)
	}
}
