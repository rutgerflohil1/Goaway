/*
 * @Author: Rutger Flohil
 * @Date: 2026-04-02 17:24:21
 * @LastEditors: Rutger Flohil
 * @LastEditTime: 2026-04-02 17:24:21
 */
package cli

import (
	"fmt"
)

var GOAWAY_VERSION = string([]byte{'V', '2', '.', '2'})

// Banner displays the program logo
func Banner() {
	fmt.Printf(`
			_____ ____  ____  _      ____ ___  _
			/  __//  _ \/  _ \/ \  /|/  _ \\  \//
			| |  _| / \|| / \|| |  ||| / \| \  / 
			| |_//| \_/|| |-||| |/\||| |-|| / /  
			\____\\____/\_/ \|\_/  \|\_/ \|/_/   
				{ GoawayProxyTool %s  Author:Rutger Flohil }
`, GOAWAY_VERSION)
}

// ShowMainHelp prints help information in admin mode
func ShowMainHelp() {
	fmt.Print(`
	help                                      		Show help information
	detail                                   		Display connected nodes' detail
	topo                                      		Display nodes' topology
	use        <id>                          		Select the target node you want to use
	exit                                      		Exit Goaway
  `)
}

// ShowNodeHelp prints help information in node mode
func ShowNodeHelp() {
	fmt.Print(`
	help                                            Show help information
	status                                          Show node status,including socks/forward/backward
	listen                                          Start port listening on current node
	addmemo    <string>                             Add memo for current node
	delmemo                                         Delete memo of current node
	ssh        <ip:port>                            Start SSH through current node
	shell                                           Start an interactive shell on current node
	socks      <lport> [username] [pass]            Start a socks5 server
	stopsocks                                       Shut down socks services
	connect    <ip:port>                            Connect to a new node
	sshtunnel  <ip:sshport> <agent port>            Use sshtunnel to add the node into our topology
	upload     <local filename> <remote filename>   Upload file to current node
	download   <remote filename> <local filename>   Download file from current node
	forward    <lport> <ip:port>                    Forward local port to specific remote ip:port
	stopforward                                     Shut down forward services
	backward    <rport> <lport>                     Backward remote port(agent) to local port(admin)
	stopbackward                                    Shut down backward services
	shutdown                                        Terminate current node
	back                                            Back to parent panel
	exit                                            Exit Goaway
  `)
}
