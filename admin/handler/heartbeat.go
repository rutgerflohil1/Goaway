package handler

import (
	"Goaway/admin/topology"
	"Goaway/global"
	"Goaway/protocol"
	"time"
)

// LetHeartbeat periodically sends heartbeat packets to the specified node
func LetHeartbeat(topo *topology.Topology, interval uint64) {
	topoTask := &topology.TopoTask{
		Mode:    topology.GETUUID,
		UUIDNum: 0,
	}

	topo.TaskChan <- topoTask
	topoResult := <-topo.ResultChan
	uuid := topoResult.UUID

	topoTask = &topology.TopoTask{
		Mode: topology.GETROUTE,
		UUID: uuid,
	}
	topo.TaskChan <- topoTask
	topoResult = <-topo.ResultChan
	route := topoResult.Route

	for {
		time.Sleep(time.Duration(interval) * time.Second)

		sMessage := protocol.NewDownMsg(global.G_Component.Conn, global.G_Component.Secret, global.G_Component.UUID)

		header := &protocol.Header{
			Sender:      protocol.ADMIN_UUID,
			Accepter:    uuid,
			MessageType: protocol.HEARTBEAT,
			RouteLen:    uint32(len([]byte(route))),
			Route:       route,
		}

		HBMess := &protocol.HeartbeatMsg{
			Ping: 1,
		}

		protocol.ConstructMessage(sMessage, header, HBMess, false)
		sMessage.SendMessage()
	}
}
