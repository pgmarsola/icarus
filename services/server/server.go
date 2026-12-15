package server

import (
	"icarus/services/profiles"
	"icarus/services/rpc"
	"icarus/services/sse"
	"icarus/structure/core"
	"net"
	"net/http"
)

func StartRPCServer(listener net.Listener, chain *core.Blockchain) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rpc", rpc.HandleRPC)
	mux.HandleFunc("/explorer", sse.HandleExplorerPage)
	mux.HandleFunc("/explorer/stream", sse.MakeExplorerStreamHandler(chain))
	mux.HandleFunc("/profiles", profiles.HandleProfilesPage)
	http.Serve(listener, mux)
}
