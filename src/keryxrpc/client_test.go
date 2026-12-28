package keryxrpc

import (
	"net"
	"sync/atomic"
	"testing"

	w "github.com/keryx-labs/keryx-stratum-bridge/src/keryxrpc/keryxwire"
	"google.golang.org/grpc"
)

type testNode struct {
	streams, requests atomic.Int32
	// perStream ends each stream after that many answers; 0 keeps it open.
	perStream int
}

func (n *testNode) serve(t *testing.T) *Client {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	server.RegisterService(&grpc.ServiceDesc{ServiceName: "protowire.RPC", HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{StreamName: "MessageStream", ClientStreams: true, ServerStreams: true,
			Handler: func(_ any, stream grpc.ServerStream) error {
				n.streams.Add(1)
				for i := 0; n.perStream == 0 || i < n.perStream; i++ {
					var m w.KaspadMessage
					if err := stream.RecvMsg(&m); err != nil {
						return err
					}
					n.requests.Add(1)
					answer := &w.KaspadMessage{Payload: &w.KaspadMessage_GetCurrentNetworkResponse{GetCurrentNetworkResponse: &w.GetCurrentNetworkResponseMessage{CurrentNetwork: "Mainnet"}}}
					if m.GetSubmitTransactionRequest() != nil {
						answer = &w.KaspadMessage{Payload: &w.KaspadMessage_SubmitTransactionResponse{SubmitTransactionResponse: &w.SubmitTransactionResponseMessage{Error: &w.RPCError{Message: "no"}}}}
					}
					if err := stream.SendMsg(answer); err != nil {
						return err
					}
				}
				return nil
			}}}}, struct{}{})
	go server.Serve(listener) //nolint:errcheck
	t.Cleanup(server.Stop)
	client := NewClient(listener.Addr().String())
	t.Cleanup(client.Close)
	return client
}

func TestRequestsShareOneStream(t *testing.T) {
	node := &testNode{}
	client := node.serve(t)
	for range 20 {
		if network, err := client.GetCurrentNetwork(); err != nil || network != "mainnet" {
			t.Fatalf("%q, %v", network, err)
		}
	}
	if _, err := client.SubmitTransaction(&w.RpcTransaction{}); err == nil {
		t.Fatal("refusal not reported")
	} else if _, ok := err.(*RejectedError); !ok {
		t.Fatalf("refusal is a %T", err)
	}
	if n := node.streams.Load(); n != 1 {
		t.Fatalf("%d streams opened", n)
	}
}

func TestAClosedStreamIsReopened(t *testing.T) {
	node := &testNode{perStream: 1}
	client := node.serve(t)
	for range 5 {
		if _, err := client.GetCurrentNetwork(); err != nil {
			t.Fatal(err)
		}
	}
	if n := node.requests.Load(); n != 5 {
		t.Fatalf("%d requests served", n)
	}
}
