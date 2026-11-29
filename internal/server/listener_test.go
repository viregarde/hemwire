package server

import (
	"context"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

type scriptedListener struct {
	net.Listener
	accept func() (net.Conn, error)
}

func (l scriptedListener) Accept() (net.Conn, error) { return l.accept() }

func TestListenerRetriesAndReportsFailure(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	set := &listenerSet{listeners: []net.Listener{ln}, ctx: ctx, accepted: make(chan net.Conn), errs: make(chan error)}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	calls := 0
	go set.acceptLoop(scriptedListener{ln, func() (net.Conn, error) {
		calls++
		switch calls {
		case 1:
			return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
		case 2:
			return a, nil
		default:
			return nil, syscall.EINVAL
		}
	}})
	if got, err := set.Accept(ctx); err != nil || got != a {
		t.Fatalf("Accept = %v, %v", got, err)
	}
	srv := &Server{listeners: set}
	if err := srv.Serve(ctx); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("fatal accept error = %v", err)
	}
}

func TestDefaultWorkersAndCloseStopsServe(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	s, err := New(Options{Config: defaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.listeners.listeners) != 1 {
		t.Fatalf("listeners = %d", len(s.listeners.listeners))
	}
	defer s.Close()
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	conn, err := net.Dial("tcp", s.listeners.listeners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop")
	}
}
