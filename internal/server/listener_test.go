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
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	handled := make(chan net.Conn, 1)
	set := &listenerSet{
		listeners: []net.Listener{ln},
		ctx:       ctx,
		errs:      make(chan error, 1),
		handler:   func(conn net.Conn) { handled <- conn },
	}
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
	select {
	case got := <-handled:
		if got != a {
			t.Fatalf("handled conn = %v, want %v", got, a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the connection was not handled")
	}
	if err := set.Wait(ctx); !errors.Is(err, syscall.EINVAL) {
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
