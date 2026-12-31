package gretunnel

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"
)

// RawConn is the IP protocol 47 socket bound to the tunnel endpoint. It gets a
// copy of every GRE packet addressed to the endpoint (the kernel tunnels
// receive them as well), which is how new APs are noticed. It needs CAP_NET_RAW.
type RawConn struct {
	c    *net.IPConn
	log  *slog.Logger
	done chan struct{}
	wg   sync.WaitGroup
}

// ListenRaw binds the GRE raw socket to the local tunnel endpoint.
func ListenRaw(local net.IP, log *slog.Logger) (*RawConn, error) {
	c, err := net.ListenIP("ip4:47", &net.IPAddr{IP: local})
	if err != nil {
		return nil, fmt.Errorf("gre raw socket on %s: %w", local, err)
	}
	// The data path is the kernel's. A small buffer is enough for the copies
	// and bounds the work under load: overflowing copies are dropped.
	_ = c.SetReadBuffer(256 << 10)
	return &RawConn{c: c, log: log, done: make(chan struct{})}, nil
}

// SendTo implements Sender.
func (r *RawConn) SendTo(gre []byte, dst net.IP) error {
	_, err := r.c.WriteToIP(gre, &net.IPAddr{IP: dst})
	return err
}

// Serve reads packets and hands them to the manager until Close.
func (r *RawConn) Serve(m *Manager) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 65536)
		for {
			n, addr, err := r.c.ReadFromIP(buf)
			if err != nil {
				select {
				case <-r.done:
					return
				default:
				}
				r.log.Warn("GRE raw socket read failed", "error", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			m.HandlePacket(addr.IP, buf[:n])
		}
	}()
}

// RunSweeper calls m.Sweep every 10 seconds until ctx ends.
func RunSweeper(ctx context.Context, m *Manager) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Sweep()
		}
	}
}

// Close stops the reader and closes the socket.
func (r *RawConn) Close() error {
	select {
	case <-r.done:
		return nil
	default:
	}
	close(r.done)
	err := r.c.Close()
	r.wg.Wait()
	return err
}
