package main

import (
	"log/slog"
	"net"
	"os"
	"time"
)

// notifyReady tells systemd that the node is running, so that services which need the VPN
// can start. A failure does not stop the node.
func notifyReady(l *slog.Logger) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	if err := sendReady(path); err != nil {
		l.Error("Failed to notify systemd", "error", err)
	}
}

func sendReady(path string) error {
	const timeout = time.Second
	conn, err := net.DialTimeout("unixgram", path, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	_, err = conn.Write([]byte("READY=1"))
	return err
}
