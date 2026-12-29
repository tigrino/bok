// Package transport wraps Nebula's UDP sockets. It applies the wire formats of
// package codec and holds everything with state: the replay cache, the notes for
// recv_error, the table of recent handshakes and the counters.
package transport
