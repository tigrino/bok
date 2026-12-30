//go:build linux

// Package resolver answers the DNS queries of a phone (DESIGN 15.10). It takes the packets to
// the DNS servers of the VPN out of the stream between the tun device and Nebula, answers the names
// that it knows, and gives all others to the app.
//
// A query comes from any program on the phone, and an answer of the app from any network. Neither
// may cause a panic, block the packets of the phone, or use more than a fixed amount of memory.
package resolver
