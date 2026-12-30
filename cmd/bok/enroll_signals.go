//go:build linux

package main

import (
	"os"
	"os/signal"
	"sync"

	"golang.org/x/sys/unix"
)

// signals decides between a signal and the writing of the files. A signal that comes first
// ends the program, and nothing is signed or written. One that comes later has no effect,
// because a certificate that exists must be on the disk, together with its reply.
type signals struct {
	mu      sync.Mutex
	ending  bool // the program ends because of a signal
	writing bool
}

// watchSignals handles all signals with which somebody usually ends a program. t may be nil.
func watchSignals(t *terminal) *signals {
	// Without these, closing a pipe or a limit for the size of files could end the program
	// between the two files. The functions that write return an error instead. SIGTSTP comes
	// from a key that can be part of a pasted text.
	signal.Ignore(unix.SIGPIPE, unix.SIGXFSZ, unix.SIGTSTP)
	arrived := make(chan os.Signal, 1)
	signal.Notify(arrived, unix.SIGINT, unix.SIGQUIT, unix.SIGTERM)
	// After "nohup", closing the window must not end the program.
	if !signal.Ignored(unix.SIGHUP) {
		signal.Notify(arrived, unix.SIGHUP)
	}
	s := &signals{}
	go func() {
		for range arrived {
			if s.end() {
				t.interrupt()
				os.Exit(1)
			}
		}
	}()
	return s
}

// end reports whether the program may end now.
func (s *signals) end() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ending = !s.writing
	return s.ending
}

// check does not return if a signal ends the program.
func (s *signals) check() {
	s.mu.Lock()
	ending := s.ending
	s.mu.Unlock()
	if ending {
		awaitExit(errSignal)
	}
}

// beginWriting must come directly before the first file is created. It does not return if a
// signal ends the program. From then on, no signal does.
func (s *signals) beginWriting() {
	s.mu.Lock()
	s.writing = !s.ending
	s.mu.Unlock()
	s.check()
}

// endWriting is for a program that waits for somebody afterwards.
func (s *signals) endWriting() {
	s.mu.Lock()
	s.writing = false
	s.mu.Unlock()
}
