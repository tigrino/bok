package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// terminal is the terminal of the process, also if input and output are pipes.
//
// It protects against a message that somebody pastes into it. Whatever arrives besides the
// answer to a question is thrown away and reaches neither the next question nor the shell.
type terminal struct {
	fd    int
	out   io.Writer
	state unix.Termios // as it was at the beginning
	ended atomic.Bool  // a signal ends the program
}

// openTerminal returns nil if the process has no terminal.
func openTerminal() *terminal {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		unix.Close(fd)
		return nil
	}
	t := &terminal{fd: fd, out: safeWriter{os.NewFile(uintptr(fd), "terminal")}, state: *state}

	// These keys would end or stop the program in the middle of a pasted text, and the rest
	// would go to the shell.
	signal.Ignore(unix.SIGTSTP)
	ended := make(chan os.Signal, 1)
	signal.Notify(ended, unix.SIGINT, unix.SIGQUIT, unix.SIGTERM, unix.SIGHUP)
	go func() {
		<-ended
		t.ended.Store(true)
		t.close()
		os.Exit(1)
	}()
	return t
}

// close throws away waiting input and restores the settings. It accepts nil.
func (t *terminal) close() {
	if t != nil {
		t.discard()
	}
}

func (t *terminal) print(text string) error {
	if _, err := io.WriteString(t.out, text); err != nil {
		return fmt.Errorf("terminal: %w", reason(err))
	}
	return nil
}

// ask returns one line. pasted is true if there was more input directly behind it, which
// nobody can type so fast.
func (t *terminal) ask(question string) (answer string, pasted bool, err error) {
	t.discard()
	if err := t.print(question); err != nil {
		return "", false, err
	}
	// The terminal returns one line for each call, and no line is longer than this.
	b := make([]byte, 4096)
	n, err := t.read(b)
	if err != nil {
		return "", false, fmt.Errorf("terminal: %w", err)
	}
	return strings.TrimRight(string(b[:n]), "\r\n"), t.discard(), nil
}

// askSecret does not show what is typed.
func (t *terminal) askSecret(question string) ([]byte, error) {
	t.discard()
	if err := t.print(question); err != nil {
		return nil, err
	}
	secret, err := term.ReadPassword(t.fd)
	t.awaitEnd()
	t.print("\n")
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("terminal: %w", err)
	}
	return secret, nil
}

func (t *terminal) read(b []byte) (int, error) {
	for {
		n, err := unix.Read(t.fd, b)
		t.awaitEnd()
		if !errors.Is(err, unix.EINTR) {
			return max(n, 0), err
		}
	}
}

// awaitEnd does not return if a signal has ended the program. What was read then is not an
// answer.
func (t *terminal) awaitEnd() {
	if t.ended.Load() {
		select {}
	}
}

// discard throws away what is waiting and what arrives until there is a pause, because a
// pasted text comes in several parts. It reports whether there was anything.
func (t *terminal) discard() bool {
	// In the background, changing the settings would stop the process.
	if group, err := unix.IoctlGetInt(t.fd, unix.TIOCGPGRP); err != nil || group != unix.Getpgrp() {
		return false
	}
	// Without line mode, because an incomplete line would stay invisible otherwise.
	silent := t.state
	silent.Lflag &^= unix.ICANON | unix.ECHO | unix.ECHONL | unix.ISIG
	silent.Cc[unix.VMIN], silent.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(t.fd, unix.TCSETS, &silent); err != nil {
		return false
	}
	// This also throws away waiting input.
	defer unix.IoctlSetTermios(t.fd, unix.TCSETSF, &t.state)

	found := false
	// The limit is for somebody who leans on a key.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		// Not with read, which would wait for another one that a signal has interrupted.
		waiting := []unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(waiting, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if n == 0 || err != nil || waiting[0].Revents&unix.POLLIN == 0 ||
			unix.IoctlSetInt(t.fd, unix.TCFLSH, unix.TCIFLUSH) != nil {
			break
		}
		found = true
	}
	return found
}
