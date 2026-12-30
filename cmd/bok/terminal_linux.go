package main

import (
	"bytes"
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
	file  *os.File
	state unix.Termios // as it was at the beginning
	ended atomic.Bool  // a signal ends the program

	// Pasted text is between two marks, if the terminal supports it.
	pasting bool   // the second mark has not arrived yet
	tail    []byte // the end of the last input, because a mark can arrive in two parts
}

const (
	pasteOn, pasteOff     = "\x1b[?2004h", "\x1b[?2004l"
	pasteBegins, pasteEnd = "\x1b[200~", "\x1b[201~"
)

// Pauses in the input after which nothing more is expected.
const (
	answerPause = 100 * time.Millisecond // behind an answer, where a person waits
	silence     = 500 * time.Millisecond // before a question, and before the shell reads again
	pastePause  = 2 * time.Second        // before the second mark
)

// maxDiscard is how long input may arrive until the user is told what the program waits for.
const maxDiscard = 5 * time.Second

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
	t := &terminal{fd: fd, file: os.NewFile(uintptr(fd), "terminal"), state: *state}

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
	t.markPasted(pasteOn)
	return t
}

// markPasted switches the marks around pasted text on or off.
func (t *terminal) markPasted(sequence string) {
	if t.inForeground() && os.Getenv("TERM") != "dumb" {
		t.file.WriteString(sequence)
	}
}

// inForeground: other processes in the background must leave the terminal alone.
func (t *terminal) inForeground() bool {
	group, err := unix.IoctlGetInt(t.fd, unix.TIOCGPGRP)
	return err == nil && group == unix.Getpgrp()
}

// close throws away waiting input and restores the settings. It accepts nil.
func (t *terminal) close() {
	if t != nil {
		t.discard(silence)
		t.markPasted(pasteOff)
	}
}

// print hides secrets in the text as a whole. Texts with names need printRow.
func (t *terminal) print(text string) error {
	_, err := io.WriteString(safeWriter{t.file}, text)
	return terminalError(err)
}

// printRow prints one row without the filter. Its caller has applied the filter to the
// complete line, and a part of a line could look like a secret.
func (t *terminal) printRow(row string) error {
	_, err := t.file.WriteString(row + "\n")
	return terminalError(err)
}

func terminalError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("terminal: %w", reason(err))
}

// size returns 0 for a window of unknown size.
func (t *terminal) size() (width, height int) {
	width, height, err := term.GetSize(t.fd)
	if err != nil {
		return 0, 0
	}
	return width, height
}

// ask returns one line. pasted is true if the terminal says so, or if there was more input
// directly behind the line, which nobody can type so fast.
func (t *terminal) ask(question string) (answer string, pasted bool, err error) {
	t.discard(silence)
	if err := t.print(question); err != nil {
		return "", false, err
	}
	// The terminal returns one line for each call, and no line is longer than this.
	b := make([]byte, 4096)
	n, err := t.read(b)
	if err != nil {
		return "", false, terminalError(err)
	}
	marked := t.observe(b[:n])
	more := t.discard(answerPause)
	return strings.TrimRight(string(b[:n]), "\r\n"), marked || more, nil
}

// askSecret does not show what is typed.
func (t *terminal) askSecret(question string) (secret []byte, pasted bool, err error) {
	t.discard(silence)
	if err := t.print(question); err != nil {
		return nil, false, err
	}
	secret, err = term.ReadPassword(t.fd)
	t.awaitEnd()
	t.print("\n")
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, terminalError(err)
	}
	return secret, t.observe(secret), nil
}

// observe looks for the marks around pasted text and reports whether there was one.
func (t *terminal) observe(input []byte) bool {
	input = append(t.tail, input...)
	begin, end := bytes.LastIndex(input, []byte(pasteBegins)), bytes.LastIndex(input, []byte(pasteEnd))
	if begin != end {
		t.pasting = begin > end
	}
	t.tail = bytes.Clone(input[max(0, len(input)-len(pasteBegins)+1):])
	return begin != end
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
func (t *terminal) discard(pause time.Duration) bool {
	// Changing the settings in the background would stop the process.
	if !t.inForeground() {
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

	// A signal has interrupted another read. The next one would wait for it, and the marks
	// belong to the other goroutine.
	interrupted := t.ended.Load()
	found, told := false, false
	b := make([]byte, 4096)
	for begin := time.Now(); ; {
		wait := pause
		if !interrupted && t.pasting {
			wait = max(pause, pastePause)
		}
		waiting := []unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(waiting, int(wait.Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if n == 0 || err != nil || waiting[0].Revents&unix.POLLIN == 0 {
			break
		}
		if interrupted {
			err = unix.IoctlSetInt(t.fd, unix.TCFLSH, unix.TCIFLUSH)
		} else if n, err = t.read(b); err == nil {
			t.observe(b[:n])
		}
		if err != nil || n == 0 {
			break
		}
		found = true
		if !told && time.Since(begin) > maxDiscard {
			told = true
			t.print("\nInput is still arriving on the terminal and is thrown away. The program continues when it stops.\n")
		}
	}
	if !interrupted {
		t.awaitEnd() // the other goroutine restores the settings
		t.pasting, t.tail = false, nil
	}
	return found
}
