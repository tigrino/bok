package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// terminal is the terminal of the process, also if input and output are pipes.
//
// It protects against a message that somebody pastes into it. Whatever arrives besides the
// answer to a question is thrown away and reaches neither the next question nor the shell.
type terminal struct {
	fd   int
	file *os.File

	// Only one goroutine at a time reads from the terminal. After a signal, the one that
	// waits for input gives up, and the one for signals takes over with all that is known
	// about the input.
	mu     sync.Mutex
	wake   int  // becomes readable after a signal
	ending bool // the goroutine for signals has taken over
	closed bool // the settings are restored for good

	erasing bool // signals no longer interrupt the output
	stalled bool // the terminal accepts no output, so nothing may wait for it

	state *unix.Termios // the settings to restore, nil as long as they are unchanged

	// Pasted text is between two marks, if the terminal supports it.
	marked bool   // there was a mark since the last silence
	tail   []byte // the end of the last input, because a mark can arrive in two parts
}

const (
	pasteOn, pasteOff     = "\x1b[?2004h", "\x1b[?2004l"
	pasteBegins, pasteEnd = "\x1b[200~", "\x1b[201~"
)

// Pauses in the input after which nothing more is expected.
const (
	forever     = -1
	answerPause = 100 * time.Millisecond // behind an answer, where a person waits
	silence     = 500 * time.Millisecond // before a question, and before the shell reads again
	pastePause  = 2 * time.Second        // after a mark, also the second one, which pasted text can imitate
)

// maxDiscard is how long input may arrive until the user is told what the program waits for.
const maxDiscard = 5 * time.Second

// errBackground: the shell would show what is typed after the program came to the foreground.
var errBackground = errors.New("terminal: no questions while the program runs in the background")

// errSignal means that a signal ends the program.
var errSignal = errors.New("interrupted by a signal")

// openTerminal returns nil if the process has no terminal.
func openTerminal() *terminal {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	wake, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		unix.Close(fd)
		return nil
	}
	return &terminal{fd: fd, file: os.NewFile(uintptr(fd), "terminal"), wake: wake}
}

// prepare must be called when the request was read, and not before. A program at the other end
// of the pipe may ask for a password, and has changed the settings for that time.
func (t *terminal) prepare() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.ending {
		t.takeOver()
	}
}

// takeOver switches off line mode, in which some characters delete others before the program
// has seen them, for example the mark of a pasted text.
func (t *terminal) takeOver() {
	// Changing the settings in the background would stop the process.
	if !t.inForeground() {
		return
	}
	if t.state == nil {
		state, err := unix.IoctlGetTermios(t.fd, unix.TCGETS)
		if err != nil {
			return
		}
		t.state = state
	}
	s := *t.state
	s.Iflag &^= unix.IXON // otherwise Ctrl-S could block the output, and with it the end
	s.Lflag &^= unix.ICANON | unix.ECHO | unix.ECHONL
	s.Lflag |= unix.NOFLSH // otherwise Ctrl-C would throw away the mark in front of it
	s.Cc[unix.VMIN], s.Cc[unix.VTIME] = 1, 0
	unix.IoctlSetTermios(t.fd, unix.TCSETS, &s)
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
	if t == nil {
		return
	}
	t.mu.Lock()
	err := t.release()
	t.closed = err == nil
	t.mu.Unlock()
	awaitExit(err)
}

// interrupt does the same in the goroutine for signals.
func (t *terminal) interrupt() {
	if t == nil {
		return
	}
	unix.Write(t.wake, []byte{1, 1, 1, 1, 1, 1, 1, 1}) // any number except 0
	t.mu.Lock()                                        // until the other goroutine has given up
	defer t.mu.Unlock()
	t.ending = true
	if !t.closed {
		t.release()
	}
}

func (t *terminal) release() error {
	if _, err := t.discard(silence); err == errSignal {
		return err
	}
	if t.stalled {
		if t.state != nil && t.inForeground() {
			unix.IoctlSetTermios(t.fd, unix.TCSETS, t.state)
		}
		return nil
	}
	t.markPasted(pasteOff)
	if t.state != nil && t.inForeground() {
		// This also throws away waiting input.
		unix.IoctlSetTermios(t.fd, unix.TCSETSF, t.state)
	}
	return nil
}

// awaitExit does not return after errSignal. The goroutine for signals ends the program.
func awaitExit(err error) {
	if err == errSignal {
		select {}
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

// ask returns one line, which is not shown if it is secret. pasted is true if the terminal
// says so, or if there was more input directly behind the line, which nobody can type so fast.
func (t *terminal) ask(question string, secret bool) (answer []byte, pasted bool, err error) {
	t.mu.Lock()
	answer, pasted, err = t.askLocked(question, secret)
	t.mu.Unlock()
	awaitExit(err)
	return answer, pasted, err
}

func (t *terminal) askLocked(question string, secret bool) (answer []byte, pasted bool, err error) {
	if !t.inForeground() {
		return nil, false, errBackground
	}
	t.markPasted(pasteOn)
	if _, err := t.discard(silence); err != nil {
		return nil, false, err
	}
	if err := t.print(question); err != nil {
		return nil, false, err
	}
	answer, pasted, err = t.readLine(secret)
	if err != nil || pasted {
		return nil, pasted, err
	}
	pasted, err = t.discard(answerPause)
	return answer, pasted, err
}

// readLine replaces the line mode of the terminal. Backspace and Ctrl-U correct the line,
// but they cannot undo that there was a mark.
func (t *terminal) readLine(secret bool) (line []byte, pasted bool, err error) {
	const (
		endOfInput = 0x04
		backspace  = 0x08
		deleteLine = 0x15
		del        = 0x7f
	)
	remove := func() (erase string) {
		_, size := utf8.DecodeLastRune(line)
		line = line[:len(line)-size]
		return "\b \b"
	}
	for {
		if _, err := t.wait(forever); err != nil {
			return nil, false, err
		}
		input := t.read()
		if len(input) == 0 {
			return nil, false, nil // the terminal is gone
		}
		var echo string
		for i, c := range input {
			switch {
			case c == '\n' || c == '\r' || c == endOfInput:
				t.show(echo, secret)
				t.file.WriteString("\n")
				return line, t.marked || i < len(input)-1, nil
			case c == backspace || c == del:
				if len(line) > 0 {
					echo += remove()
				}
			case c == deleteLine:
				for len(line) > 0 {
					echo += remove()
				}
			case len(line) == 4096 || c < ' ' && !secret:
				// Control characters have no meaning in a code.
			default:
				line = append(line, c)
				if c >= ' ' && c < del {
					echo += string(rune(c))
				} else if utf8.RuneStart(c) {
					echo += "?" // it could be a control character
				}
			}
		}
		t.show(echo, secret)
	}
}

func (t *terminal) show(echo string, secret bool) {
	if !secret && !t.marked {
		t.file.WriteString(echo)
	}
}

// wait returns true if there is input, and false after a pause without any.
func (t *terminal) wait(pause time.Duration) (bool, error) {
	sources := []unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLIN}, {Fd: int32(t.wake), Events: unix.POLLIN}}
	if t.ending {
		sources = sources[:1]
	}
	for end := time.Now().Add(pause); ; {
		timeout := forever
		if pause != forever {
			timeout = int(max(0, time.Until(end)).Milliseconds())
		}
		n, err := unix.Poll(sources, timeout)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, terminalError(err)
		}
		if !t.ending && sources[1].Revents != 0 {
			return false, errSignal
		}
		return n > 0, nil
	}
}

// read returns nothing if the terminal is gone. It looks for the marks around pasted text.
func (t *terminal) read() []byte {
	b := make([]byte, 4096)
	n, err := unix.Read(t.fd, b)
	for errors.Is(err, unix.EINTR) {
		n, err = unix.Read(t.fd, b)
	}
	b = b[:max(n, 0)]
	recent := append(t.tail, b...)
	if bytes.Contains(recent, []byte(pasteBegins)) || bytes.Contains(recent, []byte(pasteEnd)) {
		t.marked = true
	}
	t.tail = bytes.Clone(recent[max(0, len(recent)-len(pasteBegins)+1):])
	return b
}

// discard throws away what is waiting and what arrives until there is a pause, because a
// pasted text comes in several parts. It reports whether there was anything.
func (t *terminal) discard(pause time.Duration) (found bool, err error) {
	if !t.inForeground() {
		return false, nil
	}
	// Again each time, because a shell changes the settings when it moves the program between
	// background and foreground.
	t.takeOver()
	told := false
	for begin := time.Now(); ; {
		if t.marked {
			pause = pastePause
		}
		ready, err := t.wait(pause)
		if err != nil {
			return found, err
		}
		if !ready || len(t.read()) == 0 {
			break
		}
		found = true
		if !told && !t.stalled && time.Since(begin) > maxDiscard {
			told = true
			t.print("\nInput is still arriving on the terminal and is thrown away. The program continues when it stops.\n")
		}
	}
	t.marked, t.tail = false, nil
	return found, nil
}
