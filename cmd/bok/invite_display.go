//go:build linux

package main

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"golang.org/x/sys/unix"
)

// A QR code of version 5 with its margin, and one line below it.
const (
	partVersion   = 5
	displayWidth  = 45
	displayHeight = 24
)

const partDuration = 200 * time.Millisecond

// displayLimit is the time after which the codes disappear by themselves. The tests change it.
var displayLimit = 5 * time.Minute

// eraseLimit is how long a terminal may take to accept the last output.
const eraseLimit = 2 * time.Second

var (
	errDisplayBackground = errors.New("terminal: the display ended, because the program is in the background")
	errStalled           = errors.New("terminal: accepts no output, the codes could still be visible")
)

const (
	openScreen  = "\x1b[?1049h\x1b[?25l\x1b[2J" // alternate screen without a cursor
	closeScreen = "\x1b[2J\x1b[?25h\x1b[?1049l"
	topLeft     = "\x1b[H"
)

// showParts shows one QR code after the other until somebody presses Enter. They contain
// secrets, so nothing of them may remain on the screen.
func (t *terminal) showParts(parts []string) error {
	frames := make([]string, len(parts))
	for n, part := range parts {
		code, err := qrcode.NewWithForcedVersion(part, partVersion, qrcode.Low)
		if err != nil {
			return errors.New("the QR codes cannot be created")
		}
		frames[n] = topLeft + drawQR(code.Bitmap()) + "Scan this with the app. Enter ends it."
	}
	t.mu.Lock()
	err := t.showFrames(frames)
	t.mu.Unlock()
	awaitExit(err)
	return err
}

func (t *terminal) showFrames(frames []string) (err error) {
	// Enter could have been pressed twice at the last question.
	if _, err := t.discard(silence); err != nil {
		return err
	}
	if !t.inForeground() {
		return errBackground
	}
	// A terminal that accepts no output, for example over a connection that hangs, must not
	// keep signals and the limit from ending the display.
	if err := unix.SetNonblock(t.fd, true); err != nil {
		return terminalError(err)
	}
	defer unix.SetNonblock(t.fd, false)
	defer func() {
		if !t.erase() && err == nil {
			err = errStalled
		}
	}()

	end := time.Now().Add(displayLimit)
	if err := t.send(openScreen, end); err != nil {
		return err
	}
	small := false
	// The other clock stops while the computer sleeps.
	for n := 0; time.Now().Before(end) && time.Now().Round(0).Before(end.Round(0)); n++ {
		if !t.inForeground() {
			return errDisplayBackground
		}
		text := frames[n%len(frames)]
		if width, height := t.size(); width < displayWidth || height < displayHeight {
			if !small {
				if err := t.send(t.blank(), end); err != nil {
					return err
				}
			}
			small, text = true, topLeft+"The window is too small."
		} else if small {
			small, text = false, t.blank()+text
		}
		if err := t.send(text, end); err != nil {
			return err
		}
		if ended, err := t.waitForEnd(partDuration); ended || err != nil {
			return err
		}
	}
	return nil
}

// waitForEnd reports whether somebody has pressed Enter or q. Other keys have no effect.
func (t *terminal) waitForEnd(pause time.Duration) (bool, error) {
	for end := time.Now().Add(pause); ; {
		ready, err := t.wait(max(0, time.Until(end)))
		if err != nil || !ready {
			return false, err
		}
		input := t.read()
		if len(input) == 0 {
			return false, errors.New("terminal: closed")
		}
		if bytes.ContainsAny(input, "\r\nq") {
			return true, nil
		}
	}
}

// send writes to a terminal in non-blocking mode. A signal ends it, except while the program
// is ending anyway.
func (t *terminal) send(text string, limit time.Time) error {
	b := []byte(text)
	for {
		n, err := unix.Write(t.fd, b)
		if b = b[max(n, 0):]; len(b) == 0 {
			return nil
		}
		if err == nil || errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EAGAIN) {
			return terminalError(err)
		}
		sources := []unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLOUT}, {Fd: int32(t.wake), Events: unix.POLLIN}}
		if t.erasing {
			sources = sources[:1]
		}
		pause := time.Until(limit)
		if pause <= 0 {
			t.stalled = true
			return errStalled
		}
		if _, err := unix.Poll(sources, int(pause.Milliseconds())+1); err != nil && !errors.Is(err, unix.EINTR) {
			return terminalError(err)
		}
		if !t.erasing && sources[1].Revents != 0 {
			return errSignal
		}
	}
}

// blank returns what overwrites the window with spaces. Some terminals keep what they clear.
func (t *terminal) blank() string {
	width, height := t.size()
	width, height = max(width, displayWidth), max(height, displayHeight)
	var b strings.Builder
	for row := range height {
		b.WriteString("\x1b[" + strconv.Itoa(row+1) + ";1H" + strings.Repeat(" ", width))
	}
	return b.String() + "\x1b[2J" + topLeft
}

// erase reports whether the terminal has accepted the end of the display.
func (t *terminal) erase() bool {
	t.erasing = true
	defer func() { t.erasing = false }()
	err := t.send(t.blank()+closeScreen, time.Now().Add(eraseLimit))
	if err == nil {
		t.stalled = false
		return true
	}
	if err == errStalled {
		// Codes that were not shown yet must not appear when the terminal goes on. The first
		// character ends a sequence that is cut off.
		unix.IoctlSetInt(t.fd, unix.TCFLSH, unix.TCOFLUSH)
		t.send("\x18\x1b[0m"+topLeft+closeScreen, time.Now().Add(100*time.Millisecond))
	}
	return false
}
