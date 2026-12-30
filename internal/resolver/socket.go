//go:build linux

package resolver

import (
	"encoding/binary"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// The kinds of messages between library and app.
const (
	kindQuery  = 1 // to the app
	kindAnswer = 2 // to the library
	kindList   = 3 // to the app, there is a new list

	messageHeaderLen = 5    // kind and number
	maxQuery         = 1500 // bytes of a query for the app
)

// socket is the connection to the app. It never waits for the app when it sends.
type socket struct {
	file *os.File
	raw  syscall.RawConn
}

// newSocket takes over a non-blocking socket.
func newSocket(fd int) (*socket, error) {
	file := os.NewFile(uintptr(fd), "names")
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &socket{file, raw}, nil
}

// send returns false if the app does not accept the message at once or is gone.
func (s *socket) send(kind byte, number uint32, content []byte) bool {
	message := make([]byte, 0, messageHeaderLen+len(content))
	message = append(message, kind)
	message = binary.BigEndian.AppendUint32(message, number)
	message = append(message, content...)
	var sent error
	err := s.raw.Write(func(fd uintptr) bool {
		for {
			// Without the flag, a closed end would send a signal to the process of the app.
			if sent = unix.Send(int(fd), message, unix.MSG_NOSIGNAL|unix.MSG_DONTWAIT); sent != unix.EINTR {
				return true
			}
		}
	})
	return err == nil && sent == nil
}

// receive waits for a message from the app. ok is false if none can come any more.
func (s *socket) receive(buffer []byte) (message []byte, ok bool) {
	n, ended := 0, false
	var received error
	err := s.raw.Read(func(fd uintptr) bool {
		for {
			n, received = unix.Read(int(fd), buffer)
			if received != unix.EINTR {
				break
			}
		}
		// An empty message looks like the end.
		ended = received == nil && n == 0 && isClosed(int32(fd))
		return received != unix.EAGAIN
	})
	if err != nil || received != nil || ended {
		return nil, false
	}
	return buffer[:n], true
}

func isClosed(fd int32) bool {
	p := []unix.PollFd{{Fd: fd, Events: unix.POLLRDHUP}}
	n, err := unix.Poll(p, 0)
	for err == unix.EINTR {
		n, err = unix.Poll(p, 0)
	}
	return err != nil || n > 0
}
