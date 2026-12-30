//go:build linux && (amd64 || arm64)

package libbok

import (
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// refuseFilesAndSockets lets all threads of the process fail to open a file or a socket, as
// in an isolated process of Android. What is open stays open.
func refuseFilesAndSockets(t *testing.T) {
	t.Helper()
	calls := []uint32{unix.SYS_OPENAT, unix.SYS_OPENAT2, unix.SYS_SOCKET, unix.SYS_SOCKETPAIR}
	filter := []unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}} // the number of the call
	for i, call := range calls {
		filter = append(filter, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: uint8(len(calls) - i), K: call})
	}
	filter = append(filter,
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EACCES)})
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// The kernel copies both to all other threads.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Skip("prctl:", err)
	}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	if errno != 0 {
		t.Skip("seccomp:", errno)
	}
	if _, err := os.Open("/"); err == nil {
		t.Fatal("the filter does not work")
	}
	if _, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0); err == nil {
		t.Fatal("the filter does not work")
	}
}

// TestIsolatedCheck: the app calls Check in a process that can open neither files nor
// sockets. The test runs itself in a second process, because a filter cannot be removed.
func TestIsolatedCheck(t *testing.T) {
	const variable = "BOK_TEST_ISOLATED"
	if text := os.Getenv(variable); text != "" {
		var a [3]string
		must(t, json.Unmarshal([]byte(text), &a))
		refuseFilesAndSockets(t)
		l := newLibrary(hooks{})
		if got := parse[checkResult](t, l.Check(a[0], a[1], a[2])); got.Error != "" || len(got.UnsafeRoutes) != 1 {
			t.Errorf("check: %+v", got)
		}
		if got := parse[failureResult](t, l.Check("bok: 1", a[1], a[2])); got.Code != "config" {
			t.Errorf("check: %+v", got)
		}
		return
	}

	id := newIdentity(t)
	config := text(map[string]string{
		"tun":             "{unsafe_routes: [{route: 192.0.2.0/24, via: 10.20.30.1}]}",
		"static_host_map": `{"10.20.30.1": ["lighthouse.example.com:23817"]}`,
		"lighthouse":      "{hosts: [10.20.30.1]}",
		"dns":             "{enabled: true, nameservers: [10.20.30.1], match_domains: []}",
	})
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIsolatedCheck$", "-test.v")
	cmd.Env = append(os.Environ(), variable+"="+toJSON([]string{config, newNetworkKey(), id.pki()}))
	output, err := cmd.CombinedOutput()
	if strings.Contains(string(output), "--- SKIP") {
		t.Skipf("%s", output)
	}
	// With -cover, the second process fails at its end, because it cannot write its report.
	if !strings.Contains(string(output), "--- PASS: TestIsolatedCheck") {
		t.Errorf("%v\n%s", err, output)
	}
}
