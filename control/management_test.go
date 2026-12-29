// SPDX-License-Identifier: Apache-2.0

package control_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

const managementAddress = "192.0.2.1:2222"

func managementIP(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v: %v %s", args, err, out)
	}
	return string(out)
}

// Each challenge uses a new TCP handshake. Only a connect timeout can
// demonstrate the loss of the return path. A broken exchange fails the test.
func managementProbe(t *testing.T, challenge string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", managementAddress, 3*time.Second)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "connect-timeout"
		}
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(conn, challenge); err != nil {
		t.Fatal(err)
	}
	var response string
	if _, err := fmt.Fscanln(conn, &response); err != nil || response != "ack-"+challenge {
		t.Fatal("management response", response, err)
	}
	return response
}

func runManagementPeer(t *testing.T) {
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if err != nil || ns == parent {
		t.Fatal("management peer isolation", err)
	}
	fmt.Fprintln(os.Stdout, ns)
	var request string
	if _, err := fmt.Fscanln(os.Stdin, &request); err != nil || request != "start" {
		t.Fatal("management setup", err)
	}
	managementIP(t, context.Background(), "addr", "add", "192.0.2.2/24", "dev", "peer0")
	managementIP(t, context.Background(), "link", "set", "peer0", "up")
	fmt.Fprintln(os.Stdout, "ready")
	for {
		if _, err := fmt.Fscanln(os.Stdin, &request); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(os.Stdout, managementProbe(t, request))
	}
}

func startManagement(t *testing.T, ctx context.Context) func(bool) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	child, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(child, "unshare", "--net", "--", exe, "-test.run=^TestRecoveryConsumer$")
	cmd.Env = append(os.Environ(), "ACL_RECOVERY_ROLE=peer")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		timer := time.AfterFunc(3*time.Second, cancel)
		defer timer.Stop()
		if err := cmd.Wait(); err != nil && ctx.Err() == nil {
			t.Error("management peer exit", err)
		}
	})
	next := func() string {
		t.Helper()
		timer := time.AfterFunc(20*time.Second, cancel)
		defer timer.Stop()
		var response string
		if _, err := fmt.Fscanln(out, &response); err != nil {
			t.Fatal("management peer pipe", err)
		}
		return response
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	ns := next()
	if actual, err := os.Readlink("/proc/" + pid + "/ns/net"); err != nil || actual != ns || ns == parent {
		t.Fatal("management namespace", ns, err)
	}
	managementIP(t, ctx, "link", "add", "mgmt0", "type", "veth", "peer", "name", "peer0")
	managementIP(t, ctx, "link", "set", "peer0", "netns", pid)
	managementIP(t, ctx, "addr", "add", "192.0.2.1/24", "dev", "mgmt0")
	managementIP(t, ctx, "link", "set", "mgmt0", "up")
	if _, err := fmt.Fprintln(in, "start"); err != nil || next() != "ready" {
		t.Fatal("management peer setup", err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 2222})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return func(want bool) {
		t.Helper()
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			t.Fatal(err)
		}
		challenge := fmt.Sprintf("%x", nonce)
		if _, err := fmt.Fprintln(in, challenge); err != nil {
			t.Fatal(err)
		}
		expected := "connect-timeout"
		if want {
			if err := listener.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				t.Fatal(err)
			}
			conn, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if !conn.RemoteAddr().(*net.TCPAddr).IP.Equal(net.IPv4(192, 0, 2, 2)) {
				t.Fatal("unexpected management source", conn.RemoteAddr())
			}
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var request string
			if _, err := fmt.Fscanln(conn, &request); err != nil || request != challenge {
				t.Fatal("management challenge", request, err)
			}
			expected = "ack-" + request
			if _, err := fmt.Fprintln(conn, expected); err != nil {
				t.Fatal(err)
			}
		}
		if response := next(); response != expected {
			t.Fatalf("management peer got %q, want %q", response, expected)
		}
	}
}
