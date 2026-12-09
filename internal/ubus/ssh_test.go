package ubus

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSSH writes an executable that stands in for ssh: it records each
// invocation (arguments and stdin) in a log and answers like the ubus CLI
// would on the router, based on the object and method in the remote command.
func fakeSSH(t *testing.T, script string) (cmd, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls.log")
	cmd = filepath.Join(dir, "ssh")
	body := `#!/bin/sh
LOG='` + log + `'
for last; do :; done
REMOTE="$last"
IN=$(cat)
printf '%s|%s\n' "$*" "$IN" >> "$LOG"
set -- $REMOTE
OBJ=$6; METHOD=$7
` + script
	if err := os.WriteFile(cmd, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return cmd, log
}

func calls(t *testing.T, log string) []string {
	t.Helper()
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

const sessionOK = `
case "$OBJ.$METHOD" in
session.create) echo '{"ubus_rpc_session":"abc123"}' ;;
session.grant) ;;
esac
`

func TestSSHCallCreatesSessionOnceAndInjectsIt(t *testing.T) {
	cmd, log := fakeSSH(t, sessionOK+`
case "$OBJ.$METHOD" in
uci.get) echo '{"value":"100"}' ;;
esac
`)
	c, err := NewSSH(SSHConfig{Host: "root@router", Command: cmd})
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Value string }
	for i := 0; i < 2; i++ {
		if err := c.Call(context.Background(), "uci", "get", map[string]any{"config": "dhcp", "section": "lan", "option": "start"}, &out); err != nil {
			t.Fatal(err)
		}
	}
	if out.Value != "100" {
		t.Fatalf("value = %q", out.Value)
	}
	got := calls(t, log)
	// create + 3 grants + 2 gets
	if len(got) != 6 {
		t.Fatalf("got %d calls, want 6:\n%s", len(got), strings.Join(got, "\n"))
	}
	if !strings.Contains(got[0], "-o BatchMode=yes") || !strings.Contains(got[0], "-T -- root@router ubus -S -t 30 call session create") {
		t.Fatalf("unexpected ssh invocation: %s", got[0])
	}
	for _, g := range got[4:] {
		if !strings.Contains(g, "call uci get") || !strings.Contains(g, `"ubus_rpc_session":"abc123"`) || !strings.Contains(g, `"config":"dhcp"`) {
			t.Fatalf("get without session or args: %s", g)
		}
	}
}

func TestSSHExitStatusIsUbusStatus(t *testing.T) {
	cmd, _ := fakeSSH(t, sessionOK+`
case "$OBJ.$METHOD" in
uci.get) exit 4 ;;
uci.confirm) exit 5 ;;
esac
`)
	c, _ := NewSSH(SSHConfig{Host: "router", Command: cmd})
	if err := c.Call(context.Background(), "uci", "get", nil, nil); !IsNotFound(err) {
		t.Fatalf("want not found, got %v", err)
	}
	if err := c.Call(context.Background(), "uci", "confirm", nil, nil); !HasStatus(err, StatusNoData) {
		t.Fatalf("want no data, got %v", err)
	}
}

func TestSSHConnectionFailure(t *testing.T) {
	cmd, _ := fakeSSH(t, `echo 'ssh: connect to host router port 22: Connection refused' >&2; exit 255`)
	c, _ := NewSSH(SSHConfig{Host: "router", Command: cmd})
	err := c.Call(context.Background(), "uci", "get", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "Connection refused") {
		t.Fatalf("want the ssh error, got %v", err)
	}
	if !HasStatus(err, StatusConnectionFailed) {
		// Wrapped by the session creation message; the status must survive.
		t.Fatalf("want connection failed status, got %v", err)
	}
}

func TestSSHExpiredSessionIsRecreatedOnce(t *testing.T) {
	cmd, log := fakeSSH(t, `
N=$(grep -c 'session create' "$LOG")
case "$OBJ.$METHOD" in
session.create) echo "{\"ubus_rpc_session\":\"s$N\"}" ;;
session.grant) ;;
uci.changes) case "$IN" in *'"s1"'*) exit 6 ;; *) echo '{"changes":{}}' ;; esac ;;
esac
`)
	c, _ := NewSSH(SSHConfig{Host: "router", Command: cmd})
	if err := c.Call(context.Background(), "uci", "changes", nil, nil); err != nil {
		t.Fatal(err)
	}
	got := calls(t, log)
	creates := 0
	for _, g := range got {
		if strings.Contains(g, "session create") {
			creates++
		}
	}
	if creates != 2 {
		t.Fatalf("want 2 sessions created, got %d:\n%s", creates, strings.Join(got, "\n"))
	}
}

func TestSSHRejectsUnsafeNames(t *testing.T) {
	cmd, _ := fakeSSH(t, sessionOK)
	c, _ := NewSSH(SSHConfig{Host: "router", Command: cmd})
	if err := c.Call(context.Background(), "uci;reboot", "get", nil, nil); err == nil {
		t.Fatal("unsafe object name accepted")
	}
	if _, err := NewSSH(SSHConfig{Host: "-oProxyCommand=x"}); err == nil {
		t.Fatal("option-like host accepted")
	}
}
