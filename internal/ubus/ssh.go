package ubus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// SSHConfig configures an SSHClient.
type SSHConfig struct {
	// Host is passed to ssh as the destination, e.g. "root@192.168.1.1" or an
	// alias from ~/.ssh/config. Keys, ports, jump hosts and host key checking
	// come from the user's ssh configuration; ssh runs with BatchMode=yes, so a
	// password is never asked for.
	Host string
	// Command is the ssh binary. Defaults to "ssh".
	Command string
	// SessionTimeout is the idle timeout of the rpcd session the client
	// creates (rpcd refreshes it on every use).
	SessionTimeout time.Duration
	// RequestTimeout bounds a single call, ssh connection included.
	RequestTimeout time.Duration
	// Log, when set, receives one entry per call with object, method, exit
	// status and duration. Call arguments and replies are never passed to it.
	Log func(ctx context.Context, msg string, fields map[string]any)
}

// SSHClient performs ubus calls by running the ubus CLI on the router over
// ssh, one connection per call. It needs no rpcd password: as the ssh user
// (root) it creates its own rpcd session with "session create" and grants it
// full access, so the uci object's per-session staging and rollback-protected
// apply work exactly as over JSON-RPC. It is safe for concurrent use.
type SSHClient struct {
	cfg SSHConfig

	mu  sync.Mutex
	sid string
}

var _ interface {
	Call(ctx context.Context, object, method string, args any, out any) error
	Reconnect()
} = (*SSHClient)(nil)

// ubusName is what an object or method name may contain; anything else would
// have to be quoted for the remote shell.
var ubusName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// exitConnectionFailed is ssh's own exit status for connection and
// authentication failures; ubus statuses are all below it.
const exitConnectionFailed = 255

// NewSSH creates a client. It does not contact the router; the first Call
// creates the session.
func NewSSH(cfg SSHConfig) (*SSHClient, error) {
	if cfg.Host == "" {
		return nil, errors.New("ubus: ssh host is required")
	}
	if strings.HasPrefix(cfg.Host, "-") {
		return nil, fmt.Errorf("ubus: invalid ssh host %q", cfg.Host)
	}
	if cfg.Command == "" {
		cfg.Command = "ssh"
	}
	if cfg.SessionTimeout == 0 {
		cfg.SessionTimeout = 5 * time.Minute
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 30 * time.Second
	}
	return &SSHClient{cfg: cfg}, nil
}

// Call invokes object.method with args and decodes the reply data into out
// (which may be nil). The rpcd session id is added to args as
// ubus_rpc_session, which is how rpcd's objects see it over JSON-RPC too;
// objects that don't use it ignore it. If the session has expired, a new one
// is created once and the call repeated.
func (c *SSHClient) Call(ctx context.Context, object, method string, args any, out any) error {
	sid, err := c.session(ctx)
	if err != nil {
		return err
	}
	err = c.callWithSession(ctx, sid, object, method, args, out)
	if HasStatus(err, StatusPermissionDenied) {
		c.invalidate(sid)
		if sid, err = c.session(ctx); err != nil {
			return err
		}
		err = c.callWithSession(ctx, sid, object, method, args, out)
	}
	return err
}

// Reconnect is a no-op: every call opens a new ssh connection, so every call
// after an apply already proves the router is reachable.
func (c *SSHClient) Reconnect() {}

func (c *SSHClient) session(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sid != "" {
		return c.sid, nil
	}
	var created struct {
		Session string `json:"ubus_rpc_session"`
	}
	timeout := int(c.cfg.SessionTimeout / time.Second)
	if err := c.call(ctx, "session", "create", map[string]any{"timeout": timeout}, &created); err != nil {
		return "", fmt.Errorf("ubus: create rpcd session over ssh (is rpcd running on the router?): %w", err)
	}
	if created.Session == "" {
		return "", errors.New("ubus: session.create returned no session")
	}
	// The same grants a root login gets from rpcd's default ACL: everything.
	for _, scope := range []struct {
		name    string
		objects [][]string
	}{
		{"ubus", [][]string{{"*", "*"}}},
		{"uci", [][]string{{"*", "read"}, {"*", "write"}}},
		{"file", [][]string{{"*", "*"}}},
	} {
		grant := map[string]any{"ubus_rpc_session": created.Session, "scope": scope.name, "objects": scope.objects}
		if err := c.call(ctx, "session", "grant", grant, nil); err != nil {
			return "", fmt.Errorf("ubus: grant %s access to the rpcd session: %w", scope.name, err)
		}
	}
	c.sid = created.Session
	return c.sid, nil
}

func (c *SSHClient) invalidate(sid string) {
	c.mu.Lock()
	if c.sid == sid {
		c.sid = ""
	}
	c.mu.Unlock()
}

func (c *SSHClient) callWithSession(ctx context.Context, sid, object, method string, args any, out any) error {
	m := map[string]any{}
	if args != nil {
		raw, err := json.Marshal(args)
		if err != nil {
			return fmt.Errorf("ubus: encode %s.%s: %w", object, method, err)
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("ubus: %s.%s: arguments must be a JSON object: %w", object, method, err)
		}
	}
	m["ubus_rpc_session"] = sid
	return c.call(ctx, object, method, m, out)
}

// call runs `ubus -S call <object> <method> <json>` on the router. The JSON
// travels on stdin, so it never passes through the remote shell's parsing.
func (c *SSHClient) call(ctx context.Context, object, method string, args map[string]any, out any) error {
	if !ubusName.MatchString(object) || !ubusName.MatchString(method) {
		return fmt.Errorf("ubus: invalid object or method name %q.%q", object, method)
	}
	body, err := json.Marshal(args)
	if err != nil {
		return fmt.Errorf("ubus: encode %s.%s: %w", object, method, err)
	}

	ctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	defer cancel()
	ubusTimeout := int(c.cfg.RequestTimeout / time.Second)
	if ubusTimeout < 1 {
		ubusTimeout = 1
	}
	remote := fmt.Sprintf(`ubus -S -t %d call %s %s "$(cat)"`, ubusTimeout, object, method)
	cmd := exec.CommandContext(ctx, c.cfg.Command,
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-T", "--", c.cfg.Host, remote)
	cmd.Stdin = bytes.NewReader(body)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) {
			return &Error{Object: object, Method: method, Status: StatusConnectionFailed, cause: runErr}
		}
		code = ee.ExitCode()
	}
	if c.cfg.Log != nil {
		c.cfg.Log(ctx, "ubus call over ssh", map[string]any{"object": object, "method": method, "exit_status": code, "duration_ms": time.Since(start).Milliseconds()})
	}
	switch {
	case ctx.Err() != nil:
		return &Error{Object: object, Method: method, Status: StatusTimeout, cause: ctx.Err()}
	case code == exitConnectionFailed || code < 0:
		return &Error{Object: object, Method: method, Status: StatusConnectionFailed, cause: sshError(stderr.String(), runErr)}
	case code != 0:
		return &Error{Object: object, Method: method, Status: Status(code)}
	}

	if out == nil || len(bytes.TrimSpace(stdout.Bytes())) == 0 {
		return nil
	}
	if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
		return fmt.Errorf("ubus: %s.%s: decode reply: %w", object, method, err)
	}
	return nil
}

func sshError(stderr string, err error) error {
	if s := strings.TrimSpace(stderr); s != "" {
		return errors.New(s)
	}
	return err
}
