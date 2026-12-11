package rdp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Daemon is guacd, run by the gateway as a child process.
//
// guacd has no authentication of its own: anything that can reach its port
// can make it open a connection anywhere. So it listens on loopback only, on a
// port picked afresh each time it starts, and it runs only once a remote
// desktop is configured. The gateway restarts it if it dies and stops it when
// the gateway stops.
type Daemon struct {
	bin    string
	logger *log.Logger
	// external is an operator-run guacd the gateway connects to instead of
	// starting its own.
	external string

	mu      sync.Mutex
	addr    string
	version string
	lastErr string
	started bool
	ready   chan struct{} // closed whenever addr is serving
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
}

// DaemonOptions configures a Daemon.
type DaemonOptions struct {
	// Bin is the guacd executable. Empty means look for one.
	Bin string
	// Addr, when set, is a guacd the operator runs; the gateway starts none.
	Addr   string
	Logger *log.Logger
}

// guacdPaths are where packages put guacd, tried after $PATH.
var guacdPaths = []string{"/usr/sbin/guacd", "/usr/local/sbin/guacd", "/opt/guacamole/sbin/guacd"}

// FindGuacd locates the guacd executable.
func FindGuacd(bin string) (string, error) {
	if bin != "" {
		return exec.LookPath(bin)
	}
	if p, err := exec.LookPath("guacd"); err == nil {
		return p, nil
	}
	for _, p := range guacdPaths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("找不到 guacd：请先安装（如 apt install guacd），或用 -guacd 指定路径")
}

// NewDaemon prepares guacd without starting it.
func NewDaemon(o DaemonOptions) *Daemon {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{bin: o.Bin, external: o.Addr, logger: o.Logger, ready: make(chan struct{}), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	if d.logger == nil {
		d.logger = log.New(io.Discard, "", 0)
	}
	if d.external != "" {
		d.addr = d.external
		d.started = true
		close(d.ready)
		close(d.done)
	}
	return d
}

// Start runs guacd if it is not running yet. It returns once guacd is
// accepting connections, or the attempt has failed.
func (d *Daemon) Start(ctx context.Context) (string, error) {
	d.mu.Lock()
	if !d.started {
		d.started = true
		go d.supervise()
	}
	ready := d.ready
	d.mu.Unlock()
	select {
	case <-ready:
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.addr, nil
	case <-ctx.Done():
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.lastErr != "" {
			return "", errors.New(d.lastErr)
		}
		return "", errors.New("guacd 尚未就绪")
	}
}

// Status describes guacd for the console.
func (d *Daemon) Status() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := map[string]any{"external": d.external != "", "version": d.version}
	select {
	case <-d.ready:
		st["state"] = "running"
		st["addr"] = d.addr
	default:
		switch {
		case !d.started:
			st["state"] = "idle"
		case d.lastErr == "":
			st["state"] = "starting"
		default:
			st["state"] = "failing"
		}
	}
	if d.lastErr != "" {
		st["error"] = d.lastErr
	}
	return st
}

// Close stops guacd and waits for it to exit.
func (d *Daemon) Close() {
	d.cancel()
	d.mu.Lock()
	started := d.started
	d.mu.Unlock()
	if started {
		<-d.done
	}
}

// supervise keeps guacd running until Close.
func (d *Daemon) supervise() {
	defer close(d.done)
	// On Linux guacd is told to stop when its parent dies — and the parent
	// the kernel watches is the thread that started it, not the process. The
	// Go runtime may retire threads; this goroutine keeps its own for as long
	// as it supervises, so guacd is stopped by the gateway's death and
	// nothing else.
	runtime.LockOSThread()
	bin, err := FindGuacd(d.bin)
	if err != nil {
		d.fail(err)
		return
	}
	d.probeVersion(bin)
	backoff := time.Second
	for d.ctx.Err() == nil {
		began := time.Now()
		err := d.runOnce(bin)
		if d.ctx.Err() != nil {
			return
		}
		d.fail(fmt.Errorf("guacd 已退出：%v", err))
		if time.Since(began) > time.Minute {
			backoff = time.Second
		}
		d.logger.Printf("rdp: guacd exited (%v); restarting in %s", err, backoff)
		select {
		case <-time.After(backoff):
		case <-d.ctx.Done():
			return
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (d *Daemon) fail(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastErr = err.Error()
	select {
	case <-d.ready:
		d.ready = make(chan struct{}) // no longer serving
	default:
	}
}

func (d *Daemon) probeVersion(bin string) {
	ctx, cancel := context.WithTimeout(d.ctx, 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "-v").CombinedOutput()
	v := strings.TrimSpace(string(out))
	if i := strings.LastIndex(v, "version "); i >= 0 {
		v = strings.TrimSpace(v[i+len("version "):])
	}
	d.mu.Lock()
	d.version = v
	d.mu.Unlock()
}

// runOnce starts guacd on a free loopback port and waits for it to exit.
func (d *Daemon) runOnce(bin string) error {
	port, err := freePort()
	if err != nil {
		return err
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	// -f stays in the foreground, so the gateway owns the process; its log
	// goes to stderr, which is folded into the gateway's own.
	cmd := exec.Command(bin, "-f", "-b", "127.0.0.1", "-l", strconv.Itoa(port), "-L", "info")
	cmd.Env = guacdEnv()
	setParentDeath(cmd)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	cmd.Stdout = cmd.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	d.logger.Printf("rdp: started %s (pid %d) on %s", bin, cmd.Process.Pid, addr)
	logged := make(chan struct{})
	go func() {
		defer close(logged)
		s := bufio.NewScanner(stderr)
		for s.Scan() {
			d.logger.Printf("guacd: %s", strings.TrimSpace(s.Text()))
		}
	}()

	exited := make(chan error, 1)
	go func() {
		<-logged
		exited <- cmd.Wait()
	}()
	if err := d.awaitListening(addr, exited); err != nil {
		_ = cmd.Process.Kill()
		<-exited
		return err
	}
	d.mu.Lock()
	d.addr, d.lastErr = addr, ""
	close(d.ready)
	d.mu.Unlock()

	select {
	case err := <-exited:
		return err
	case <-d.ctx.Done():
		// Ask first; guacd ends its connections on SIGTERM.
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
		d.logger.Print("rdp: guacd stopped")
		return nil
	}
}

func (d *Daemon) awaitListening(addr string, exited <-chan error) error {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			return fmt.Errorf("guacd 启动后立即退出：%v", err)
		case <-d.ctx.Done():
			return d.ctx.Err()
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("guacd 10 秒内没有开始监听")
}

// guacdEnv is the environment guacd starts with: only what it needs to find
// its libraries and format its log. Nothing else of the gateway's — the data
// key may be among it — is passed on.
func guacdEnv() []string {
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	for _, k := range []string{"LD_LIBRARY_PATH", "TZ"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
