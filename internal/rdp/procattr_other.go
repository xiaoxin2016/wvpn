//go:build !linux

package rdp

import (
	"os"
	"os/exec"
	"syscall"
)

func setParentDeath(*exec.Cmd) {}

func killGroup(p *os.Process, sig syscall.Signal) {
	if sig == syscall.SIGKILL {
		_ = p.Kill()
		return
	}
	_ = p.Signal(sig)
}

func killByExe(string, syscall.Signal) int { return 0 }
