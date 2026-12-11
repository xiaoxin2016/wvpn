package rdp

import (
	"os/exec"
	"syscall"
)

// setParentDeath has the kernel stop guacd if the gateway dies without the
// chance to stop it, so no guacd outlives the process that guards its port.
func setParentDeath(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
