//go:build !linux

package rdp

import "os/exec"

func setParentDeath(*exec.Cmd) {}
