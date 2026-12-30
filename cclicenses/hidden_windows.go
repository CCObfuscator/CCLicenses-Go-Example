package cclicenses

import (
	"os/exec"
	"syscall"
)

// hidden avoids a black window in programs without a console.
func hidden(command *exec.Cmd) *exec.Cmd {
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return command
}
