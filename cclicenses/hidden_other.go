//go:build !windows

package cclicenses

import "os/exec"

func hidden(command *exec.Cmd) *exec.Cmd { return command }
