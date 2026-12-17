//go:build unix

package main

// Cross-process advisory lock for users.json, same scheme as the
// Rust core: flock(2) on <file>.lock, never unlinked, waiters
// spin up to ~10s then error (503 at the API layer). The kernel
// releases the lock when the holder's fd closes for any reason,
// so a dead holder can never wedge the panel.

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func lockUsersFile(file string) (func(), error) {
	lockPath := file + ".lock"
	if dir := filepath.Dir(lockPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock %s: %v", lockPath, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				f.Close()
			}, nil
		}
		if err == syscall.EINTR {
			continue
		}
		if err != syscall.EWOULDBLOCK {
			f.Close()
			return nil, fmt.Errorf("lock %s: %v", lockPath, err)
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, fmt.Errorf("%s is locked by another process; retry shortly", file)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
