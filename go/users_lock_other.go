//go:build !unix

package main

// Non-Unix fallback for the users.json cross-process lock, same
// O_EXCL scheme as the Rust core: <file>.lock created exclusively
// with the holder pid inside, a lock older than 60s is stale and
// reclaimed, waiters spin up to ~10s then error.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func lockUsersFile(file string) (func(), error) {
	lockPath := file + ".lock"
	if dir := filepath.Dir(lockPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			fmt.Fprintln(f, strconv.Itoa(os.Getpid()))
			f.Close()
			return func() { os.Remove(lockPath) }, nil
		}
		if !os.IsExist(err) {
			return nil, fmt.Errorf("lock %s: %v", lockPath, err)
		}
		if st, serr := os.Stat(lockPath); serr == nil &&
			time.Since(st.ModTime()) > 60*time.Second {
			os.Remove(lockPath)
			continue
		}
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("%s is locked by another process; retry shortly", file)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
