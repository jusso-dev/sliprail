//go:build linux || darwin

package store

import "syscall"

// FreeSpace returns how many bytes Sliprail can still write to the disk that has a folder.
func FreeSpace(dir string) (free int64, known bool) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return 0, false
	}
	return int64(fs.Bavail) * int64(fs.Bsize), true
}
