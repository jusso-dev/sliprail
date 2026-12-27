//go:build !linux && !darwin

package store

// FreeSpace is not known on this system.
func FreeSpace(string) (free int64, known bool) { return 0, false }
