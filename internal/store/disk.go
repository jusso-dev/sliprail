package store

import (
	"errors"
	"strings"
	"syscall"
)

// DiskFullMessage is what people read when something could not be saved because the disk is full.
const DiskFullMessage = "The disk of the Sliprail server is full, so nothing can be saved. Ask an administrator to free some space."

// DiskFull reports that something failed because a disk of this server has no space left.
func DiskFull(err error) bool {
	return err != nil && (errors.Is(err, syscall.ENOSPC) || DiskFullText(err.Error()))
}

// DiskFullText is DiskFull for an error that is only a text by now.
func DiskFullText(text string) bool {
	return strings.Contains(text, "database or disk is full") || strings.Contains(text, "no space left on device")
}

// CannotWrite reports that the database takes nothing at the moment, but can again later.
func CannotWrite(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return DiskFull(err) || strings.Contains(text, "database is locked") || strings.Contains(text, "disk I/O error")
}

// How much space a server needs. Below EnoughSpace somebody should act, and below LittleSpace at once. Below NoSpace, nothing may be saved
// any more, such as the page of a database or the next part of a recording.
const (
	EnoughSpace = 2 << 30
	LittleSpace = 200 << 20
	NoSpace     = 8 << 20
)

// LeastSpace returns the folder whose disk has the least space left, out of those where that is known.
func LeastSpace(dirs ...string) (dir string, free int64, known bool) {
	for _, d := range dirs {
		if n, ok := FreeSpace(d); ok && (!known || n < free) {
			dir, free, known = d, n, true
		}
	}
	return dir, free, known
}
