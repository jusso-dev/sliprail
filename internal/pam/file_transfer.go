package pam

import (
	"fmt"
	"strings"
)

// MetadataFileTransfer is the metadata key that says which file transfers an SSH target allows.
const MetadataFileTransfer = "file_transfer"

// FileTransfer says which way files may move between an operator's computer and an SSH target.
type FileTransfer string

const (
	FileTransferOff      FileTransfer = "off"
	FileTransferDownload FileTransfer = "download"
	FileTransferUpload   FileTransfer = "upload"
	FileTransferBoth     FileTransfer = "both"
)

// AllowsDownload reports whether files may be copied from the target.
func (f FileTransfer) AllowsDownload() bool {
	return f == FileTransferDownload || f == FileTransferBoth
}

// AllowsUpload reports whether files on the target may be created, changed, or deleted.
func (f FileTransfer) AllowsUpload() bool {
	return f == FileTransferUpload || f == FileTransferBoth
}

// Allowed reports whether any file transfer is allowed.
func (f FileTransfer) Allowed() bool { return f.AllowsDownload() || f.AllowsUpload() }

func parseFileTransfer(raw string) (FileTransfer, error) {
	switch f := FileTransfer(strings.ToLower(strings.TrimSpace(raw))); f {
	case "":
		return FileTransferOff, nil
	case FileTransferOff, FileTransferDownload, FileTransferUpload, FileTransferBoth:
		return f, nil
	}
	return FileTransferOff, fmt.Errorf("%s must be off, download, upload, or both", MetadataFileTransfer)
}

// FileTransfer returns the file transfers this target allows. It is off unless an admin turned it on.
func (t Target) FileTransfer() FileTransfer {
	if t.Protocol != ProtocolSSH {
		return FileTransferOff
	}
	f, _ := parseFileTransfer(t.Metadata[MetadataFileTransfer])
	return f
}
