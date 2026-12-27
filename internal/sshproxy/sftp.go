package sshproxy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jusso-dev/sliprail/internal/pam"
)

// SFTP version 3 packet types, status codes, and flags, as used by OpenSSH.
const (
	sftpInit, sftpVersion                       = 1, 2
	sftpOpen, sftpClose, sftpRead, sftpWrite    = 3, 4, 5, 6
	sftpLstat, sftpFstat                        = 7, 8
	sftpSetstat, sftpFsetstat                   = 9, 10
	sftpOpendir, sftpReaddir                    = 11, 12
	sftpRemove, sftpMkdir, sftpRmdir            = 13, 14, 15
	sftpRealpath, sftpStat, sftpRename          = 16, 17, 18
	sftpReadlink, sftpSymlink                   = 19, 20
	sftpStatus, sftpHandle, sftpData, sftpName  = 101, 102, 103, 104
	sftpAttrs, sftpExtended, sftpExtendedReply  = 105, 200, 201
	sftpOK, sftpEOF, sftpDenied, sftpFailure    = 0, 1, 3, 4
	sftpUnsupported                             = 8
	sftpFlagRead, sftpFlagWrite, sftpFlagAppend = 1, 2, 4
	sftpFlagCreate, sftpFlagTrunc               = 8, 16
	sftpAttrSize, sftpAttrOwner, sftpAttrMode   = 1, 2, 4
	sftpAttrTimes                               = 8

	sftpProtocolVersion = 3
	maxSFTPPacket       = 1 << 20 // OpenSSH itself stops at 256 KiB
	maxSFTPPending      = 4096
	maxSFTPHandles      = 1024
	maxSFTPPath         = 4096
)

// errSFTPProtocol means that one side sent something that cannot be checked, so the session must end.
var errSFTPProtocol = errors.New("the file transfer did not follow the SFTP protocol")

// sftpExtensions are the protocol extensions passed on to clients. Others are hidden and refused, because
// an operation that Sliprail does not understand is one that it cannot check or log.
var sftpExtensions = []string{
	"posix-rename@openssh.com", "hardlink@openssh.com", "lsetstat@openssh.com", "fsync@openssh.com",
	"statvfs@openssh.com", "fstatvfs@openssh.com", "limits@openssh.com", "expand-path@openssh.com",
	"home-directory", "users-groups-by-id@openssh.com",
}

// sftpEvents receives what happens in a file transfer session. An error from any of them ends the session.
type sftpEvents interface {
	// Operation logs an operation, such as "get /etc/hosts", and checks it against the command rules.
	Operation(operation string) error
	// Refused logs an operation that the target's settings do not allow.
	Refused(operation, reason string) error
	// Failed notes that the host did not carry out an operation.
	Failed(operation, reason string) error
	// Transferred logs a file whose contents moved.
	Transferred(t transferredFile) error
	// Active is called when the operator does something, for the idle timeout.
	Active()
}

// transferredFile describes the contents that moved while one file was open.
type transferredFile struct {
	Path        string
	Upload      bool
	Bytes       int64
	SHA256      string // empty if the contents were not sent in order from the start of the file
	Interrupted bool   // the session ended before the file was closed
	FailedParts int    // writes that the host did not accept
}

// sftpRelay passes SFTP packets between an operator's client and a host. It reads every packet, so that it
// can refuse what the target does not allow, log each operation, and hash the contents of each file.
type sftpRelay struct {
	mode   pam.FileTransfer
	client io.ReadWriter
	hostIn io.WriteCloser
	host   io.Reader
	events sftpEvents

	clientMu   sync.Mutex // serialises whole packets sent to the client
	clientDone chan struct{}
	clientLeft atomic.Bool // the client finished first, which is how a transfer normally ends

	mu      sync.Mutex
	pending map[uint32]*sftpOp
	files   map[string]*sftpFile
}

// sftpOp is a request that the host has not answered yet.
type sftpOp struct {
	kind   byte
	name   string    // the logged operation, if any
	file   *sftpFile // the file that a request reads, writes, closes, or is about to open
	offset uint64
}

// sftpFile is an open file or directory.
type sftpFile struct {
	path        string
	dir         bool
	read, write bool
	closing     bool
	down, up    contentStream
	failedParts int
}

// contentStream hashes contents that arrive in order.
type contentStream struct {
	hash       hash.Hash
	bytes      int64
	next       uint64
	outOfOrder bool
}

func (c *contentStream) add(offset uint64, data []byte) {
	if c.hash == nil {
		c.hash = sha256.New()
	}
	c.bytes += int64(len(data))
	if offset != c.next {
		c.outOfOrder = true
	}
	if !c.outOfOrder {
		_, _ = c.hash.Write(data)
		c.next += uint64(len(data))
	}
}

func (c *contentStream) sum() string {
	if c.outOfOrder {
		return ""
	}
	if c.hash == nil {
		c.hash = sha256.New()
	}
	return hex.EncodeToString(c.hash.Sum(nil))
}

func newSFTPRelay(mode pam.FileTransfer, client io.ReadWriter, hostIn io.WriteCloser, host io.Reader, events sftpEvents) *sftpRelay {
	return &sftpRelay{
		mode: mode, client: client, hostIn: hostIn, host: host, events: events,
		clientDone: make(chan struct{}), pending: map[uint32]*sftpOp{}, files: map[string]*sftpFile{},
	}
}

// Run relays packets until the host has finished. It calls stop with the reason if the session must end
// early, and stop must then close both sides. Close the client's side and call Finish afterwards.
func (s *sftpRelay) Run(stop func(error)) {
	go func() {
		defer close(s.clientDone)
		if err := s.fromClient(); err != nil {
			stop(err)
		}
		s.clientLeft.Store(true)
		_ = s.hostIn.Close()
	}()
	if err := s.fromHost(); err != nil {
		stop(err)
	}
}

// Finish logs any file that was still open. It first waits, up to a limit, until nothing more can arrive from
// the client.
func (s *sftpRelay) Finish(limit time.Duration) error {
	select {
	case <-s.clientDone:
	case <-time.After(limit):
	}
	return s.closeInterrupted()
}

func (s *sftpRelay) fromClient() error {
	var buf []byte
	for first := true; ; first = false {
		packet, err := readSFTPPacket(s.client, &buf)
		if errors.Is(err, errSFTPProtocol) {
			return err
		}
		if err != nil {
			return nil // the client has gone
		}
		kind, body := packet[4], &sftpReader{b: packet[5:]}
		if first != (kind == sftpInit) {
			return errSFTPProtocol
		}
		if first {
			// Always ask for the one version that Sliprail can read.
			packet = sftpPacket(sftpInit, binary.BigEndian.AppendUint32(nil, sftpProtocolVersion))
		} else if refusal, err := s.request(kind, body); err != nil {
			return err
		} else if refusal != nil {
			if err := s.toClient(refusal); err != nil {
				return nil
			}
			continue
		}
		if _, err := s.hostIn.Write(packet); err != nil {
			return nil // the host has gone, and fromHost sees that too
		}
	}
}

func (s *sftpRelay) toClient(packet []byte) error {
	s.clientMu.Lock()
	defer s.clientMu.Unlock()
	_, err := s.client.Write(packet)
	return err
}

// sftpNeed says what a request needs before it may go to the host.
type sftpNeed struct {
	operations       []string // to log and check, in order
	download, upload bool
}

// request checks one request. A packet in the result is the answer to give instead of asking the host.
func (s *sftpRelay) request(kind byte, body *sftpReader) (refusal []byte, err error) {
	id := body.uint32()
	op := &sftpOp{kind: kind}
	var need sftpNeed
	unsupported := false

	switch kind {
	case sftpOpen:
		file := &sftpFile{path: body.path()}
		flags := body.uint32()
		file.write = flags&(sftpFlagWrite|sftpFlagAppend|sftpFlagCreate|sftpFlagTrunc) != 0
		// Hosts open a file for reading unless a client asks only to write.
		file.read = flags&sftpFlagRead != 0 || flags&sftpFlagWrite == 0
		need.download, need.upload = file.read, file.write
		if file.read {
			need.operations = append(need.operations, "get "+quotePath(file.path))
		}
		if file.write {
			need.operations = append(need.operations, "put "+quotePath(file.path))
		}
		op.file = file
	case sftpOpendir:
		op.file = &sftpFile{path: body.path(), dir: true}
		need.operations = []string{"ls " + quotePath(op.file.path)}
	case sftpClose, sftpRead, sftpWrite, sftpReaddir, sftpFstat, sftpFsetstat:
		if refusal, err = s.onHandle(id, op, body, &need); refusal != nil || err != nil {
			return refusal, err
		}
	case sftpRemove, sftpRmdir, sftpMkdir:
		verb := map[byte]string{sftpRemove: "rm ", sftpRmdir: "rmdir ", sftpMkdir: "mkdir "}[kind]
		need.upload, need.operations = true, []string{verb + quotePath(body.path())}
	case sftpSetstat:
		path := body.path()
		need.upload, need.operations = true, attributeChanges(path, body)
	case sftpRename:
		need.upload, need.operations = true, []string{"rename " + quotePath(body.path()) + " " + quotePath(body.path())}
	case sftpSymlink:
		// OpenSSH sends the target first and the link second, unlike the draft standard.
		need.upload, need.operations = true, []string{"ln -s " + quotePath(body.path()) + " " + quotePath(body.path())}
	case sftpStat, sftpLstat, sftpRealpath, sftpReadlink:
		_ = body.path()
	case sftpExtended:
		name := body.string()
		switch {
		case !slices.Contains(sftpExtensions, name):
			unsupported = true
		case name == "posix-rename@openssh.com":
			need.upload, need.operations = true, []string{"rename " + quotePath(body.path()) + " " + quotePath(body.path())}
		case name == "hardlink@openssh.com":
			need.upload, need.operations = true, []string{"ln " + quotePath(body.path()) + " " + quotePath(body.path())}
		case name == "lsetstat@openssh.com":
			path := body.path()
			need.upload, need.operations = true, attributeChanges(path, body)
		}
	default:
		unsupported = true
	}
	if body.bad {
		return nil, errSFTPProtocol
	}
	if unsupported {
		return sftpStatusPacket(id, sftpUnsupported, "Sliprail does not support this operation"), nil
	}

	if len(need.operations) > 0 {
		s.events.Active()
	}
	op.name = strings.Join(need.operations, ", ")
	for _, operation := range need.operations {
		if err := s.events.Operation(operation); err != nil {
			return nil, err
		}
	}
	if reason := s.notAllowed(need); reason != "" {
		return sftpStatusPacket(id, sftpDenied, reason), s.events.Refused(op.name, reason)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if op.file != nil && (kind == sftpOpen || kind == sftpOpendir) && len(s.files) >= maxSFTPHandles {
		return sftpStatusPacket(id, sftpFailure, "Too many files are open"), nil
	}
	if s.pending[id] != nil || len(s.pending) >= maxSFTPPending {
		return nil, errSFTPProtocol
	}
	s.pending[id] = op
	return nil, nil
}

func (s *sftpRelay) notAllowed(need sftpNeed) string {
	switch {
	case need.upload && !s.mode.AllowsUpload():
		return "Files on this target cannot be uploaded or changed"
	case need.download && !s.mode.AllowsDownload():
		return "Files cannot be downloaded from this target"
	}
	return ""
}

// onHandle checks a request about a file or directory that is already open.
func (s *sftpRelay) onHandle(id uint32, op *sftpOp, body *sftpReader, need *sftpNeed) (refusal []byte, err error) {
	handle := body.string()
	s.mu.Lock()
	defer s.mu.Unlock()
	file := s.files[handle]
	if file == nil || file.closing {
		return sftpStatusPacket(id, sftpFailure, "That file is not open"), nil
	}
	op.file = file
	switch op.kind {
	case sftpClose:
		file.closing = true
	case sftpRead:
		op.offset = body.uint64()
		if file.dir || !file.read {
			return sftpStatusPacket(id, sftpDenied, "The file was not opened for reading"), nil
		}
		s.events.Active()
	case sftpWrite:
		offset, data := body.uint64(), body.bytes()
		if file.dir || !file.write {
			return sftpStatusPacket(id, sftpDenied, "The file was not opened for writing"), nil
		}
		if body.bad {
			return nil, errSFTPProtocol
		}
		file.up.add(offset, data)
		s.events.Active()
	case sftpFsetstat:
		need.upload, need.operations = true, attributeChanges(file.path, body)
	}
	return nil, nil
}

func (s *sftpRelay) fromHost() error {
	var buf []byte
	for first := true; ; first = false {
		packet, err := readSFTPPacket(s.host, &buf)
		if errors.Is(err, errSFTPProtocol) {
			return err
		}
		if err != nil {
			return nil // the host has finished
		}
		kind, body := packet[4], &sftpReader{b: packet[5:]}
		if first != (kind == sftpVersion) {
			return errSFTPProtocol
		}
		if first {
			if packet, err = knownExtensions(body); err != nil {
				return err
			}
		} else if err := s.reply(kind, body); err != nil {
			return err
		}
		if err := s.toClient(packet); err != nil {
			// The client has gone. Keep reading, so that the host can finish and the log is complete.
			continue
		}
	}
}

// knownExtensions rebuilds the host's greeting without the extensions that Sliprail refuses.
func knownExtensions(body *sftpReader) ([]byte, error) {
	if version := body.uint32(); version != sftpProtocolVersion {
		return nil, fmt.Errorf("%w: the host answered with version %d", errSFTPProtocol, version)
	}
	greeting := binary.BigEndian.AppendUint32(nil, sftpProtocolVersion)
	for len(body.b) > 0 && !body.bad {
		name, value := body.string(), body.string()
		if slices.Contains(sftpExtensions, name) {
			greeting = appendSFTPString(appendSFTPString(greeting, name), value)
		}
	}
	if body.bad {
		return nil, errSFTPProtocol
	}
	return sftpPacket(sftpVersion, greeting), nil
}

// reply matches an answer from the host to its request and logs what came of it.
func (s *sftpRelay) reply(kind byte, body *sftpReader) error {
	id := body.uint32()
	var (
		finished *sftpFile
		failure  string
	)
	s.mu.Lock()
	op := s.pending[id]
	delete(s.pending, id)
	ok := op != nil
	if ok {
		opens := op.kind == sftpOpen || op.kind == sftpOpendir
		switch kind {
		case sftpStatus:
			code, message := body.uint32(), body.string()
			switch {
			case op.kind == sftpClose:
				finished = op.file
			case op.kind == sftpWrite && code != sftpOK:
				op.file.failedParts++
			}
			if code != sftpOK && op.name != "" {
				failure = message
				if failure == "" {
					failure = "status " + strconv.Itoa(int(code))
				}
			}
			ok = !opens || code != sftpOK
		case sftpHandle:
			handle := body.string()
			ok = opens && (s.files[handle] == nil || s.files[handle].closing)
			if ok && !body.bad {
				s.files[handle] = op.file
			}
		case sftpData:
			ok = op.kind == sftpRead
			if data := body.bytes(); ok && !body.bad {
				op.file.down.add(op.offset, data)
			}
		case sftpName, sftpAttrs, sftpExtendedReply:
		default:
			ok = false
		}
	}
	if finished != nil {
		for handle, file := range s.files {
			if file == finished {
				delete(s.files, handle)
			}
		}
	}
	s.mu.Unlock()
	if !ok || body.bad && kind != sftpStatus {
		return errSFTPProtocol
	}
	if finished != nil {
		return s.logContents(finished, false)
	}
	if failure != "" {
		return s.events.Failed(op.name, failure)
	}
	return nil
}

func (s *sftpRelay) closeInterrupted() error {
	s.mu.Lock()
	files := make([]*sftpFile, 0, len(s.files))
	for _, file := range s.files {
		files = append(files, file)
	}
	s.files = map[string]*sftpFile{}
	s.mu.Unlock()
	var errs []error
	for _, file := range files {
		errs = append(errs, s.logContents(file, true))
	}
	return errors.Join(errs...)
}

func (s *sftpRelay) logContents(file *sftpFile, interrupted bool) error {
	if file.dir {
		return nil
	}
	s.mu.Lock()
	var moved []transferredFile
	if file.write && (file.up.bytes > 0 || !file.read) {
		moved = append(moved, transferredFile{Path: file.path, Upload: true, Bytes: file.up.bytes, SHA256: file.up.sum(),
			Interrupted: interrupted, FailedParts: file.failedParts})
	}
	if file.read && (file.down.bytes > 0 || !file.write) {
		moved = append(moved, transferredFile{Path: file.path, Bytes: file.down.bytes, SHA256: file.down.sum(), Interrupted: interrupted})
	}
	s.mu.Unlock()
	for _, t := range moved {
		if err := s.events.Transferred(t); err != nil {
			return err
		}
	}
	return nil
}

// attributeChanges describes a request to change a file's size, owner, permissions, or times.
func attributeChanges(path string, body *sftpReader) []string {
	p := quotePath(path)
	flags := body.uint32()
	var changes []string
	if flags&sftpAttrSize != 0 {
		changes = append(changes, fmt.Sprintf("truncate %d %s", body.uint64(), p))
	}
	if flags&sftpAttrOwner != 0 {
		changes = append(changes, fmt.Sprintf("chown %d:%d %s", body.uint32(), body.uint32(), p))
	}
	if flags&sftpAttrMode != 0 {
		changes = append(changes, fmt.Sprintf("chmod %04o %s", body.uint32()&0o7777, p))
	}
	if flags&sftpAttrTimes != 0 {
		changes = append(changes, "touch "+p)
	}
	if flags&^(sftpAttrSize|sftpAttrOwner|sftpAttrMode|sftpAttrTimes) != 0 || len(changes) == 0 {
		changes = append(changes, "setattr "+p)
	}
	return changes
}

// quotePath makes a path safe to log. Ordinary paths are left as they are, so that they are easy to read
// and to match with a command rule.
func quotePath(path string) string {
	plain := path != "" && utf8.ValidString(path) && !strings.ContainsFunc(path, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r) || strings.ContainsRune(`"'\,`, r)
	})
	if plain {
		return path
	}
	return strconv.Quote(path)
}

// readSFTPPacket reads one packet, including its length prefix, into buf.
func readSFTPPacket(r io.Reader, buf *[]byte) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > maxSFTPPacket {
		return nil, errSFTPProtocol
	}
	total := int(size) + len(header)
	*buf = append(slices.Grow((*buf)[:0], total), header[:]...)[:total]
	_, err := io.ReadFull(r, (*buf)[len(header):])
	return *buf, err
}

func sftpPacket(kind byte, body []byte) []byte {
	packet := binary.BigEndian.AppendUint32(make([]byte, 0, 5+len(body)), uint32(len(body)+1))
	return append(append(packet, kind), body...)
}

func sftpStatusPacket(id, code uint32, message string) []byte {
	body := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), code)
	return sftpPacket(sftpStatus, appendSFTPString(appendSFTPString(body, message), "en"))
}

func appendSFTPString(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

// sftpReader decodes a packet body. After a mistake in the packet, bad is set and every value is empty.
type sftpReader struct {
	b   []byte
	bad bool
}

func (r *sftpReader) take(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *sftpReader) uint32() uint32 {
	if v := r.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

func (r *sftpReader) uint64() uint64 {
	if v := r.take(8); v != nil {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

func (r *sftpReader) bytes() []byte { return r.take(int(r.uint32())) }

// path reads a path. One that contains NUL is refused, because hosts ignore what follows it, so a rule and the
// host would see different names.
func (r *sftpReader) path() string {
	p := r.string()
	if strings.ContainsRune(p, 0) {
		r.bad = true
	}
	return p
}

// string reads a path, handle, or name, all of which are short.
func (r *sftpReader) string() string {
	v := r.bytes()
	if len(v) > maxSFTPPath {
		r.bad = true
		return ""
	}
	return string(v)
}
