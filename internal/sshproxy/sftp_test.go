package sshproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
)

// sftpLog collects what a relay reports.
type sftpLog struct {
	mu     sync.Mutex
	lines  []string
	files  []transferredFile
	active int
	block  string // an operation that a rule stops
}

func (l *sftpLog) add(line string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
	if l.block != "" && strings.Contains(line, l.block) {
		return errors.New("blocked by a rule")
	}
	return nil
}
func (l *sftpLog) Operation(op string) error      { return l.add(op) }
func (l *sftpLog) Refused(op, _ string) error     { return l.add("refused: " + op) }
func (l *sftpLog) Failed(op, reason string) error { return l.add("failed: " + op + ": " + reason) }
func (l *sftpLog) Active()                        { l.mu.Lock(); l.active++; l.mu.Unlock() }
func (l *sftpLog) Transferred(t transferredFile) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.files = append(l.files, t)
	return nil
}

// sftpRig is a relay between a test client and a small host that accepts everything it is asked to do.
type sftpRig struct {
	*testing.T
	log    *sftpLog
	client net.Conn
	id     uint32
	mu     sync.Mutex
	asked  []byte // packet types that reached the host
	ended  chan error
	done   chan struct{}
	reply  func(kind byte, id uint32, body *sftpReader) []byte
}

const hostFile = "the quick brown fox"

func newSFTPRig(t *testing.T, mode pam.FileTransfer) *sftpRig {
	t.Helper()
	client, relayClient := net.Pipe()
	hostIn, relayOut := io.Pipe()
	relayIn, hostOut := io.Pipe()
	r := &sftpRig{T: t, log: &sftpLog{}, client: client, ended: make(chan error, 4), done: make(chan struct{})}
	opened := 0
	r.reply = func(kind byte, id uint32, body *sftpReader) []byte {
		withID := binary.BigEndian.AppendUint32(nil, id)
		switch kind {
		case sftpOpen, sftpOpendir:
			opened++
			return sftpPacket(sftpHandle, appendSFTPString(withID, fmt.Sprintf("h%d", opened)))
		case sftpRead:
			_ = body.string()
			offset, size := int(body.uint64()), int(body.uint32())
			if offset >= len(hostFile) {
				return sftpStatusPacket(id, sftpEOF, "End of file")
			}
			return sftpPacket(sftpData, appendSFTPString(withID, hostFile[offset:min(len(hostFile), offset+size)]))
		}
		return sftpStatusPacket(id, sftpOK, "Success")
	}
	go func() {
		defer hostOut.Close()
		var buf []byte
		for {
			packet, err := readSFTPPacket(hostIn, &buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			r.asked = append(r.asked, packet[4])
			r.mu.Unlock()
			var answer []byte
			if packet[4] == sftpInit {
				greeting := binary.BigEndian.AppendUint32(nil, 3)
				for _, name := range []string{"posix-rename@openssh.com", "copy-data", "limits@openssh.com"} {
					greeting = appendSFTPString(appendSFTPString(greeting, name), "1")
				}
				answer = sftpPacket(sftpVersion, greeting)
			} else {
				body := &sftpReader{b: packet[5:]}
				answer = r.reply(packet[4], body.uint32(), body)
			}
			if _, err := hostOut.Write(answer); err != nil {
				return
			}
		}
	}()
	relay := newSFTPRelay(mode, relayClient, relayOut, relayIn, r.log)
	go func() {
		defer close(r.done)
		relay.Run(func(err error) {
			r.ended <- err
			_ = relayClient.Close()
			_ = hostIn.Close()
			_ = hostOut.Close()
		})
		_ = relayClient.Close()
		_ = relay.Finish(time.Second)
	}()
	t.Cleanup(func() { _ = client.Close(); <-r.done })
	return r
}

func (r *sftpRig) send(packet []byte) {
	r.Helper()
	if _, err := r.client.Write(packet); err != nil {
		r.Fatalf("send: %v", err)
	}
}

func (r *sftpRig) receive() (byte, *sftpReader) {
	r.Helper()
	var buf []byte
	packet, err := readSFTPPacket(r.client, &buf)
	if err != nil {
		r.Fatalf("receive: %v", err)
	}
	return packet[4], &sftpReader{b: packet[5:]}
}

func (r *sftpRig) hello() *sftpReader {
	r.Helper()
	r.send(sftpPacket(sftpInit, binary.BigEndian.AppendUint32(nil, 6)))
	kind, body := r.receive()
	if kind != sftpVersion {
		r.Fatalf("expected a greeting, got packet type %d", kind)
	}
	return body
}

// ask sends one request and returns the answer. Arguments are strings, uint32s, and uint64s.
func (r *sftpRig) ask(kind byte, args ...any) (byte, *sftpReader) {
	r.Helper()
	r.id++
	body := binary.BigEndian.AppendUint32(nil, r.id)
	for _, arg := range args {
		switch v := arg.(type) {
		case string:
			body = appendSFTPString(body, v)
		case int:
			body = binary.BigEndian.AppendUint32(body, uint32(v))
		case uint64:
			body = binary.BigEndian.AppendUint64(body, v)
		}
	}
	r.send(sftpPacket(kind, body))
	got, answer := r.receive()
	if id := answer.uint32(); id != r.id {
		r.Fatalf("expected an answer to request %d, got one to %d", r.id, id)
	}
	return got, answer
}

func (r *sftpRig) wantStatus(code uint32, kind byte, args ...any) {
	r.Helper()
	got, body := r.ask(kind, args...)
	if status := body.uint32(); got != sftpStatus || status != code {
		r.Fatalf("request %d %v: expected status %d, got packet type %d status %d", kind, args, code, got, status)
	}
}

func (r *sftpRig) open(path string, flags int) string {
	r.Helper()
	kind, body := r.ask(sftpOpen, path, flags, 0)
	if kind != sftpHandle {
		r.Fatalf("open %s: got packet type %d", path, kind)
	}
	return body.string()
}

func (r *sftpRig) hostSaw(kind byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.asked, kind)
}

func (r *sftpRig) finish() {
	_ = r.client.Close()
	<-r.done
}

func sumOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestSFTPRelayHashesWhatMovedInEachDirection(t *testing.T) {
	r := newSFTPRig(t, pam.FileTransferBoth)
	greeting := r.hello()
	if greeting.uint32() != 3 || !bytes.Contains(greeting.b, []byte("posix-rename")) || bytes.Contains(greeting.b, []byte("copy-data")) {
		t.Fatalf("expected version 3 without copy-data, got %q", greeting.b)
	}

	down := r.open("/srv/report.csv", sftpFlagRead)
	for offset := 0; offset < len(hostFile); offset += 8 {
		if kind, _ := r.ask(sftpRead, down, uint64(offset), 8); kind != sftpData {
			t.Fatalf("read at %d: packet type %d", offset, kind)
		}
	}
	r.wantStatus(sftpEOF, sftpRead, down, uint64(len(hostFile)), 8)
	r.wantStatus(sftpOK, sftpClose, down)

	up := r.open("/srv/new file", sftpFlagWrite|sftpFlagCreate|sftpFlagTrunc)
	r.wantStatus(sftpOK, sftpWrite, up, uint64(0), "hello ")
	r.wantStatus(sftpOK, sftpWrite, up, uint64(6), "world")
	r.wantStatus(sftpOK, sftpClose, up)

	resumed := r.open("/srv/report.csv", sftpFlagRead)
	_, _ = r.ask(sftpRead, resumed, uint64(4), 8)
	r.finish() // the client disappears with the file still open

	want := []transferredFile{
		{Path: "/srv/report.csv", Bytes: int64(len(hostFile)), SHA256: sumOf(hostFile)},
		{Path: "/srv/new file", Upload: true, Bytes: 11, SHA256: sumOf("hello world")},
		{Path: "/srv/report.csv", Bytes: 8, Interrupted: true}, // part of a file has no meaningful hash
	}
	if !slices.Equal(r.log.files, want) {
		t.Fatalf("transferred files:\n got %+v\nwant %+v", r.log.files, want)
	}
	if want := []string{"get /srv/report.csv", `put "/srv/new file"`, "get /srv/report.csv"}; !slices.Equal(r.log.lines, want) {
		t.Fatalf("operations: got %q, want %q", r.log.lines, want)
	}
}

func TestSFTPRelayRefusesWhatTheTargetDoesNotAllow(t *testing.T) {
	t.Run("download only", func(t *testing.T) {
		r := newSFTPRig(t, pam.FileTransferDownload)
		r.hello()
		for _, flags := range []int{sftpFlagWrite, sftpFlagRead | sftpFlagWrite, sftpFlagAppend, sftpFlagCreate, sftpFlagRead | sftpFlagTrunc} {
			r.wantStatus(sftpDenied, sftpOpen, "/etc/motd", flags, 0)
		}
		r.wantStatus(sftpDenied, sftpRemove, "/etc/motd")
		r.wantStatus(sftpDenied, sftpMkdir, "/x", 0)
		r.wantStatus(sftpDenied, sftpRmdir, "/x")
		r.wantStatus(sftpDenied, sftpRename, "/a", "/b")
		r.wantStatus(sftpDenied, sftpSymlink, "/a", "/b")
		r.wantStatus(sftpDenied, sftpSetstat, "/a", sftpAttrMode, 0o777)
		r.wantStatus(sftpDenied, sftpExtended, "posix-rename@openssh.com", "/a", "/b")
		r.wantStatus(sftpDenied, sftpExtended, "hardlink@openssh.com", "/a", "/b")
		r.wantStatus(sftpDenied, sftpExtended, "lsetstat@openssh.com", "/a", sftpAttrMode, 0o777)
		h := r.open("/etc/motd", sftpFlagRead)
		r.wantStatus(sftpDenied, sftpWrite, h, uint64(0), "x")
		r.wantStatus(sftpDenied, sftpFsetstat, h, sftpAttrSize, uint64(0))
		if want := []byte{sftpInit, sftpOpen}; !slices.Equal(r.asked, want) {
			t.Fatalf("refused requests reached the host: %v", r.asked)
		}
		if !slices.Contains(r.log.lines, "refused: chmod 0777 /a") || !slices.Contains(r.log.lines, "refused: truncate 0 /etc/motd") {
			t.Fatalf("expected refusals to be logged, got %q", r.log.lines)
		}
	})
	t.Run("upload only", func(t *testing.T) {
		r := newSFTPRig(t, pam.FileTransferUpload)
		r.hello()
		// A host opens a file for reading when the client asks for neither reading nor writing.
		for _, flags := range []int{sftpFlagRead, 0, sftpFlagCreate, sftpFlagAppend, sftpFlagRead | sftpFlagWrite} {
			r.wantStatus(sftpDenied, sftpOpen, "/etc/shadow", flags, 0)
		}
		h := r.open("/srv/drop", sftpFlagWrite|sftpFlagCreate)
		r.wantStatus(sftpDenied, sftpRead, h, uint64(0), 100)
		r.wantStatus(sftpOK, sftpRemove, "/srv/old")
		if r.hostSaw(sftpRead) {
			t.Fatal("a read reached the host")
		}
	})
}

func TestSFTPRelayDoesNotPassOnWhatItCannotCheck(t *testing.T) {
	r := newSFTPRig(t, pam.FileTransferBoth)
	r.hello()
	r.wantStatus(sftpUnsupported, sftpExtended, "copy-data", "h1", uint64(0), uint64(0), "h2", uint64(0))
	r.wantStatus(sftpUnsupported, sftpExtended, "something-new@example.com")
	r.wantStatus(sftpUnsupported, 99)
	r.wantStatus(sftpFailure, sftpRead, "not-a-handle", uint64(0), 10)
	h := r.open("/a", sftpFlagRead)
	r.wantStatus(sftpOK, sftpClose, h)
	r.wantStatus(sftpFailure, sftpRead, h, uint64(0), 10)
	if want := []byte{sftpInit, sftpOpen, sftpClose}; !slices.Equal(r.asked, want) {
		t.Fatalf("expected only known requests to reach the host, got %v", r.asked)
	}

	id := binary.BigEndian.AppendUint32(nil, 9)
	for name, packets := range map[string][][]byte{
		"no greeting":            {sftpPacket(sftpRemove, appendSFTPString(id, "/a"))},
		"second greeting":        {sftpPacket(sftpInit, []byte{0, 0, 0, 3}), sftpPacket(sftpInit, []byte{0, 0, 0, 3})},
		"path runs past packet":  {sftpPacket(sftpInit, []byte{0, 0, 0, 3}), sftpPacket(sftpRemove, append(slices.Clone(id), 0, 0, 1, 0, '/'))},
		"path with a hidden end": {sftpPacket(sftpInit, []byte{0, 0, 0, 3}), sftpPacket(sftpRemove, appendSFTPString(id, "/payroll.csv\x00"))},
		"huge packet":            {{0x7f, 0xff, 0xff, 0xff}},
		"empty packet":           {{0, 0, 0, 0}},
	} {
		r := newSFTPRig(t, pam.FileTransferBoth)
		go func() { _, _ = io.Copy(io.Discard, r.client) }()
		for _, p := range packets {
			_, _ = r.client.Write(p)
		}
		if err := <-r.ended; !errors.Is(err, errSFTPProtocol) {
			t.Errorf("%s: expected the session to end, got %v", name, err)
		}
		if r.hostSaw(sftpRemove) {
			t.Errorf("%s: the request reached the host", name)
		}
	}
}

func TestSFTPRelayEndsWhenARuleBlocksAnOperation(t *testing.T) {
	r := newSFTPRig(t, pam.FileTransferBoth)
	r.log.block = "/etc/shadow"
	r.hello()
	body := appendSFTPString(binary.BigEndian.AppendUint32(nil, 1), "/etc/shadow")
	r.send(sftpPacket(sftpOpen, append(body, 0, 0, 0, 1, 0, 0, 0, 0)))
	if err := <-r.ended; err == nil || !strings.Contains(err.Error(), "blocked by a rule") {
		t.Fatalf("expected the rule to end the session, got %v", err)
	}
	if r.hostSaw(sftpOpen) {
		t.Fatal("a blocked request reached the host")
	}
}

func TestSFTPRelayRejectsAnswersThatDoNotFitTheRequest(t *testing.T) {
	r := newSFTPRig(t, pam.FileTransferUpload)
	r.hello()
	r.reply = func(kind byte, id uint32, _ *sftpReader) []byte {
		return sftpPacket(sftpData, appendSFTPString(binary.BigEndian.AppendUint32(nil, id), "secret"))
	}
	r.send(sftpPacket(sftpStat, appendSFTPString(binary.BigEndian.AppendUint32(nil, 1), "/etc/shadow")))
	if err := <-r.ended; !errors.Is(err, errSFTPProtocol) {
		t.Fatalf("expected the session to end, got %v", err)
	}
}

func TestSFTPOperationsAreSafeToLogAndCount(t *testing.T) {
	for path, want := range map[string]string{
		"/srv/a.txt": "/srv/a.txt", "/srv/déjà": "/srv/déjà", "": `""`, "/a b": `"/a b"`, "/a\nb": `"/a\nb"`, "/\x1b[2J": `"/\x1b[2J"`, "/\xff": `"/\xff"`,
	} {
		if got := quotePath(path); got != want {
			t.Errorf("quotePath(%q) = %s, want %s", path, got, want)
		}
	}
	r := newSFTPRig(t, pam.FileTransferBoth)
	r.hello()
	r.wantStatus(sftpOK, sftpStat, "/a")
	r.wantStatus(sftpOK, sftpRealpath, ".")
	if len(r.log.lines) != 0 || r.log.active != 0 {
		t.Fatalf("a client's own keepalive should not count as activity: %q, %d", r.log.lines, r.log.active)
	}
	r.wantStatus(sftpOK, sftpSetstat, "/a", sftpAttrOwner|sftpAttrMode|sftpAttrTimes, 0, 5, 0o4755, 1, 1)
	if want := []string{"chown 0:5 /a", "chmod 4755 /a", "touch /a"}; !slices.Equal(r.log.lines, want) || r.log.active != 1 {
		t.Fatalf("got %q and %d, want %q", r.log.lines, r.log.active, want)
	}
}
