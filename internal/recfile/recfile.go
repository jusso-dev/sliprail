// Package recfile reads and writes session recordings, which are encrypted on the disk.
//
// Each recording has a key of its own. The database has that key, sealed with the vault key, so replacing the vault key does
// not touch the files. A file starts with a line that says what it is. Then come pieces of text, each with its length in four
// bytes and encrypted with AES-256-GCM. A piece can only be read in its place. Everything that was written before a crash can
// still be read.
//
// Leaving out pieces at the end is not noticed here. The SHA-256 of the text is in the audit log for that.
package recfile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	magic    = "sliprail recording 1\n"
	keySize  = 32
	maxPiece = 1 << 20
)

var (
	// ErrNotRegular refuses anything but an ordinary file, such as a link that leads somewhere else.
	ErrNotRegular = errors.New("recording path is not a regular file")
	// ErrChanged means that the file is not what was written with this key.
	ErrChanged = errors.New("the recording was changed or damaged")
	// ErrNoKey means that the recording is encrypted, and there is no key for it.
	ErrNoKey = errors.New("the recording is encrypted, and its key is not in the database")
)

// Keys makes the keys of recordings, and opens them again.
type Keys struct{ cipher *vault.Cipher }

// NewKeys uses the vault key to seal the keys of recordings.
func NewKeys(vaultKey []byte) (*Keys, error) {
	c, err := vault.NewCipher(vaultKey)
	if err != nil {
		return nil, err
	}
	return &Keys{cipher: c}, nil
}

func sealedFor(session string) []byte { return []byte("sliprail:recording:" + session) }

// New makes a key for the recording of a session. The second result is for the database.
func (k *Keys) New(session string) (key []byte, sealed string, err error) {
	key = make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, "", fmt.Errorf("make a key for the recording: %w", err)
	}
	sealed, err = k.seal(session, key)
	return key, sealed, err
}

func (k *Keys) seal(session string, key []byte) (string, error) {
	text, nonce, err := k.cipher.Seal(sealedFor(session), key)
	if err != nil {
		return "", fmt.Errorf("seal the key of the recording: %w", err)
	}
	return base64.StdEncoding.EncodeToString(append(nonce, text...)), nil
}

// Open returns the key of a recording, or nil if that recording is not encrypted.
func (k *Keys) Open(session, sealed string) ([]byte, error) {
	if sealed == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	const nonceSize = 12
	if err != nil || len(raw) < nonceSize {
		return nil, errors.New("the key of the recording is damaged")
	}
	key, err := k.cipher.Open(sealedFor(session), raw[nonceSize:], raw[:nonceSize])
	if err != nil || len(key) != keySize {
		return nil, errors.New("the key of the recording cannot be opened with this vault key")
	}
	return key, nil
}

// Reseal seals the key of a recording with another vault key.
func (k *Keys) Reseal(to *Keys, session, sealed string) (string, error) {
	key, err := k.Open(session, sealed)
	if err != nil || key == nil {
		return "", err
	}
	defer vault.ZeroBytes(key)
	return to.seal(session, key)
}

// pieces encrypts or decrypts the pieces of one file, in order. No key is ever used for two files, so a counter is enough
// to keep the nonces apart.
type pieces struct {
	aead cipher.AEAD
	next uint64
}

func newPieces(key []byte) (*pieces, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &pieces{aead: aead}, nil
}

func (p *pieces) nonce() []byte {
	nonce := make([]byte, p.aead.NonceSize())
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], p.next)
	p.next++
	return nonce
}

// Writer writes a recording.
type Writer struct {
	f      *os.File
	pieces *pieces // nil if it is not encrypted
	broken error   // a piece was not written in full, so nothing after it could be read
}

// Create starts a recording. It refuses to replace a file. Without a key the recording is not encrypted.
func Create(path string, key []byte) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0o600)
	w := &Writer{f: f}
	if key == nil {
		return w, nil
	}
	if w.pieces, err = newPieces(key); err == nil {
		_, err = f.WriteString(magic)
	}
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return w, nil
}

// Write adds text. It returns how much of it can be read again.
func (w *Writer) Write(text []byte) (written int, err error) {
	if w.pieces == nil {
		return w.f.Write(text)
	}
	for len(text) > 0 && w.broken == nil {
		piece := text[:min(len(text), maxPiece)]
		out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(piece)+w.pieces.aead.Overhead()), uint32(len(piece)))
		if _, w.broken = w.f.Write(w.pieces.aead.Seal(out, w.pieces.nonce(), piece, nil)); w.broken != nil {
			break
		}
		written, text = written+len(piece), text[len(piece):]
	}
	return written, w.broken
}

// Close makes sure that the recording is on the disk.
func (w *Writer) Close() error {
	return errors.Join(w.f.Sync(), w.f.Close())
}

// Reader reads a recording.
type Reader struct {
	f      *os.File
	key    []byte
	pieces *pieces
	rest   []byte // of the last piece
}

// Open opens a recording. The key is nil for one that is not encrypted, such as one from an earlier version.
func Open(path string, key []byte) (*Reader, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	r := &Reader{f: f, key: key}
	// Somebody can swap the file while it is being opened.
	if opened, err := f.Stat(); err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		_ = f.Close()
		return nil, errors.Join(err, ErrNotRegular)
	}
	if err := r.Rewind(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return r, nil
}

// Rewind goes back to the start.
func (r *Reader) Rewind() error {
	if _, err := r.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	start := make([]byte, len(magic))
	n, err := io.ReadFull(r.f, start)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	encrypted := string(start[:n]) == magic
	r.rest = nil
	switch {
	case encrypted && r.key == nil:
		return ErrNoKey
	case !encrypted && r.key != nil:
		return ErrChanged // somebody has put another file in its place
	case encrypted:
		r.pieces, err = newPieces(r.key)
		return err
	}
	_, err = r.f.Seek(0, io.SeekStart)
	return err
}

func (r *Reader) Read(p []byte) (int, error) {
	if r.pieces == nil {
		return r.f.Read(p)
	}
	for len(r.rest) == 0 {
		if err := r.readPiece(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

func (r *Reader) readPiece() error {
	var size [4]byte
	if _, err := io.ReadFull(r.f, size[:]); err != nil {
		return atEnd(err)
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxPiece {
		return ErrChanged
	}
	piece := make([]byte, int(n)+r.pieces.aead.Overhead())
	if _, err := io.ReadFull(r.f, piece); err != nil {
		return atEnd(err)
	}
	text, err := r.pieces.aead.Open(piece[:0], r.pieces.nonce(), piece, nil)
	if err != nil {
		return ErrChanged
	}
	r.rest = text
	return nil
}

// atEnd treats a piece that is not complete as the end. The server crashed while it wrote that, or is still writing.
func atEnd(err error) error {
	if err == io.ErrUnexpectedEOF {
		return io.EOF
	}
	return err
}

// Close closes the recording.
func (r *Reader) Close() error { return r.f.Close() }
