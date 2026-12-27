package recfile

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKeys(t testing.TB, fill byte) *Keys {
	t.Helper()
	keys, err := NewKeys(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func write(t testing.TB, key []byte, texts ...string) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "s.cast")
	w, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range texts {
		if n, err := w.Write([]byte(text)); err != nil || n != len(text) {
			t.Fatalf("wrote %d of %d: %v", n, len(text), err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func read(path string, key []byte) (string, error) {
	r, err := Open(path, key)
	if err != nil {
		return "", err
	}
	defer r.Close()
	text, err := io.ReadAll(r)
	return string(text), err
}

func TestRecordingIsEncryptedAndCanBeReadAgain(t *testing.T) {
	key, sealed, err := newKeys(t, 1).New("s")
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{"{\"version\":2}\n", "[0.1,\"o\",\"payroll\"]\n", "", strings.Repeat("large ", 500_000), "end\n"}
	path := write(t, key, texts...)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("payroll")) || bytes.Contains(raw, []byte("version")) {
		t.Error("the text is in the file")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info.Mode(), err)
	}
	again, err := newKeys(t, 1).Open("s", sealed)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join(texts, "")
	if got, err := read(path, again); err != nil || got != want {
		t.Errorf("read %d of %d: %v", len(got), len(want), err)
	}
	r, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _ = io.CopyN(io.Discard, r, 20)
	if err := r.Rewind(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != want {
		t.Errorf("after going back: %d of %d: %v", len(got), len(want), err)
	}
}

func TestRecordingFromAnEarlierVersion(t *testing.T) {
	path := write(t, nil, "{\"version\":2}\n", "end\n")
	if raw, _ := os.ReadFile(path); string(raw) != "{\"version\":2}\nend\n" {
		t.Errorf("%q", raw)
	}
	if got, err := read(path, nil); err != nil || got != "{\"version\":2}\nend\n" {
		t.Errorf("%q %v", got, err)
	}
	if got, err := read(write(t, nil), nil); err != nil || got != "" {
		t.Errorf("an empty one: %q %v", got, err)
	}
}

func TestOnlyTheRightKeyOpensARecording(t *testing.T) {
	keys := newKeys(t, 1)
	key, sealed, _ := keys.New("s")
	other, _, _ := keys.New("t")
	path := write(t, key, "text")
	if _, err := read(path, other); !errors.Is(err, ErrChanged) {
		t.Errorf("another key: %v", err)
	}
	if _, err := read(path, nil); !errors.Is(err, ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
	if _, err := read(write(t, nil, "forged"), key); !errors.Is(err, ErrChanged) {
		t.Errorf("a file that is not encrypted, in the place of one that was: %v", err)
	}
	if _, err := keys.Open("t", sealed); err == nil {
		t.Error("the key of one session opens as that of another")
	}
	if _, err := newKeys(t, 2).Open("s", sealed); err == nil {
		t.Error("another vault key opens it")
	}
	for _, bad := range []string{"x", "eA==", sealed[:20]} {
		if _, err := keys.Open("s", bad); err == nil {
			t.Errorf("%q opens", bad)
		}
	}
	if none, err := keys.Open("s", ""); none != nil || err != nil {
		t.Errorf("%v %v", none, err)
	}
	moved, err := keys.Reseal(newKeys(t, 2), "s", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := newKeys(t, 2).Open("s", moved); err != nil || !bytes.Equal(got, key) {
		t.Errorf("after replacing the vault key: %v", err)
	}
}

// Any change to a file is noticed, except for pieces that are missing at the end. A crash looks the same.
func TestChangedRecordingIsNoticed(t *testing.T) {
	key, _, _ := newKeys(t, 1).New("s")
	const want = "first second third "
	path := write(t, key, "first ", "second ", "third ")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	try := func(raw []byte) (string, error) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return read(path, key)
	}
	for i := range good {
		changed := bytes.Clone(good)
		changed[i] ^= 1
		if got, err := try(changed); err == nil && got == want || !strings.HasPrefix(want, got) {
			t.Errorf("byte %d: %q %v", i, got, err)
		}
	}
	for n := range len(good) {
		got, err := try(good[:n])
		if n < len(magic) {
			if !errors.Is(err, ErrChanged) {
				t.Errorf("only %d bytes: %q %v", n, got, err)
			}
		} else if err != nil || !strings.HasPrefix(want, got) {
			t.Errorf("only %d bytes: %q %v", n, got, err)
		}
	}
	one := 4 + len("first ") + 16
	swapped := append(append(bytes.Clone(good[:len(magic)]), good[len(magic)+one:]...), good[len(magic):len(magic)+one]...)
	if got, err := try(swapped); !errors.Is(err, ErrChanged) || got != "" {
		t.Errorf("pieces in another order: %q %v", got, err)
	}
	if got, err := try(append(bytes.Clone(good), good[len(magic):]...)); !errors.Is(err, ErrChanged) || got != want {
		t.Errorf("pieces twice: %q %v", got, err)
	}
}

func TestRecordingMustBeAnOrdinaryFile(t *testing.T) {
	path := write(t, nil, "text")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link, nil); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a link: %v", err)
	}
	if _, err := Open(t.TempDir(), nil); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a folder: %v", err)
	}
	if _, err := Open(path+"x", nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("nothing there: %v", err)
	}
	if _, err := Create(path, nil); !errors.Is(err, os.ErrExist) {
		t.Errorf("it replaces a file: %v", err)
	}
	if _, err := Create(link, nil); !errors.Is(err, os.ErrExist) {
		t.Errorf("it follows a link: %v", err)
	}
}

// Someone looks at a recording while the session still goes on.
func TestRecordingCanBeReadWhileItIsWritten(t *testing.T) {
	key, _, _ := newKeys(t, 1).New("s")
	path := filepath.Join(t.TempDir(), "s.cast")
	w, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	random, want := rand.New(rand.NewPCG(1, 1)), ""
	for range 300 {
		text := strings.Repeat("x", 1+random.IntN(90)) + "\n"
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		want += text
		if got, err := read(path, key); err != nil || got != want {
			t.Fatalf("%d of %d: %v", len(got), len(want), err)
		}
	}
}

func FuzzOpen(f *testing.F) {
	key := bytes.Repeat([]byte{7}, 32)
	good, _ := os.ReadFile(write(f, key, "first ", "second "))
	f.Add(good)
	f.Add([]byte(magic))
	f.Add([]byte(magic + "\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		path := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := read(path, key); err == nil && !strings.HasPrefix("first second ", got) {
			t.Errorf("%q", got)
		}
	})
}
