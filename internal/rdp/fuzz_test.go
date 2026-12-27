package rdp

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzReadGuacInstruction(f *testing.F) {
	f.Add([]byte("6.select,3.rdp;"))
	f.Add([]byte("4.size,4.1280,3.800;"))
	f.Add([]byte("3.key,5.65505,1.1;"))
	f.Add([]byte("0.;"))
	f.Add([]byte("999999999999.boom;"))
	f.Add([]byte("-5.neg;"))
	f.Add([]byte("4.café;"))
	f.Add([]byte("3.foo,2.ba;"))
	f.Add([]byte("5.hello\x00\r\n;"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		elems, err := ReadGuacInstruction(bufio.NewReader(bytes.NewReader(data)))
		if err == nil {
			if len(elems) > maxGuacElements {
				t.Fatalf("ReadGuacInstruction returned %d elements (> %d)", len(elems), maxGuacElements)
			}
			allValidUTF8 := true
			for _, el := range elems {
				if !utf8.ValidString(el) {
					allValidUTF8 = false
					break
				}
			}
			if allValidUTF8 {
				encoded := EncodeGuacInstruction(elems...)
				roundTrip, rtErr := ReadGuacInstruction(bufio.NewReader(strings.NewReader(encoded)))
				if rtErr != nil {
					t.Fatalf("round-trip ReadGuacInstruction failed: %v (encoded=%q)", rtErr, encoded)
				}
				if len(roundTrip) != len(elems) {
					t.Fatalf("round-trip element count mismatch: got %d want %d", len(roundTrip), len(elems))
				}
				for i := range elems {
					if roundTrip[i] != elems[i] {
						t.Fatalf("round-trip element[%d] mismatch: got %q want %q", i, roundTrip[i], elems[i])
					}
				}
			}
		}

		cleaned := sanitiseRDPField(string(data))
		for i := 0; i < len(cleaned); i++ {
			b := cleaned[i]
			if b < 0x20 || b == 0x7f {
				t.Fatalf("sanitiseRDPField leaked control byte 0x%02x in %q", b, cleaned)
			}
		}
	})
}
