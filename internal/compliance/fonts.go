package compliance

import (
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"strings"
	"sync"
)

// The report must look the same on any computer, also without a network, so it carries its fonts. IBM Plex is
// under the SIL Open Font License, which is in fonts/OFL.txt.
//
//go:embed fonts/*.woff2
var fontFiles embed.FS

var fontFaces = sync.OnceValue(func() template.CSS {
	var css strings.Builder
	for _, face := range []struct {
		family, file string
		weight       int
	}{
		{"IBM Plex Sans", "sans-400", 400},
		{"IBM Plex Sans", "sans-500", 500},
		{"IBM Plex Sans", "sans-600", 600},
		{"IBM Plex Mono", "mono-400", 400},
	} {
		data, err := fontFiles.ReadFile("fonts/" + face.file + ".woff2")
		if err != nil {
			continue // the report falls back to the fonts of the computer
		}
		fmt.Fprintf(&css, "@font-face{font-family:%q;font-weight:%d;src:url(data:font/woff2;base64,%s) format(\"woff2\")}\n",
			face.family, face.weight, base64.StdEncoding.EncodeToString(data))
	}
	return template.CSS(css.String()) //nolint:gosec // built only from files inside the binary
})
