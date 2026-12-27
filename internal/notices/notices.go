// Package notices has the licences of the software and fonts that are built into Sliprail. They must go wherever the
// program goes, so they are inside it.
package notices

import _ "embed"

// Text lists each project and its version, followed by the licences. Make it again with "make notices".
//
//go:embed THIRD_PARTY_NOTICES.txt
var Text string
