package pam

import "testing"

func TestFileTransferIsOffUnlessAnAdminTurnsItOn(t *testing.T) {
	for raw, want := range map[string]struct{ down, up bool }{
		"": {}, "off": {}, "nonsense": {}, "download": {down: true}, "Upload ": {up: true}, "both": {true, true},
	} {
		got := Target{Protocol: ProtocolSSH, Metadata: map[string]string{MetadataFileTransfer: raw}}.FileTransfer()
		if got.AllowsDownload() != want.down || got.AllowsUpload() != want.up || got.Allowed() != (want.down || want.up) {
			t.Errorf("%q gave %q, want %+v", raw, got, want)
		}
	}
	if (Target{Protocol: ProtocolRDP, Metadata: map[string]string{MetadataFileTransfer: "both"}}).FileTransfer().Allowed() {
		t.Error("file transfer over native SSH should not apply to an RDP target")
	}
	if _, err := normaliseTargetMetadata(map[string]string{MetadataFileTransfer: "everything"}); err == nil {
		t.Error("an unknown setting should be refused when the target is saved")
	}
	if m, err := normaliseTargetMetadata(map[string]string{MetadataFileTransfer: "Both"}); err != nil || m[MetadataFileTransfer] != "both" {
		t.Errorf("expected a tidy value, got %v, %v", m, err)
	}
}
