package audit

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/jusso-dev/sliprail/internal/store"
)

// Checkpoint is a self-contained cryptographic anchor receipt suitable for archiving in external
// immutable (WORM) storage so full-database rewrites or log rollbacks are provably detectable.
type Checkpoint struct {
	SchemaVersion      int    `json:"schema_version"`
	Organisation       string `json:"organisation"`
	DataResidency      string `json:"data_residency"`
	GeneratedAt        string `json:"generated_at"`
	FirstSeq           int64  `json:"first_seq"`
	LastSeq            int64  `json:"last_seq"`
	TotalEvents        int64  `json:"total_events"`
	LastEventID        string `json:"last_event_id,omitempty"`
	LastEventTimestamp string `json:"last_event_timestamp,omitempty"`
	HeadHash           string `json:"head_hash"`
	HMACAnchored       bool   `json:"hmac_anchored"`
	CheckpointSHA256   string `json:"checkpoint_sha256"`
	CheckpointHMAC     string `json:"checkpoint_hmac,omitempty"`
}

// CheckpointVerificationResult summarises verification of an external WORM checkpoint against a ledger.
type CheckpointVerificationResult struct {
	Valid             bool               `json:"valid"`
	CheckpointSeq     int64              `json:"checkpoint_seq"`
	CheckpointHead    string             `json:"checkpoint_head"`
	LedgerLastSeq     int64              `json:"ledger_last_seq"`
	LedgerHeadHash    string             `json:"ledger_head_hash"`
	ReceiptVerified   bool               `json:"receipt_verified"`
	LedgerChainValid  bool               `json:"ledger_chain_valid"`
	AnchorMatched     bool               `json:"anchor_matched"`
	HMACChecked       bool               `json:"hmac_checked"`
	Error             string             `json:"error,omitempty"`
	VerifiedAt        string             `json:"verified_at"`
	ChainVerification VerificationResult `json:"chain_verification"`
}

type canonicalCheckpoint struct {
	SchemaVersion      int    `json:"schema_version"`
	Organisation       string `json:"organisation"`
	DataResidency      string `json:"data_residency"`
	GeneratedAt        string `json:"generated_at"`
	FirstSeq           int64  `json:"first_seq"`
	LastSeq            int64  `json:"last_seq"`
	TotalEvents        int64  `json:"total_events"`
	LastEventID        string `json:"last_event_id"`
	LastEventTimestamp string `json:"last_event_timestamp"`
	HeadHash           string `json:"head_hash"`
	HMACAnchored       bool   `json:"hmac_anchored"`
}

func computeCheckpointSHA256(cp Checkpoint) (string, error) {
	raw, err := json.Marshal(canonicalCheckpoint{
		SchemaVersion:      cp.SchemaVersion,
		Organisation:       cp.Organisation,
		DataResidency:      cp.DataResidency,
		GeneratedAt:        cp.GeneratedAt,
		FirstSeq:           cp.FirstSeq,
		LastSeq:            cp.LastSeq,
		TotalEvents:        cp.TotalEvents,
		LastEventID:        cp.LastEventID,
		LastEventTimestamp: cp.LastEventTimestamp,
		HeadHash:           cp.HeadHash,
		HMACAnchored:       cp.HMACAnchored,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// GenerateCheckpoint verifies the live audit chain and returns a signed anchor receipt for external WORM archival
// in a single atomic streaming pass.
func (l *Logger) GenerateCheckpoint(ctx context.Context, organisation, dataResidency string) (Checkpoint, error) {
	chain, lastEventID, lastEventTS, err := l.verifyChainWithHead(ctx)
	if err != nil {
		return Checkpoint{}, err
	}
	if !chain.Valid {
		return Checkpoint{}, fmt.Errorf("cannot mint checkpoint: audit chain invalid at seq %d: %s", chain.BrokenAtSeq, chain.Error)
	}

	return l.sealCheckpoint(organisation, dataResidency, chain, lastEventID, lastEventTS)
}

// sealCheckpoint makes the receipt for a chain that has been verified.
func (l *Logger) sealCheckpoint(organisation, dataResidency string, chain VerificationResult, lastEventID, lastEventTS string) (Checkpoint, error) {
	cp := Checkpoint{
		SchemaVersion:      1,
		Organisation:       organisation,
		DataResidency:      dataResidency,
		GeneratedAt:        store.FormatTime(store.NowUTC()),
		FirstSeq:           chain.FirstSeq,
		LastSeq:            chain.LastSeq,
		TotalEvents:        chain.TotalEvents,
		LastEventID:        lastEventID,
		LastEventTimestamp: lastEventTS,
		HeadHash:           chain.HeadHash,
		HMACAnchored:       len(l.hmacKey) > 0,
	}
	digest, err := computeCheckpointSHA256(cp)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("hash checkpoint: %w", err)
	}
	cp.CheckpointSHA256 = digest
	if len(l.hmacKey) > 0 {
		cp.CheckpointHMAC = ComputeHMAC(digest, l.hmacKey)
	}
	return cp, nil
}

// VerifyCheckpointReceipt validates the internal digest and optional HMAC signature of a Checkpoint JSON receipt.
func VerifyCheckpointReceipt(cp Checkpoint, hmacKey []byte) error {
	if cp.SchemaVersion != 1 {
		return fmt.Errorf("unsupported checkpoint schema_version %d", cp.SchemaVersion)
	}
	if strings.TrimSpace(cp.HeadHash) == "" || strings.TrimSpace(cp.CheckpointSHA256) == "" {
		return errors.New("checkpoint missing head_hash or checkpoint_sha256")
	}
	computed, err := computeCheckpointSHA256(cp)
	if err != nil {
		return fmt.Errorf("hash checkpoint receipt: %w", err)
	}
	if !hmac.Equal([]byte(computed), []byte(cp.CheckpointSHA256)) {
		return fmt.Errorf("checkpoint receipt tampered: computed sha256 %s != stored %s", computed, cp.CheckpointSHA256)
	}
	if len(hmacKey) > 0 {
		if cp.CheckpointHMAC == "" {
			return errors.New("checkpoint receipt missing checkpoint_hmac while HMAC key was supplied")
		}
		expected := ComputeHMAC(cp.CheckpointSHA256, hmacKey)
		if !hmac.Equal([]byte(expected), []byte(cp.CheckpointHMAC)) {
			return errors.New("checkpoint receipt HMAC signature verification failed")
		}
	} else if cp.HMACAnchored && cp.CheckpointHMAC == "" {
		return errors.New("checkpoint claims hmac_anchored=true but checkpoint_hmac is empty")
	}
	return nil
}

type checkpointVerifier struct {
	cp          Checkpoint
	chain       *chainVerifier
	res         CheckpointVerificationResult
	anchorFound bool
	anchorHash  string
	anchorID    string
	anchorTS    string
}

func newCheckpointVerifier(cp Checkpoint, hmacKey []byte) (*checkpointVerifier, bool) {
	res := CheckpointVerificationResult{
		CheckpointSeq:  cp.LastSeq,
		CheckpointHead: cp.HeadHash,
		HMACChecked:    len(hmacKey) > 0,
		VerifiedAt:     store.FormatTime(store.NowUTC()),
	}
	if err := VerifyCheckpointReceipt(cp, hmacKey); err != nil {
		res.Error = err.Error()
		return &checkpointVerifier{cp: cp, res: res}, false
	}
	res.ReceiptVerified = true
	return &checkpointVerifier{
		cp:    cp,
		chain: newChainVerifier(hmacKey),
		res:   res,
	}, true
}

func (v *checkpointVerifier) step(ev Event) bool {
	if !v.chain.step(ev) {
		return false
	}
	if v.cp.LastSeq > 0 && ev.Seq == v.cp.LastSeq {
		v.anchorFound = true
		v.anchorHash = ev.EventHash
		v.anchorID = ev.EventID
		v.anchorTS = ev.Timestamp
	}
	return true
}

func (v *checkpointVerifier) finish() CheckpointVerificationResult {
	res := v.res
	if v.chain == nil {
		return res
	}
	chain := v.chain.result()
	res.ChainVerification = chain
	res.LedgerLastSeq = chain.LastSeq
	res.LedgerHeadHash = chain.HeadHash
	res.LedgerChainValid = chain.Valid
	if !chain.Valid {
		res.Error = fmt.Sprintf("audit ledger hash chain invalid at seq %d: %s", chain.BrokenAtSeq, chain.Error)
		return res
	}

	cp := v.cp
	if cp.LastSeq < 0 {
		res.Error = fmt.Sprintf("inconsistent checkpoint metadata: negative last_seq=%d", cp.LastSeq)
		return res
	}
	if cp.LastSeq == 0 {
		if cp.FirstSeq != 0 || cp.TotalEvents != 0 {
			res.Error = fmt.Sprintf("inconsistent empty checkpoint: last_seq=0 but first_seq=%d total_events=%d", cp.FirstSeq, cp.TotalEvents)
			return res
		}
		if !hmac.Equal([]byte(cp.HeadHash), []byte(GenesisPrevHash)) {
			res.Error = fmt.Sprintf("empty checkpoint head_hash %q != genesis hash", cp.HeadHash)
			return res
		}
		res.AnchorMatched = true
		res.Valid = true
		return res
	}

	if cp.FirstSeq != 1 {
		res.Error = fmt.Sprintf("inconsistent checkpoint metadata: expected first_seq=1 for non-empty ledger, got %d", cp.FirstSeq)
		return res
	}
	if cp.TotalEvents != cp.LastSeq {
		res.Error = fmt.Sprintf("inconsistent checkpoint metadata: last_seq=%d != total_events=%d", cp.LastSeq, cp.TotalEvents)
		return res
	}
	if chain.LastSeq < cp.LastSeq {
		res.Error = fmt.Sprintf("audit ledger truncated or rolled back: ledger ends at seq %d < checkpoint seq %d", chain.LastSeq, cp.LastSeq)
		return res
	}
	if !v.anchorFound {
		res.Error = fmt.Sprintf("anchored checkpoint seq %d not present in audit ledger", cp.LastSeq)
		return res
	}
	if !hmac.Equal([]byte(v.anchorHash), []byte(cp.HeadHash)) {
		res.Error = fmt.Sprintf("history rewrite detected at seq %d: ledger hash %s != anchored checkpoint hash %s", cp.LastSeq, v.anchorHash, cp.HeadHash)
		return res
	}
	if cp.LastEventID != "" && v.anchorID != cp.LastEventID {
		res.Error = fmt.Sprintf("event_id mismatch at seq %d: ledger %s != checkpoint %s", cp.LastSeq, v.anchorID, cp.LastEventID)
		return res
	}
	if cp.LastEventTimestamp != "" && v.anchorTS != cp.LastEventTimestamp {
		res.Error = fmt.Sprintf("event timestamp mismatch at seq %d: ledger %s != checkpoint %s", cp.LastSeq, v.anchorTS, cp.LastEventTimestamp)
		return res
	}
	res.AnchorMatched = true
	res.Valid = true
	return res
}

// VerifyCheckpointAgainstEvents confirms the receipt, verifies the entire audit chain, and proves
// the ledger contains the exact anchored head_hash and event_id at checkpoint.LastSeq.
func VerifyCheckpointAgainstEvents(cp Checkpoint, events []Event, hmacKey []byte) CheckpointVerificationResult {
	v, ok := newCheckpointVerifier(cp, hmacKey)
	if !ok {
		return v.finish()
	}
	for _, ev := range events {
		if !v.step(ev) {
			break
		}
	}
	return v.finish()
}

// VerifyCheckpointAgainstDB streams all audit events from SQLite in O(1) memory and validates cp against them.
func (l *Logger) VerifyCheckpointAgainstDB(ctx context.Context, cp Checkpoint) (CheckpointVerificationResult, error) {
	v, ok := newCheckpointVerifier(cp, l.hmacKey)
	if !ok {
		return v.finish(), nil
	}

	err := l.eachEvent(ctx, math.MinInt64, math.MaxInt64, func(ev Event) error {
		if !v.step(ev) {
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return CheckpointVerificationResult{}, fmt.Errorf("query audit ledger: %w", err)
	}
	return v.finish(), nil
}

// VerifyCheckpointAgainstJSONL streams an exported SliprailAudit_CL JSONL stream in O(1) memory and validates cp against it.
func VerifyCheckpointAgainstJSONL(cp Checkpoint, r io.Reader, hmacKey []byte) (CheckpointVerificationResult, error) {
	return VerifyCheckpointAgainstJSONLEach(cp, r, hmacKey, nil)
}

// VerifyCheckpointAgainstJSONLEach also calls each for every event that is part of the chain, in its order.
func VerifyCheckpointAgainstJSONLEach(cp Checkpoint, r io.Reader, hmacKey []byte, each func(Event)) (CheckpointVerificationResult, error) {
	v, ok := newCheckpointVerifier(cp, hmacKey)
	if !ok {
		return v.finish(), nil
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row SentinelRecord
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return CheckpointVerificationResult{}, fmt.Errorf("parse JSONL audit row: %w", err)
		}
		ev, err := row.ToEvent()
		if err != nil {
			return CheckpointVerificationResult{}, fmt.Errorf("normalise JSONL audit row seq %d: %w", row.Sequence, err)
		}
		if !v.step(ev) {
			return v.finish(), nil
		}
		if each != nil {
			each(ev)
		}
	}
	if err := sc.Err(); err != nil {
		return CheckpointVerificationResult{}, err
	}
	return v.finish(), nil
}
