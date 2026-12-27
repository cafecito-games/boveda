// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
)

type memoryBlobStore struct {
	mu           sync.Mutex
	objects      map[string][]byte
	contentTypes map[string]string
	putErr       error
	listCalls    []string
	getCalls     int
}

func newMemoryBlobStore() *memoryBlobStore {
	return &memoryBlobStore{
		objects:      make(map[string][]byte),
		contentTypes: make(map[string]string),
	}
}

func (s *memoryBlobStore) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	data, ok := s.objects[key]
	if !ok {
		return nil, model.ErrNotFound
	}
	return append([]byte(nil), data...), nil
}

func (s *memoryBlobStore) Put(_ context.Context, key string, data []byte, contentType string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putErr != nil {
		return s.putErr
	}
	s.objects[key] = append([]byte(nil), data...)
	s.contentTypes[key] = contentType
	return nil
}

func (s *memoryBlobStore) ListKeys(_ context.Context, prefix string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listCalls = append(s.listCalls, prefix)
	keys := make([]string, 0)
	for key := range s.objects {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func (s *memoryBlobStore) getCallCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getCalls
}

func (s *memoryBlobStore) listPrefixes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.listCalls...)
}

func (s *memoryBlobStore) resetCallCounters() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls = 0
	s.listCalls = nil
}

func (s *memoryBlobStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.objects)
}

func (s *memoryBlobStore) setPutError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putErr = err
}

func TestSanitizeDetail(t *testing.T) {
	t.Parallel()

	raw := "auth failed for Bearer eyJhbGciOiJFZERTQSJ9.payload.sig with token bvd_tok_abc123.def456 and secret bvd_sec_super_secret_99"
	sanitized := SanitizeDetail(raw)

	for _, forbidden := range []string{"eyJhbGciOiJFZERTQSJ9", "bvd_tok_abc123", "bvd_sec_super_secret_99"} {
		assert.NotContains(t, sanitized, forbidden)
	}
	assert.Contains(t, sanitized, "Bearer [REDACTED]")
	assert.Contains(t, sanitized, "auth failed for")

	caseInsensitive := SanitizeDetail("header=bearer bvd_tok_xyz.123")
	assert.NotContains(t, caseInsensitive, "bvd_tok_")
	assert.NotContains(t, caseInsensitive, "xyz")

	// Verify UTF-8 safe truncation on multi-byte characters.
	longText := strings.Repeat("café", 400)
	truncated := SanitizeDetail(longText)
	assert.LessOrEqual(t, len(truncated), maxDetailLength)
	assert.True(t, strings.HasSuffix(truncated, "..."), "expected ellipsis suffix, got %q", truncated)
	assert.True(t, utf8.ValidString(truncated))
}

func TestRecordAndRingBufferEviction(t *testing.T) {
	t.Parallel()

	logger := NewLogger(nil, 3, time.Minute, 10)
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	for index := range 5 {
		logger.Record(model.AuditEvent{
			Timestamp: baseTime.Add(time.Duration(index) * time.Second),
			Action:    "secret.read",
			Outcome:   "allow",
			Detail:    fmt.Sprintf("item %d bvd_tok_secret_%d", index, index),
		})
	}

	buffered, lastFlush := logger.Stats()
	assert.Equal(t, 3, buffered)
	assert.Nil(t, lastFlush)

	events, err := logger.Query(context.Background(), model.AuditFilter{})
	require.NoError(t, err)
	require.Len(t, events, 3)
	// Newest-first: index 4, 3, 2.
	for position, expectedIndex := range []int{4, 3, 2} {
		expectedTime := baseTime.Add(time.Duration(expectedIndex) * time.Second)
		assert.True(t, events[position].Timestamp.Equal(expectedTime), "position %d: expected timestamp %v, got %v", position, expectedTime, events[position].Timestamp)
		assert.NotEmpty(t, events[position].ID)
		assert.NotContains(t, events[position].Detail, "bvd_tok_")
	}
}

func TestFlushArchiveAndQueryMergeDeduplication(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 2, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))

	dayOne := time.Date(2026, 5, 10, 23, 59, 0, 0, time.UTC)
	dayTwo := time.Date(2026, 5, 11, 0, 1, 0, 0, time.UTC)

	logger.Record(model.AuditEvent{
		ID:        "evt-1",
		Timestamp: dayOne,
		ActorID:   "id-ci",
		ActorName: "uzir-ci",
		Project:   "uzirctl",
		Action:    "secret.read",
		Outcome:   "allow",
	})
	logger.Record(model.AuditEvent{
		ID:        "evt-2",
		Timestamp: dayTwo,
		ActorID:   "id-admin",
		ActorName: "operator",
		Project:   "control",
		Action:    "secret.write",
		Outcome:   "allow",
	})
	logger.Record(model.AuditEvent{
		ID:        "evt-3",
		Timestamp: dayTwo.Add(time.Minute),
		ActorID:   "id-ci",
		ActorName: "uzir-ci",
		Project:   "uzirctl",
		Action:    "auth.login",
		Outcome:   "deny",
	})

	buffered, lastFlush := logger.Stats()
	assert.Equal(t, 3, buffered)
	assert.Nil(t, lastFlush)

	require.NoError(t, logger.Flush(context.Background()))

	buffered, lastFlush = logger.Stats()
	assert.Equal(t, 0, buffered)
	assert.NotNil(t, lastFlush)

	// Two UTC days -> two sealed archives matching audit/YYYY/MM/DD/<compact>-<hex>.jsonl.zst.enc.
	keys, err := store.ListKeys(context.Background(), "audit/")
	require.NoError(t, err)
	require.Len(t, keys, 2)
	keyPattern := regexp.MustCompile(`^audit/\d{4}/\d{2}/\d{2}/\d{8}T\d{6}Z-[0-9a-f]{12}\.jsonl\.zst\.enc$`)
	for _, key := range keys {
		assert.Regexp(t, keyPattern, key)
		assert.Equal(t, sealedAuditContentType, store.contentTypes[key])
	}

	// Ring only holds evt-2 & evt-3 (ringSize=2), while store holds evt-1, evt-2, evt-3.
	// Query must merge ring + archive and deduplicate evt-2 & evt-3.
	events, err := logger.Query(context.Background(), model.AuditFilter{})
	require.NoError(t, err)
	require.Len(t, events, 3)
	wantOrder := []string{"evt-3", "evt-2", "evt-1"}
	for index, wantID := range wantOrder {
		assert.Equal(t, wantID, events[index].ID)
	}

	// Simulate server restart: fresh logger with empty ring reading solely from archived batches.
	restartedLogger := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))
	archivedEvents, err := restartedLogger.Query(context.Background(), model.AuditFilter{
		Since: dayOne.Add(-time.Hour),
		Until: dayTwo.Add(2 * time.Minute),
	})
	require.NoError(t, err)
	assert.Len(t, archivedEvents, 3)
}

func TestQueryFiltersSortingAndLimits(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 2000, time.Hour, 5000, WithArchiveSealer(newTestArchiveSealer(t)))

	baseTime := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	logger.Record(model.AuditEvent{
		ID:        "a",
		Timestamp: baseTime,
		ActorID:   "id-1",
		ActorName: "alice",
		Project:   "uzirctl",
		Action:    "secret.read",
		Outcome:   "allow",
	})
	logger.Record(model.AuditEvent{
		ID:        "b",
		Timestamp: baseTime.Add(time.Minute),
		ActorID:   "id-2",
		ActorName: "bob",
		Project:   "control",
		Action:    "secret.write",
		Outcome:   "deny",
	})
	logger.Record(model.AuditEvent{
		ID:        "c",
		Timestamp: baseTime.Add(2 * time.Minute),
		ActorID:   "id-1",
		ActorName: "alice",
		Project:   "uzirctl",
		Action:    "secret.delete",
		Outcome:   "allow",
	})
	require.NoError(t, logger.Flush(context.Background()))

	// Filter by ActorName, Project, Outcome.
	byActorName, err := logger.Query(context.Background(), model.AuditFilter{
		Actor:   "alice",
		Project: "uzirctl",
		Outcome: "allow",
	})
	require.NoError(t, err)
	require.Len(t, byActorName, 2)
	assert.Equal(t, "c", byActorName[0].ID)
	assert.Equal(t, "a", byActorName[1].ID)

	// Filter by ActorID and Action.
	byActorID, err := logger.Query(context.Background(), model.AuditFilter{
		Actor:  "id-2",
		Action: "secret.write",
	})
	require.NoError(t, err)
	require.Len(t, byActorID, 1)
	assert.Equal(t, "b", byActorID[0].ID)

	// Filter by Since and Until bounds.
	windowed, err := logger.Query(context.Background(), model.AuditFilter{
		Since: baseTime.Add(30 * time.Second),
		Until: baseTime.Add(90 * time.Second),
	})
	require.NoError(t, err)
	require.Len(t, windowed, 1)
	assert.Equal(t, "b", windowed[0].ID)

	// Default limit (100) and max limit (1000).
	bulkLogger := NewLogger(nil, 1200, time.Hour, 5000)
	for index := range 1050 {
		bulkLogger.Record(model.AuditEvent{
			ID:        fmt.Sprintf("bulk-%04d", index),
			Timestamp: baseTime.Add(time.Duration(index) * time.Second),
			Action:    "secret.list",
			Outcome:   "allow",
		})
	}

	defaultLimited, err := bulkLogger.Query(context.Background(), model.AuditFilter{})
	require.NoError(t, err)
	assert.Len(t, defaultLimited, 100)

	maxLimited, err := bulkLogger.Query(context.Background(), model.AuditFilter{Limit: 5000})
	require.NoError(t, err)
	assert.Len(t, maxLimited, 1000)

	customLimited, err := bulkLogger.Query(context.Background(), model.AuditFilter{Limit: 7})
	require.NoError(t, err)
	assert.Len(t, customLimited, 7)
}

func TestBackgroundStartBatchThresholdAndClose(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 100, 10*time.Second, 3, WithArchiveSealer(newTestArchiveSealer(t)))

	logger.Start(t.Context())

	for index := range 3 {
		logger.Record(model.AuditEvent{
			ID:      fmt.Sprintf("batch-%d", index),
			Action:  "secret.read",
			Outcome: "allow",
		})
	}

	require.Eventually(t, func() bool {
		return store.count() > 0
	}, 2*time.Second, 10*time.Millisecond, "expected async batch flush to write archive when threshold was reached")

	// Record one more event below threshold and ensure Close flushes it cleanly.
	logger.Record(model.AuditEvent{
		ID:      "shutdown-event",
		Action:  "server.shutdown",
		Outcome: "allow",
	})

	require.NoError(t, logger.Close(context.Background()))
	// Repeated Close should be idempotent.
	require.NoError(t, logger.Close(context.Background()))

	reloaded := NewLogger(store, 10, time.Hour, 10, WithArchiveSealer(newTestArchiveSealer(t)))
	events, err := reloaded.Query(context.Background(), model.AuditFilter{})
	require.NoError(t, err)
	assert.Len(t, events, 4)
}

func TestFlushFailureRequeuesPendingEvents(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	store.setPutError(errors.New("transient s3 outage"))

	logger := NewLogger(store, 50, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))
	logger.Record(model.AuditEvent{ID: "retry-1", Action: "secret.write", Outcome: "allow"})
	logger.Record(model.AuditEvent{ID: "retry-2", Action: "secret.write", Outcome: "allow"})

	require.Error(t, logger.Flush(context.Background()))

	buffered, lastFlush := logger.Stats()
	assert.Equal(t, 2, buffered)
	assert.Nil(t, lastFlush)

	store.setPutError(nil)
	require.NoError(t, logger.Flush(context.Background()))

	buffered, lastFlush = logger.Stats()
	assert.Equal(t, 0, buffered)
	assert.NotNil(t, lastFlush)
}

func TestConcurrentRecordFlushQuery(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 64, 15*time.Millisecond, 10, WithArchiveSealer(newTestArchiveSealer(t)))

	logger.Start(t.Context())

	var workers sync.WaitGroup
	for worker := range 4 {
		workers.Add(1)
		go func(workerID int) {
			defer workers.Done()
			for item := range 25 {
				logger.Record(model.AuditEvent{
					ActorID: fmt.Sprintf("worker-%d", workerID),
					Project: "uzirctl",
					Action:  "secret.read",
					Outcome: "allow",
					Detail:  fmt.Sprintf("item %d bvd_tok_leak_%d", item, workerID),
				})
				if item%5 == 0 {
					_, _ = logger.Query(context.Background(), model.AuditFilter{Limit: 20})
					_, _ = logger.Stats()
				}
			}
		}(worker)
	}
	workers.Wait()

	require.NoError(t, logger.Close(context.Background()))

	reloaded := NewLogger(store, 10, time.Hour, 10, WithArchiveSealer(newTestArchiveSealer(t)))
	events, err := reloaded.Query(context.Background(), model.AuditFilter{Limit: 200})
	require.NoError(t, err)
	assert.Len(t, events, 100)
}

func TestHooksReportFlushSuccessAndFailure(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 16, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))

	var (
		mu              sync.Mutex
		flushedEvents   int
		flushedBytes    int
		flushErrors     int
		recordedErrText string
	)
	logger.SetHooks(Hooks{
		OnFlush: func(_ context.Context, eventCount int, compressedBytes int, _ time.Duration, err error) {
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				flushErrors++
				recordedErrText = err.Error()
				return
			}
			flushedEvents += eventCount
			flushedBytes += compressedBytes
		},
	})

	logger.Record(model.AuditEvent{ID: "h1", Action: "secret.read", Outcome: "allowed"})
	logger.Record(model.AuditEvent{ID: "h2", Action: "secret.write", Outcome: "allowed"})
	assert.Equal(t, 2, logger.RingCount())

	require.NoError(t, logger.Flush(context.Background()))
	mu.Lock()
	assert.Equal(t, 2, flushedEvents)
	assert.Positive(t, flushedBytes)
	assert.Zero(t, flushErrors)
	mu.Unlock()

	store.mu.Lock()
	store.putErr = errors.New("s3 timeout")
	store.mu.Unlock()

	logger.Record(model.AuditEvent{ID: "h3", Action: "secret.delete", Outcome: "allowed"})
	require.ErrorContains(t, logger.Flush(context.Background()), "s3 timeout")

	mu.Lock()
	assert.Equal(t, 1, flushErrors)
	assert.Contains(t, recordedErrText, "s3 timeout")
	mu.Unlock()
}

func TestDecodeBatchRefusesOversizedArchive(t *testing.T) {
	t.Parallel()

	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	require.NoError(t, err)
	defer func() { _ = encoder.Close() }()

	// A small compressed input that expands just past the decompression ceiling must
	// be refused rather than buffered.
	bomb := encoder.EncodeAll(make([]byte, maxArchiveDecompressedBytes+1), nil)
	require.Less(t, len(bomb), 1<<20, "the test input should be small relative to what it expands to")

	_, err = decodeBatch(bomb)
	require.ErrorIs(t, err, zstd.ErrDecoderSizeExceeded)

	// An archive within the ceiling still round-trips.
	events := []model.AuditEvent{{
		ID:        "evt-bounded",
		Timestamp: time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC),
		Action:    "secret.read",
		Outcome:   "allow",
	}}
	compressed, err := encodeBatch(events)
	require.NoError(t, err)
	decoded, err := decodeBatch(compressed)
	require.NoError(t, err)
	require.Len(t, decoded, 1)
	assert.Equal(t, "evt-bounded", decoded[0].ID)
}

// testArchiveSealer mirrors the production sealer: XChaCha20-Poly1305 under a single
// archive key with the object key bound as additional authenticated data.
type testArchiveSealer struct {
	key []byte
	// sealedFrom is the cutover reported to the logger; the zero value reports that
	// no cutover is known, which is how a vault that has never sealed behaves.
	sealedFrom time.Time
}

func (s *testArchiveSealer) SealedArchivesFrom() (time.Time, bool) {
	if s.sealedFrom.IsZero() {
		return time.Time{}, false
	}
	return s.sealedFrom, true
}

// newTestArchiveSealer returns a sealer with a fixed key, so a logger standing in for a
// restarted process reads archives written by an earlier one.
func newTestArchiveSealer(t *testing.T) *testArchiveSealer {
	t.Helper()
	return &testArchiveSealer{key: bytes.Repeat([]byte{0x2b}, 32)}
}

func (s *testArchiveSealer) SealArchive(objectKey string, plaintext []byte) ([]byte, error) {
	return crypto.Seal(s.key, "test-audit-dek", []byte("audit-archive:test|"+objectKey), plaintext)
}

func (s *testArchiveSealer) OpenArchive(objectKey string, blob []byte) ([]byte, error) {
	plaintext, _, err := crypto.Open(s.key, []byte("audit-archive:test|"+objectKey), blob)
	return plaintext, err
}

func TestArchivesAreEncryptedAndAuthenticated(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	sealer := newTestArchiveSealer(t)
	logger := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(sealer))

	event := model.AuditEvent{
		ID:        "evt-sensitive",
		Timestamp: time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC),
		ActorID:   "id-operator",
		ActorName: "operator@example.com",
		Project:   "control",
		Path:      "/db/primary",
		Action:    "secret.read",
		SourceIP:  "198.51.100.42",
		Outcome:   "allow",
	}
	logger.Record(event)
	require.NoError(t, logger.Flush(context.Background()))

	keys, err := store.ListKeys(context.Background(), "audit/")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	objectKey := keys[0]

	stored, err := store.Get(context.Background(), objectKey)
	require.NoError(t, err)

	// The stored bytes must not expose event metadata, and must not be readable as a
	// zstd stream without the key.
	for _, sensitive := range []string{
		"evt-sensitive", "id-operator", "operator@example.com",
		"control", "/db/primary", "secret.read", "198.51.100.42", "allow",
	} {
		assert.NotContains(t, string(stored), sensitive, "ciphertext leaks %q", sensitive)
	}
	_, err = decodeBatch(stored)
	require.Error(t, err, "a sealed archive must not parse as plaintext zstd")

	// A reader with the key gets the events back.
	events, err := logger.Query(context.Background(), model.AuditFilter{})
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "evt-sensitive", events[0].ID)

	t.Run("byte-level mutation fails authentication", func(t *testing.T) {
		for _, offset := range []int{0, len(stored) / 2, len(stored) - 1} {
			mutated := bytes.Clone(stored)
			mutated[offset] ^= 0xff
			_, err := sealer.OpenArchive(objectKey, mutated)
			require.Error(t, err, "mutation at offset %d must fail authentication", offset)
		}
	})

	t.Run("object key substitution fails authentication", func(t *testing.T) {
		// Re-filing the same archive under another name or another date prefix must
		// not authenticate, so history cannot be silently reordered or backdated.
		for _, substituteKey := range []string{
			"audit/2026/05/10/20260510T120000Z-ffffffffffff.jsonl.zst.enc",
			"audit/2020/01/01/20200101T000000Z-ffffffffffff.jsonl.zst.enc",
		} {
			require.NotEqual(t, objectKey, substituteKey)
			_, err := sealer.OpenArchive(substituteKey, stored)
			require.Error(t, err, "archive must not authenticate under %q", substituteKey)
		}
	})

	t.Run("forged archive is rejected rather than returned", func(t *testing.T) {
		forgedKey := "audit/2026/05/10/20260510T120000Z-aaaaaaaaaaaa.jsonl.zst.enc"
		forgedPlaintext, err := encodeBatch([]model.AuditEvent{{
			ID:        "evt-forged",
			Timestamp: time.Date(2026, 5, 10, 12, 30, 0, 0, time.UTC),
			Action:    "secret.read",
			Outcome:   "allow",
		}})
		require.NoError(t, err)
		require.NoError(t, store.Put(context.Background(), forgedKey, forgedPlaintext, sealedAuditContentType))

		_, err = logger.Query(context.Background(), model.AuditFilter{})
		require.Error(t, err, "an unauthenticated archive must fail the query, not contribute events")
		assert.Contains(t, err.Error(), "authenticate sealed archive")
	})
}

func TestArchivingWithoutSealerFailsClosed(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 10, time.Hour, 100)
	logger.Record(model.AuditEvent{
		ID:        "evt-unsealed",
		Timestamp: time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC),
		Action:    "secret.read",
		Outcome:   "allow",
	})

	// Without a sealer the events stay buffered rather than being written in the clear.
	require.ErrorIs(t, logger.Flush(context.Background()), ErrArchiveSealerRequired)
	keys, err := store.ListKeys(context.Background(), "audit/")
	require.NoError(t, err)
	assert.Empty(t, keys, "no archive may be written without a sealer")

	events, err := logger.Query(context.Background(), model.AuditFilter{})
	require.NoError(t, err)
	require.Len(t, events, 1, "the event is still queryable from the ring buffer")
}

func TestLegacyPlaintextArchivesRemainReadable(t *testing.T) {
	t.Parallel()

	// Archives written before encryption was introduced carry the plaintext suffix and
	// must keep working, so existing audit history stays queryable after an upgrade.
	store := newMemoryBlobStore()
	legacyPlaintext, err := encodeBatch([]model.AuditEvent{{
		ID:        "evt-legacy",
		Timestamp: time.Date(2026, 4, 1, 9, 0, 0, 0, time.UTC),
		Action:    "secret.read",
		Outcome:   "allow",
	}})
	require.NoError(t, err)
	require.NoError(t, store.Put(
		context.Background(),
		"audit/2026/04/01/20260401T090000Z-0123456789ab.jsonl.zst",
		legacyPlaintext,
		auditContentType,
	))

	logger := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))
	events, err := logger.Query(context.Background(), model.AuditFilter{})
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "evt-legacy", events[0].ID)
}

func TestUnsealedArchivesAreRefusedFromTheSealingCutover(t *testing.T) {
	t.Parallel()

	// Reading plaintext archives keeps pre-upgrade history queryable, but it must not
	// become a forgery channel: an actor who can write to the audit prefix would
	// otherwise inject events simply by using the legacy object-key suffix.
	sealer := newTestArchiveSealer(t)
	sealer.sealedFrom = time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)

	forge := func(t *testing.T, objectKey string) *Logger {
		t.Helper()
		store := newMemoryBlobStore()
		plaintext, err := encodeBatch([]model.AuditEvent{{
			ID:        "evt-forged",
			Timestamp: time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC),
			Action:    "secret.read",
			Outcome:   "allow",
		}})
		require.NoError(t, err)
		require.NoError(t, store.Put(context.Background(), objectKey, plaintext, auditContentType))
		return NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(sealer))
	}

	for name, objectKey := range map[string]string{
		"on the cutover day": "audit/2026/05/01/20260501T000000Z-0123456789ab.jsonl.zst",
		"after the cutover":  "audit/2026/05/10/20260510T120000Z-0123456789ab.jsonl.zst",
		"with no date path":  "audit/20260510T120000Z-0123456789ab.jsonl.zst",
		"with a bogus date":  "audit/2026/99/99/20260510T120000Z-0123456789ab.jsonl.zst",
		"far in the future":  "audit/2099/01/01/20990101T000000Z-0123456789ab.jsonl.zst",
	} {
		t.Run(name, func(t *testing.T) {
			logger := forge(t, objectKey)
			_, err := logger.Query(context.Background(), model.AuditFilter{})
			require.ErrorIs(t, err, ErrUnsealedArchive)
		})
	}

	t.Run("before the cutover", func(t *testing.T) {
		// Genuine pre-upgrade history stays readable.
		logger := forge(t, "audit/2026/04/30/20260430T235959Z-0123456789ab.jsonl.zst")
		events, err := logger.Query(context.Background(), model.AuditFilter{})
		require.NoError(t, err)
		require.Len(t, events, 1)
		assert.Equal(t, "evt-forged", events[0].ID)
	})
}
