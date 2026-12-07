// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cafecito-games/boveda/internal/model"
)

type memoryBlobStore struct {
	mu           sync.Mutex
	objects      map[string][]byte
	contentTypes map[string]string
	putErr       error
	listCalls    []string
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
		if strings.Contains(sanitized, forbidden) {
			t.Fatalf("SanitizeDetail leaked %q in %q", forbidden, sanitized)
		}
	}
	if !strings.Contains(sanitized, "Bearer [REDACTED]") {
		t.Fatalf("expected Bearer redaction in %q", sanitized)
	}
	if !strings.Contains(sanitized, "auth failed for") {
		t.Fatalf("expected non-secret context preserved in %q", sanitized)
	}

	caseInsensitive := SanitizeDetail("header=bearer bvd_tok_xyz.123")
	if strings.Contains(caseInsensitive, "bvd_tok_") || strings.Contains(caseInsensitive, "xyz") {
		t.Fatalf("expected case-insensitive bearer redaction, got %q", caseInsensitive)
	}

	// Verify UTF-8 safe truncation on multi-byte characters.
	longText := strings.Repeat("café", 400)
	truncated := SanitizeDetail(longText)
	if len(truncated) > maxDetailLength {
		t.Fatalf("expected truncated length <= %d, got %d", maxDetailLength, len(truncated))
	}
	if !strings.HasSuffix(truncated, "...") {
		t.Fatalf("expected ellipsis suffix, got %q", truncated[len(truncated)-10:])
	}
	if !utf8.ValidString(truncated) {
		t.Fatalf("truncated string is not valid UTF-8")
	}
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
	if buffered != 3 {
		t.Fatalf("expected 3 buffered ring events, got %d", buffered)
	}
	if lastFlush != nil {
		t.Fatalf("expected nil lastFlush when store is nil, got %v", lastFlush)
	}

	events, err := logger.Query(context.Background(), model.AuditFilter{})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events after eviction, got %d", len(events))
	}
	// Newest-first: index 4, 3, 2.
	for position, expectedIndex := range []int{4, 3, 2} {
		expectedTime := baseTime.Add(time.Duration(expectedIndex) * time.Second)
		if !events[position].Timestamp.Equal(expectedTime) {
			t.Fatalf("position %d: expected timestamp %v, got %v", position, expectedTime, events[position].Timestamp)
		}
		if events[position].ID == "" {
			t.Fatalf("position %d: expected generated ID", position)
		}
		if strings.Contains(events[position].Detail, "bvd_tok_") {
			t.Fatalf("position %d: detail was not sanitized: %q", position, events[position].Detail)
		}
	}
}

func TestFlushArchiveAndQueryMergeDeduplication(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 2, time.Hour, 100)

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
	if buffered != 3 || lastFlush != nil {
		t.Fatalf("before flush: expected buffered=3 lastFlush=nil, got buffered=%d lastFlush=%v", buffered, lastFlush)
	}

	if err := logger.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	buffered, lastFlush = logger.Stats()
	if buffered != 0 || lastFlush == nil {
		t.Fatalf("after flush: expected buffered=0 lastFlush!=nil, got buffered=%d lastFlush=%v", buffered, lastFlush)
	}

	// Two UTC days -> two archived objects matching audit/YYYY/MM/DD/<compact>-<hex>.jsonl.zst.
	keys, err := store.ListKeys(context.Background(), "audit/")
	if err != nil {
		t.Fatalf("ListKeys failed: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 daily archive objects, got %d: %v", len(keys), keys)
	}
	keyPattern := regexp.MustCompile(`^audit/\d{4}/\d{2}/\d{2}/\d{8}T\d{6}Z-[0-9a-f]{12}\.jsonl\.zst$`)
	for _, key := range keys {
		if !keyPattern.MatchString(key) {
			t.Fatalf("archive key %q does not match expected format", key)
		}
		if store.contentTypes[key] != auditContentType {
			t.Fatalf("archive key %q content type = %q, want %q", key, store.contentTypes[key], auditContentType)
		}
	}

	// Ring only holds evt-2 & evt-3 (ringSize=2), while store holds evt-1, evt-2, evt-3.
	// Query must merge ring + archive and deduplicate evt-2 & evt-3.
	events, err := logger.Query(context.Background(), model.AuditFilter{})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 deduplicated events, got %d", len(events))
	}
	wantOrder := []string{"evt-3", "evt-2", "evt-1"}
	for index, wantID := range wantOrder {
		if events[index].ID != wantID {
			t.Fatalf("index %d: got ID %q, want %q", index, events[index].ID, wantID)
		}
	}

	// Simulate server restart: fresh logger with empty ring reading solely from archived batches.
	restartedLogger := NewLogger(store, 10, time.Hour, 100)
	archivedEvents, err := restartedLogger.Query(context.Background(), model.AuditFilter{
		Since: dayOne.Add(-time.Hour),
		Until: dayTwo.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("restarted Query failed: %v", err)
	}
	if len(archivedEvents) != 3 {
		t.Fatalf("expected 3 events after restart, got %d", len(archivedEvents))
	}
}

func TestQueryFiltersSortingAndLimits(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 2000, time.Hour, 5000)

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
	if err := logger.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	// Filter by ActorName, Project, Outcome.
	byActorName, err := logger.Query(context.Background(), model.AuditFilter{
		Actor:   "alice",
		Project: "uzirctl",
		Outcome: "allow",
	})
	if err != nil {
		t.Fatalf("Query by actor name failed: %v", err)
	}
	if len(byActorName) != 2 || byActorName[0].ID != "c" || byActorName[1].ID != "a" {
		t.Fatalf("unexpected actor name results: %+v", byActorName)
	}

	// Filter by ActorID and Action.
	byActorID, err := logger.Query(context.Background(), model.AuditFilter{
		Actor:  "id-2",
		Action: "secret.write",
	})
	if err != nil {
		t.Fatalf("Query by actor ID failed: %v", err)
	}
	if len(byActorID) != 1 || byActorID[0].ID != "b" {
		t.Fatalf("unexpected actor ID results: %+v", byActorID)
	}

	// Filter by Since and Until bounds.
	windowed, err := logger.Query(context.Background(), model.AuditFilter{
		Since: baseTime.Add(30 * time.Second),
		Until: baseTime.Add(90 * time.Second),
	})
	if err != nil {
		t.Fatalf("windowed Query failed: %v", err)
	}
	if len(windowed) != 1 || windowed[0].ID != "b" {
		t.Fatalf("unexpected windowed results: %+v", windowed)
	}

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
	if err != nil {
		t.Fatalf("default limit Query failed: %v", err)
	}
	if len(defaultLimited) != 100 {
		t.Fatalf("expected default limit 100, got %d", len(defaultLimited))
	}

	maxLimited, err := bulkLogger.Query(context.Background(), model.AuditFilter{Limit: 5000})
	if err != nil {
		t.Fatalf("max limit Query failed: %v", err)
	}
	if len(maxLimited) != 1000 {
		t.Fatalf("expected max limit 1000, got %d", len(maxLimited))
	}

	customLimited, err := bulkLogger.Query(context.Background(), model.AuditFilter{Limit: 7})
	if err != nil {
		t.Fatalf("custom limit Query failed: %v", err)
	}
	if len(customLimited) != 7 {
		t.Fatalf("expected custom limit 7, got %d", len(customLimited))
	}
}

func TestBackgroundStartBatchThresholdAndClose(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 100, 10*time.Second, 3)

	logger.Start(t.Context())

	for index := range 3 {
		logger.Record(model.AuditEvent{
			ID:      fmt.Sprintf("batch-%d", index),
			Action:  "secret.read",
			Outcome: "allow",
		})
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if store.count() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if store.count() == 0 {
		t.Fatalf("expected async batch flush to write archive when threshold was reached")
	}

	// Record one more event below threshold and ensure Close flushes it cleanly.
	logger.Record(model.AuditEvent{
		ID:      "shutdown-event",
		Action:  "server.shutdown",
		Outcome: "allow",
	})

	if err := logger.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	// Repeated Close should be idempotent.
	if err := logger.Close(context.Background()); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}

	reloaded := NewLogger(store, 10, time.Hour, 10)
	events, err := reloaded.Query(context.Background(), model.AuditFilter{})
	if err != nil {
		t.Fatalf("Query after Close failed: %v", err)
	}
	if len(events) != 4 {
		t.Fatalf("expected all 4 events archived after Close, got %d", len(events))
	}
}

func TestFlushFailureRequeuesPendingEvents(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	store.setPutError(errors.New("transient s3 outage"))

	logger := NewLogger(store, 50, time.Hour, 100)
	logger.Record(model.AuditEvent{ID: "retry-1", Action: "secret.write", Outcome: "allow"})
	logger.Record(model.AuditEvent{ID: "retry-2", Action: "secret.write", Outcome: "allow"})

	if err := logger.Flush(context.Background()); err == nil {
		t.Fatalf("expected Flush error when store.Put fails")
	}

	buffered, lastFlush := logger.Stats()
	if buffered != 2 {
		t.Fatalf("expected 2 events re-queued after failed Flush, got %d", buffered)
	}
	if lastFlush != nil {
		t.Fatalf("expected nil lastFlush after failed Flush")
	}

	store.setPutError(nil)
	if err := logger.Flush(context.Background()); err != nil {
		t.Fatalf("second Flush failed: %v", err)
	}

	buffered, lastFlush = logger.Stats()
	if buffered != 0 || lastFlush == nil {
		t.Fatalf("expected buffered=0 and non-nil lastFlush after recovery, got buffered=%d lastFlush=%v", buffered, lastFlush)
	}
}

func TestConcurrentRecordFlushQuery(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	logger := NewLogger(store, 64, 15*time.Millisecond, 10)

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

	if err := logger.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	reloaded := NewLogger(store, 10, time.Hour, 10)
	events, err := reloaded.Query(context.Background(), model.AuditFilter{Limit: 200})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(events) != 100 {
		t.Fatalf("expected 100 archived events from concurrent writers, got %d", len(events))
	}
}
