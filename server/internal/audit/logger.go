// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package audit

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	defaultRingSize       = 2000
	defaultFlushInterval  = 30 * time.Second
	defaultFlushBatchSize = 500
	defaultQueryLimit     = 100
	maxQueryLimit         = 1000
	maxDetailLength       = 1024
	maxPerDayListWindow   = 31
	// maxArchiveObjectsPerQuery bounds how many archive objects one query reads. A
	// filter that matches nothing can never fill the result limit, so without this
	// bound the cost of a query grows with the whole retained history. The scan stops
	// on a UTC day boundary, so it may exceed this by the archives of its final day.
	maxArchiveObjectsPerQuery = 256
	// archiveFetchConcurrency bounds the parallel reads issued for one day's archives.
	archiveFetchConcurrency = 8
	auditKeyPrefix          = "audit/"
	auditArchiveSuffix      = ".jsonl.zst"
	archiveDayLayout        = "2006-01-02"
	// sealedArchiveSuffix marks an archive that is encrypted and authenticated under
	// the audit DEK. Archives written before encryption was introduced carry only
	// auditArchiveSuffix and are still read, as plaintext, so existing history stays
	// queryable.
	sealedArchiveSuffix    = ".jsonl.zst.enc"
	auditContentType       = "application/zstd"
	sealedAuditContentType = "application/octet-stream"
	backgroundFlushTimeout = 15 * time.Second
	maxScannerLineBytes    = 4 << 20 // 4 MiB
	// maxArchiveDecompressedBytes bounds how much one audit archive may expand to.
	// Batches are capped at flushBatchSize events, so a larger archive is not one
	// this logger wrote.
	maxArchiveDecompressedBytes = 64 << 20 // 64 MiB
)

var (
	bearerTokenPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	bovedaTokenPattern = regexp.MustCompile(`\bbvd_tok_[A-Za-z0-9._~+/=-]+`)
	bovedaSecPattern   = regexp.MustCompile(`\bbvd_sec_[A-Za-z0-9._~+/=-]+`)
)

// ArchiveSealer encrypts and authenticates audit archives. Implementations bind the
// archive's object key into the additional authenticated data, so an archive cannot be
// moved to another key or date prefix and still authenticate.
type ArchiveSealer interface {
	SealArchive(objectKey string, plaintext []byte) ([]byte, error)
	OpenArchive(objectKey string, blob []byte) ([]byte, error)
	// SealedArchivesFrom reports the UTC day from which this vault seals every
	// archive it writes, and whether that day is known. Readers refuse an unsealed
	// archive dated on or after it.
	SealedArchivesFrom() (time.Time, bool)
}

// ErrUnsealedArchive is returned for a plaintext archive dated on or after the day this
// vault began sealing. Accepting one would let anyone who can write to the audit prefix
// forge history simply by using the legacy object-key suffix.
var ErrUnsealedArchive = errors.New("unsealed audit archive is dated on or after the sealing cutover")

// ErrArchiveSealerRequired is returned when a durable store is configured without an
// ArchiveSealer. Archiving fails closed rather than writing audit history in the clear.
var ErrArchiveSealerRequired = errors.New("audit archiving requires an archive sealer")

// LoggerOption customizes a Logger.
type LoggerOption func(*Logger)

// WithArchiveSealer sets the sealer used to encrypt archives before they are stored and
// to authenticate them when they are read back.
func WithArchiveSealer(sealer ArchiveSealer) LoggerOption {
	return func(logger *Logger) {
		logger.sealer = sealer
	}
}

// BlobStore is the minimal object storage contract used by the audit logger to archive and read batches.
type BlobStore interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, data []byte, contentType string) error
	ListKeys(ctx context.Context, prefix string) ([]string, error)
}

// Hooks receives lifecycle notifications from the audit logger for metrics and structured logging.
type Hooks struct {
	OnFlush func(ctx context.Context, eventCount int, compressedBytes int, duration time.Duration, err error)
	OnDrop  func(droppedCount int)
}

// Logger records structured, secret-safe audit events into a bounded in-memory ring buffer
// and asynchronously flushes zstd-compressed JSONL batches to durable object storage.
type Logger struct {
	store          BlobStore
	sealer         ArchiveSealer
	ringSize       int
	flushInterval  time.Duration
	flushBatchSize int
	maxPendingSize int

	mu                sync.Mutex
	hooks             Hooks
	ring              []model.AuditEvent
	ringNext          int
	ringCount         int
	pending           []model.AuditEvent
	lastFlushAt       *time.Time
	started           bool
	closed            bool
	asyncFlushPending bool
	stopChannel       chan struct{}

	flushMu      sync.Mutex
	flushTrigger chan struct{}
	waitGroup    sync.WaitGroup
}

// SetHooks configures optional observability callbacks on the audit logger.
func (l *Logger) SetHooks(hooks Hooks) {
	l.mu.Lock()
	l.hooks = hooks
	l.mu.Unlock()
}

// NewLogger creates an audit logger backed by an optional BlobStore. When a store is
// configured, WithArchiveSealer must be supplied as well: archiving fails closed
// otherwise rather than writing audit history unencrypted.
func NewLogger(store BlobStore, ringSize int, flushInterval time.Duration, flushBatchSize int, options ...LoggerOption) *Logger {
	if ringSize <= 0 {
		ringSize = defaultRingSize
	}
	if flushInterval <= 0 {
		flushInterval = defaultFlushInterval
	}
	if flushBatchSize <= 0 {
		flushBatchSize = defaultFlushBatchSize
	}
	maxPendingSize := max(ringSize*4, flushBatchSize*4, 10000)
	logger := &Logger{
		store:          store,
		ringSize:       ringSize,
		flushInterval:  flushInterval,
		flushBatchSize: flushBatchSize,
		maxPendingSize: maxPendingSize,
		ring:           make([]model.AuditEvent, ringSize),
		stopChannel:    make(chan struct{}),
		flushTrigger:   make(chan struct{}, 1),
	}
	for _, option := range options {
		if option != nil {
			option(logger)
		}
	}
	return logger
}

// Start launches the background periodic flush loop until ctx is canceled or Close is called.
func (l *Logger) Start(ctx context.Context) {
	l.mu.Lock()
	if l.started || l.closed {
		l.mu.Unlock()
		return
	}
	l.started = true
	stopChannel := l.stopChannel
	l.waitGroup.Add(1)
	l.mu.Unlock()

	go func() {
		defer l.waitGroup.Done()
		ticker := time.NewTicker(l.flushInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-stopChannel:
				return
			case <-ticker.C:
				flushCtx, cancel := context.WithTimeout(ctx, backgroundFlushTimeout)
				_ = l.Flush(flushCtx)
				cancel()
			case <-l.flushTrigger:
				flushCtx, cancel := context.WithTimeout(ctx, backgroundFlushTimeout)
				_ = l.Flush(flushCtx)
				cancel()
			}
		}
	}()
}

// Record sanitizes, timestamps, and buffers an audit event, triggering an async flush when the batch threshold is reached.
func (l *Logger) Record(event model.AuditEvent) {
	if event.ID == "" {
		event.ID = generateEventID()
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	} else {
		event.Timestamp = event.Timestamp.UTC()
	}
	event.Detail = SanitizeDetail(event.Detail)

	l.mu.Lock()
	l.ring[l.ringNext] = event
	l.ringNext = (l.ringNext + 1) % l.ringSize
	if l.ringCount < l.ringSize {
		l.ringCount++
	}

	shouldTriggerBackground := false
	shouldSpawnAdHocFlush := false
	droppedCount := 0
	var onDrop func(int)
	if l.store != nil {
		l.pending = append(l.pending, event)
		if len(l.pending) > l.maxPendingSize {
			droppedCount = len(l.pending) - l.maxPendingSize
			l.pending = append([]model.AuditEvent(nil), l.pending[droppedCount:]...)
			onDrop = l.hooks.OnDrop
		}
		if len(l.pending) >= l.flushBatchSize && !l.closed {
			if l.started {
				shouldTriggerBackground = true
			} else if !l.asyncFlushPending {
				l.asyncFlushPending = true
				l.waitGroup.Add(1)
				shouldSpawnAdHocFlush = true
			}
		}
	}
	l.mu.Unlock()

	if droppedCount > 0 && onDrop != nil {
		onDrop(droppedCount)
	}

	if shouldTriggerBackground {
		select {
		case l.flushTrigger <- struct{}{}:
		default:
		}
	} else if shouldSpawnAdHocFlush {
		go func() {
			defer l.waitGroup.Done()
			defer func() {
				l.mu.Lock()
				l.asyncFlushPending = false
				l.mu.Unlock()
			}()
			flushCtx, cancel := context.WithTimeout(context.Background(), backgroundFlushTimeout)
			defer cancel()
			_ = l.Flush(flushCtx)
		}()
	}
}

// Flush compresses all pending audit events into zstd-compressed JSONL batch objects and writes them to store.
func (l *Logger) Flush(ctx context.Context) error {
	l.flushMu.Lock()
	defer l.flushMu.Unlock()

	l.mu.Lock()
	if len(l.pending) == 0 {
		l.mu.Unlock()
		return nil
	}
	batch := l.pending
	l.pending = nil
	onFlush := l.hooks.OnFlush
	l.mu.Unlock()

	if l.store == nil {
		return nil
	}

	started := time.Now()
	totalBytes := 0
	var flushErr error
	defer func() {
		if onFlush != nil {
			onFlush(ctx, len(batch), totalBytes, time.Since(started), flushErr)
		}
	}()

	// Group events by UTC day so archive paths always align with event timestamps for date-range queries.
	groupsByDate := make(map[string][]model.AuditEvent)
	dateKeys := make([]string, 0, 2)
	for _, event := range batch {
		dayKey := event.Timestamp.UTC().Format("2006/01/02")
		if _, exists := groupsByDate[dayKey]; !exists {
			dateKeys = append(dateKeys, dayKey)
		}
		groupsByDate[dayKey] = append(groupsByDate[dayKey], event)
	}
	slices.Sort(dateKeys)

	if l.sealer == nil {
		l.requeuePending(batch)
		flushErr = ErrArchiveSealerRequired
		return flushErr
	}

	for groupIndex, dayKey := range dateKeys {
		events := groupsByDate[dayKey]
		compressed, err := encodeBatch(events)
		if err != nil {
			l.requeuePending(collectRemaining(dateKeys[groupIndex:], groupsByDate))
			flushErr = fmt.Errorf("audit flush encode batch: %w", err)
			return flushErr
		}

		latestTimestamp := events[0].Timestamp.UTC()
		for _, event := range events[1:] {
			if event.Timestamp.After(latestTimestamp) {
				latestTimestamp = event.Timestamp.UTC()
			}
		}
		objectKey := fmt.Sprintf("%s%s/%s-%s%s",
			auditKeyPrefix,
			dayKey,
			latestTimestamp.Format("20060102T150405Z"),
			randomHex(6),
			sealedArchiveSuffix,
		)

		// Seal under the archive's own object key, so the stored bytes reveal nothing
		// about actors, secret paths, or outcomes, and any mutation or relocation of
		// the archive fails authentication when it is read back.
		sealed, err := l.sealer.SealArchive(objectKey, compressed)
		if err != nil {
			l.requeuePending(collectRemaining(dateKeys[groupIndex:], groupsByDate))
			flushErr = fmt.Errorf("audit flush seal %q: %w", objectKey, err)
			return flushErr
		}

		if err := l.store.Put(ctx, objectKey, sealed, sealedAuditContentType); err != nil {
			l.requeuePending(collectRemaining(dateKeys[groupIndex:], groupsByDate))
			flushErr = fmt.Errorf("audit flush put %q: %w", objectKey, err)
			return flushErr
		}
		totalBytes += len(sealed)
	}

	flushedAt := time.Now().UTC()
	l.mu.Lock()
	l.lastFlushAt = &flushedAt
	l.mu.Unlock()
	return nil
}

// Close stops background flushing, waits for in-flight flushes, and flushes any remaining pending events.
func (l *Logger) Close(ctx context.Context) error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.stopChannel)
	}
	l.mu.Unlock()

	l.waitGroup.Wait()
	return l.Flush(ctx)
}

// Stats returns the current number of buffered events and the timestamp of the most recent successful flush.
func (l *Logger) Stats() (buffered int, lastFlush *time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.store != nil {
		buffered = len(l.pending)
	} else {
		buffered = l.ringCount
	}
	if l.lastFlushAt != nil {
		copied := *l.lastFlushAt
		lastFlush = &copied
	}
	return buffered, lastFlush
}

// RingCount returns the number of audit events currently retained in the in-memory ring buffer.
func (l *Logger) RingCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ringCount
}

// Query merges recent in-memory ring events with archived batches from store, deduplicates by ID,
// applies filter criteria, sorts newest-first, and enforces the result limit (default 100, max 1000).
// It returns only the newest page; use QueryPage when the caller needs to know whether older
// archives were left unread and where to resume.
func (l *Logger) Query(ctx context.Context, filter model.AuditFilter) ([]model.AuditEvent, error) {
	result, err := l.QueryPage(ctx, filter)
	if err != nil {
		return nil, err
	}
	return result.Events, nil
}

// QueryPage is Query with paging information. The archive scan is bounded to
// maxArchiveObjectsPerQuery objects per request, so a selective filter over a long
// history no longer reads every archive ever written. When the budget stops the scan the
// result is marked truncated and carries a day-aligned cursor to resume from.
func (l *Logger) QueryPage(ctx context.Context, filter model.AuditFilter) (model.AuditQueryResult, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = defaultQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}

	seen := make(map[string]struct{})
	matched := make([]model.AuditEvent, 0, min(limit, 64))

	ringSnapshot := l.snapshotRing()
	for _, event := range ringSnapshot {
		if !matchesFilter(event, filter) {
			continue
		}
		if event.ID != "" {
			if _, exists := seen[event.ID]; exists {
				continue
			}
			seen[event.ID] = struct{}{}
		}
		matched = append(matched, event)
	}

	var result model.AuditQueryResult
	if l.store != nil {
		archiveKeys, err := l.listArchiveKeys(ctx, filter)
		if err != nil {
			return model.AuditQueryResult{}, fmt.Errorf("audit query list archives: %w", err)
		}

		examinedObjects := 0
		for index, group := range groupArchiveKeysByDay(archiveKeys) {
			if err := ctx.Err(); err != nil {
				return model.AuditQueryResult{}, err
			}
			// Once the limit is filled by events newer than this day, no event in this
			// or any older day can reach the page. This must stay ahead of the budget
			// check below: a single day can be wider than the whole budget, and ending
			// such a scan as complete is what keeps the cursor from being handed back
			// older than the events the limit just dropped.
			if group.hasDay && len(matched) >= limit && allEventsNewerThan(matched, limit, group.dayEnd) {
				break
			}
			// Day-aligned object budget. Stopping only on a day boundary lets the cursor
			// be a day, so resuming neither skips nor repeats an archive; examining the
			// first group unconditionally guarantees every query makes progress.
			if group.hasDay && index > 0 && examinedObjects >= maxArchiveObjectsPerQuery {
				result.Truncated = true
				result.NextUntil = group.dayEnd
				break
			}

			events, err := l.fetchArchiveGroup(ctx, group.keys)
			if err != nil {
				return model.AuditQueryResult{}, err
			}
			examinedObjects += len(group.keys)

			for _, event := range events {
				if !matchesFilter(event, filter) {
					continue
				}
				if event.ID != "" {
					if _, exists := seen[event.ID]; exists {
						continue
					}
					seen[event.ID] = struct{}{}
				}
				matched = append(matched, event)
			}
		}
	}

	if result.Truncated {
		// Ring events are merged in before the scan, whatever their day, so the ring can
		// hold an event belonging to a day the budget never reached. Such an event sits
		// at or before the cursor and so belongs to the next page; dropping it here is
		// what makes following the cursor return each event exactly once.
		matched = slices.DeleteFunc(matched, func(event model.AuditEvent) bool {
			return !event.Timestamp.After(result.NextUntil)
		})
	}

	slices.SortFunc(matched, compareEventsNewestFirst)
	if len(matched) > limit {
		matched = matched[:limit]
	}
	result.Events = matched
	return result, nil
}

// archiveDayGroup holds every archive object written for one UTC day. Grouping by day is
// what lets a bounded scan stop on a boundary the caller can resume from.
type archiveDayGroup struct {
	dayEnd time.Time
	keys   []string
	// hasDay is false for a key carrying no parsable date, which this logger never
	// writes. Such keys cannot be date-ordered, so they are neither skipped by the
	// limit short-circuit nor usable as a resume cursor.
	hasDay bool
}

// groupArchiveKeysByDay returns one group per UTC day, newest day first, with keys sorted
// newest-first inside each group. Keys carrying no parsable date come first, since nothing
// can be concluded about where they belong in the order.
func groupArchiveKeysByDay(archiveKeys []string) []archiveDayGroup {
	byDay := make(map[time.Time][]string)
	var undated []string
	for _, key := range archiveKeys {
		dayEnd, ok := parseArchiveDayEnd(key)
		if !ok {
			undated = append(undated, key)
			continue
		}
		byDay[dayEnd] = append(byDay[dayEnd], key)
	}

	days := make([]time.Time, 0, len(byDay))
	for day := range byDay {
		days = append(days, day)
	}
	slices.SortFunc(days, func(left, right time.Time) int {
		return right.Compare(left)
	})

	groups := make([]archiveDayGroup, 0, len(byDay)+1)
	if len(undated) > 0 {
		slices.SortFunc(undated, func(left, right string) int { return cmp.Compare(right, left) })
		groups = append(groups, archiveDayGroup{keys: undated})
	}
	for _, day := range days {
		keys := byDay[day]
		slices.SortFunc(keys, func(left, right string) int { return cmp.Compare(right, left) })
		groups = append(groups, archiveDayGroup{dayEnd: day, keys: keys, hasDay: true})
	}
	return groups
}

// fetchArchiveGroup reads and decodes keys with bounded concurrency, returning their
// events in key order. Fetching serially made one round trip per object the dominant
// cost of a query; the bound keeps a wide day from flooding the object store.
func (l *Logger) fetchArchiveGroup(ctx context.Context, keys []string) ([]model.AuditEvent, error) {
	perKeyEvents := make([][]model.AuditEvent, len(keys))
	errs := make([]error, len(keys))

	fetchCtx, cancelFetch := context.WithCancel(ctx)
	defer cancelFetch()

	semaphore := make(chan struct{}, min(archiveFetchConcurrency, len(keys)))
	var waitGroup sync.WaitGroup
	for index, key := range keys {
		waitGroup.Go(func() {
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			if fetchCtx.Err() != nil {
				return
			}

			rawData, err := l.store.Get(fetchCtx, key)
			if err != nil {
				// A batch archived and then pruned between listing and reading is not
				// an error; the remaining archives still answer the query.
				if errors.Is(err, model.ErrNotFound) {
					return
				}
				errs[index] = fmt.Errorf("audit query get %q: %w", key, err)
				cancelFetch()
				return
			}
			events, err := l.decodeArchive(key, rawData)
			if err != nil {
				errs[index] = fmt.Errorf("audit query decode %q: %w", key, err)
				cancelFetch()
				return
			}
			perKeyEvents[index] = events
		})
	}
	waitGroup.Wait()

	// A failing read cancels its siblings, so those siblings record a cancellation of
	// their own. Reporting one of those would answer a live caller with a cancellation
	// and, since cancellation is deliberately excluded from fault capture, hide the
	// storage failure entirely. A genuine failure therefore outranks any cancellation.
	var firstFailure, firstCancellation error
	for _, err := range errs {
		switch {
		case err == nil:
		case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
			if firstCancellation == nil {
				firstCancellation = err
			}
		case firstFailure == nil:
			firstFailure = err
		}
	}
	if firstFailure != nil {
		return nil, firstFailure
	}
	// A cancelled caller must not look like an empty archive set.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if firstCancellation != nil {
		return nil, firstCancellation
	}

	totalEvents := 0
	for _, events := range perKeyEvents {
		totalEvents += len(events)
	}
	combined := make([]model.AuditEvent, 0, totalEvents)
	for _, events := range perKeyEvents {
		combined = append(combined, events...)
	}
	return combined, nil
}

// SanitizeDetail redacts raw bearer tokens, Boveda session tokens, and client secrets from detail text
// and truncates overly long values safely on a UTF-8 rune boundary.
func SanitizeDetail(raw string) string {
	if raw == "" {
		return ""
	}
	sanitized := bearerTokenPattern.ReplaceAllString(raw, "Bearer [REDACTED]")
	sanitized = bovedaTokenPattern.ReplaceAllString(sanitized, "[REDACTED]")
	sanitized = bovedaSecPattern.ReplaceAllString(sanitized, "[REDACTED]")
	return truncateUTF8(sanitized, maxDetailLength)
}

func (l *Logger) snapshotRing() []model.AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.ringCount == 0 {
		return nil
	}
	snapshot := make([]model.AuditEvent, 0, l.ringCount)
	start := (l.ringNext - l.ringCount + l.ringSize) % l.ringSize
	for offset := 0; offset < l.ringCount; offset++ {
		index := (start + offset) % l.ringSize
		snapshot = append(snapshot, l.ring[index])
	}
	return snapshot
}

func (l *Logger) requeuePending(unsent []model.AuditEvent) {
	if len(unsent) == 0 {
		return
	}
	l.mu.Lock()
	combined := make([]model.AuditEvent, 0, len(unsent)+len(l.pending))
	combined = append(combined, unsent...)
	combined = append(combined, l.pending...)
	droppedCount := 0
	var onDrop func(int)
	if len(combined) > l.maxPendingSize {
		droppedCount = len(combined) - l.maxPendingSize
		combined = append([]model.AuditEvent(nil), combined[droppedCount:]...)
		onDrop = l.hooks.OnDrop
	}
	l.pending = combined
	l.mu.Unlock()

	if droppedCount > 0 && onDrop != nil {
		onDrop(droppedCount)
	}
}

func (l *Logger) listArchiveKeys(ctx context.Context, filter model.AuditFilter) ([]string, error) {
	hasSince := !filter.Since.IsZero()
	hasUntil := !filter.Until.IsZero()

	// An open-ended `since` is bounded above by the present: no archive is dated in the
	// future, so it can be pruned per day just like a closed range.
	if hasSince {
		startDay := truncateToUTCDay(filter.Since)
		endDay := truncateToUTCDay(time.Now())
		if hasUntil {
			endDay = truncateToUTCDay(filter.Until)
		}
		if endDay.Before(startDay) {
			return nil, nil
		}
		dayCount := int(endDay.Sub(startDay)/(24*time.Hour)) + 1
		if dayCount <= maxPerDayListWindow {
			collected := make([]string, 0)
			for day := startDay; !day.After(endDay); day = day.AddDate(0, 0, 1) {
				prefix := fmt.Sprintf("%s%s/", auditKeyPrefix, day.Format("2006/01/02"))
				keys, err := l.store.ListKeys(ctx, prefix)
				if err != nil {
					return nil, err
				}
				for _, key := range keys {
					if isArchiveKey(key) {
						collected = append(collected, key)
					}
				}
			}
			return collected, nil
		}
	}

	allKeys, err := l.store.ListKeys(ctx, auditKeyPrefix)
	if err != nil {
		return nil, err
	}
	var sinceDay, untilDay time.Time
	if hasSince {
		sinceDay = truncateToUTCDay(filter.Since)
	}
	if hasUntil {
		untilDay = truncateToUTCDay(filter.Until)
	}

	filtered := make([]string, 0, len(allKeys))
	for _, key := range allKeys {
		if !isArchiveKey(key) {
			continue
		}
		if keyDay, ok := parseArchiveDayStart(key); ok {
			if hasSince && keyDay.Before(sinceDay) {
				continue
			}
			if hasUntil && keyDay.After(untilDay) {
				continue
			}
		}
		filtered = append(filtered, key)
	}
	return filtered, nil
}

func encodeBatch(events []model.AuditEvent) ([]byte, error) {
	var rawBuffer bytes.Buffer
	for _, event := range events {
		line, err := json.Marshal(event)
		if err != nil {
			return nil, fmt.Errorf("marshal audit event %q: %w", event.ID, err)
		}
		rawBuffer.Write(line)
		rawBuffer.WriteByte('\n')
	}

	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("create zstd encoder: %w", err)
	}
	defer func() { _ = encoder.Close() }()

	return encoder.EncodeAll(rawBuffer.Bytes(), make([]byte, 0, rawBuffer.Len()/2)), nil
}

// decodeArchive authenticates and decodes one archive. A sealed archive requires the
// sealer and fails closed without it, so a tampered or forged archive yields an error
// rather than events. Plaintext archives written before encryption was introduced are
// still read, identified by their object key suffix.
// isArchiveKey reports whether key names an audit archive, sealed or legacy plaintext.
func isArchiveKey(key string) bool {
	return strings.HasSuffix(key, sealedArchiveSuffix) || strings.HasSuffix(key, auditArchiveSuffix)
}

func (l *Logger) decodeArchive(objectKey string, rawData []byte) ([]model.AuditEvent, error) {
	if strings.HasSuffix(objectKey, sealedArchiveSuffix) {
		if l.sealer == nil {
			return nil, ErrArchiveSealerRequired
		}
		compressed, err := l.sealer.OpenArchive(objectKey, rawData)
		if err != nil {
			return nil, fmt.Errorf("authenticate sealed archive: %w", err)
		}
		return decodeBatch(compressed)
	}
	if err := l.checkUnsealedArchiveAllowed(objectKey); err != nil {
		return nil, err
	}
	return decodeBatch(rawData)
}

// checkUnsealedArchiveAllowed reports whether a plaintext archive predates the day this
// vault began sealing, which is the only case in which one is genuine. An archive whose
// object key carries no parsable date is not one this logger wrote.
func (l *Logger) checkUnsealedArchiveAllowed(objectKey string) error {
	if l.sealer == nil {
		return nil
	}
	cutover, known := l.sealer.SealedArchivesFrom()
	if !known {
		return nil
	}
	archiveDay, err := archiveDayFromKey(objectKey)
	if err != nil {
		return fmt.Errorf("%w: %q: %v", ErrUnsealedArchive, objectKey, err)
	}
	if !archiveDay.Before(cutover) {
		return fmt.Errorf("%w: %q is dated %s, cutover %s",
			ErrUnsealedArchive, objectKey,
			archiveDay.Format(archiveDayLayout), cutover.Format(archiveDayLayout),
		)
	}
	return nil
}

// archiveDayFromKey reads the YYYY/MM/DD path components an archive's object key
// carries, as flush writes them.
func archiveDayFromKey(objectKey string) (time.Time, error) {
	rest, found := strings.CutPrefix(objectKey, auditKeyPrefix)
	if !found {
		return time.Time{}, fmt.Errorf("object key lacks the %q prefix", auditKeyPrefix)
	}
	components := strings.Split(rest, "/")
	if len(components) < 4 {
		return time.Time{}, errors.New("object key carries no YYYY/MM/DD date path")
	}
	day, err := time.Parse(archiveDayLayout, strings.Join(components[:3], "-"))
	if err != nil {
		return time.Time{}, fmt.Errorf("object key date path is not a date: %w", err)
	}
	return day.UTC(), nil
}

func decodeBatch(compressed []byte) ([]model.AuditEvent, error) {
	decoder, err := zstd.NewReader(
		nil,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(maxArchiveDecompressedBytes),
	)
	if err != nil {
		return nil, fmt.Errorf("create zstd decoder: %w", err)
	}
	defer decoder.Close()

	plain, err := decoder.DecodeAll(compressed, nil)
	if err != nil {
		return nil, fmt.Errorf("decompress zstd archive: %w", err)
	}

	events := make([]model.AuditEvent, 0)
	scanner := bufio.NewScanner(bytes.NewReader(plain))
	scanner.Buffer(make([]byte, 64*1024), maxScannerLineBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var event model.AuditEvent
		if err := json.Unmarshal(line, &event); err != nil {
			return nil, fmt.Errorf("unmarshal audit event line: %w", err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("scan audit archive: %w", err)
	}
	return events, nil
}

func matchesFilter(event model.AuditEvent, filter model.AuditFilter) bool {
	if !filter.Since.IsZero() && event.Timestamp.Before(filter.Since) {
		return false
	}
	if !filter.Until.IsZero() && event.Timestamp.After(filter.Until) {
		return false
	}
	if filter.Actor != "" && event.ActorID != filter.Actor && event.ActorName != filter.Actor {
		return false
	}
	if filter.Project != "" && event.Project != filter.Project {
		return false
	}
	if filter.Action != "" && event.Action != filter.Action {
		return false
	}
	if filter.Outcome != "" && event.Outcome != filter.Outcome {
		return false
	}
	return true
}

func compareEventsNewestFirst(left, right model.AuditEvent) int {
	if left.Timestamp.After(right.Timestamp) {
		return -1
	}
	if left.Timestamp.Before(right.Timestamp) {
		return 1
	}
	return cmp.Compare(right.ID, left.ID)
}

func allEventsNewerThan(events []model.AuditEvent, limit int, boundary time.Time) bool {
	if len(events) < limit {
		return false
	}
	sorted := append([]model.AuditEvent(nil), events...)
	slices.SortFunc(sorted, compareEventsNewestFirst)
	return sorted[limit-1].Timestamp.After(boundary)
}

func collectRemaining(dateKeys []string, groups map[string][]model.AuditEvent) []model.AuditEvent {
	var remaining []model.AuditEvent
	for _, dayKey := range dateKeys {
		remaining = append(remaining, groups[dayKey]...)
	}
	return remaining
}

func truncateToUTCDay(timestamp time.Time) time.Time {
	utc := timestamp.UTC()
	return time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
}

func parseArchiveDayStart(key string) (time.Time, bool) {
	trimmed := strings.TrimPrefix(key, auditKeyPrefix)
	if len(trimmed) < len("2006/01/02") {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006/01/02", trimmed[:len("2006/01/02")])
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func parseArchiveDayEnd(key string) (time.Time, bool) {
	start, ok := parseArchiveDayStart(key)
	if !ok {
		return time.Time{}, false
	}
	return start.Add(24*time.Hour - time.Nanosecond), true
}

func generateEventID() string {
	return "aud_" + randomHex(12)
}

func randomHex(byteCount int) string {
	buffer := make([]byte, byteCount)
	if _, err := rand.Read(buffer); err != nil {
		return fmt.Sprintf("%x", time.Now().UTC().UnixNano())
	}
	return hex.EncodeToString(buffer)
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	if maxBytes <= 3 {
		return value[:maxBytes]
	}
	cutoff := maxBytes - 3
	for cutoff > 0 && (value[cutoff]&0xC0) == 0x80 {
		cutoff--
	}
	return value[:cutoff] + "..."
}
