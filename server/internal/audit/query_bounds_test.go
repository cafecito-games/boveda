// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// archiveDays records one event per UTC day ending at endDay and flushes them, so the
// store holds one archive object per day. It returns the logger used to write them.
func archiveDays(t *testing.T, store *memoryBlobStore, endDay time.Time, dayCount int) {
	t.Helper()

	writer := NewLogger(store, dayCount+1, time.Hour, dayCount+1, WithArchiveSealer(newTestArchiveSealer(t)))
	for dayOffset := range dayCount {
		day := endDay.AddDate(0, 0, -dayOffset)
		writer.Record(model.AuditEvent{
			ID:        fmt.Sprintf("evt-%03d", dayOffset),
			Timestamp: time.Date(day.Year(), day.Month(), day.Day(), 12, 0, 0, 0, time.UTC),
			ActorID:   "id-ci",
			ActorName: "uzir-ci",
			Project:   "uzirctl",
			Action:    "secret.read",
			Outcome:   "allow",
		})
	}
	require.NoError(t, writer.Flush(context.Background()))

	keys, err := store.ListKeys(context.Background(), auditKeyPrefix)
	require.NoError(t, err)
	require.Len(t, keys, dayCount, "expected one archive per day")
	store.resetCallCounters()
}

// TestQueryBoundsArchiveScanAndReportsTruncation pins that a selective filter with no
// time bounds no longer reads every archive object ever written. The filter matches
// nothing, so the limit-based early exit can never fire; only an explicit object budget
// keeps the request bounded.
func TestQueryBoundsArchiveScanAndReportsTruncation(t *testing.T) {
	t.Parallel()

	const dayCount = maxArchiveObjectsPerQuery + 120

	store := newMemoryBlobStore()
	endDay := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	archiveDays(t, store, endDay, dayCount)

	reader := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))
	result, err := reader.QueryPage(context.Background(), model.AuditFilter{Actor: "no-such-actor"})
	require.NoError(t, err)

	assert.Empty(t, result.Events, "filter matches no event")
	assert.LessOrEqual(t, store.getCallCount(), maxArchiveObjectsPerQuery,
		"archive scan must stay within its object budget rather than reading all %d archives", dayCount)
	assert.True(t, result.Truncated, "a scan stopped by the object budget is truncated")

	// The cursor is day-aligned: it is the end of the newest day that was not examined,
	// so continuing from it neither skips nor repeats an archive.
	expectedNextUntil := endDay.AddDate(0, 0, -maxArchiveObjectsPerQuery).Add(24*time.Hour - time.Nanosecond)
	assert.True(t, result.NextUntil.Equal(expectedNextUntil),
		"expected cursor %s, got %s", expectedNextUntil, result.NextUntil)
}

// TestQueryPagingCoversEveryArchiveWithoutGaps walks the truncation cursor to the end and
// requires that the pages together cover every archived event exactly once. A bounded
// scan is only acceptable if the caller can still reach the whole history.
func TestQueryPagingCoversEveryArchiveWithoutGaps(t *testing.T) {
	t.Parallel()

	const dayCount = maxArchiveObjectsPerQuery + 120

	store := newMemoryBlobStore()
	endDay := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	archiveDays(t, store, endDay, dayCount)

	reader := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))

	seenIDs := make(map[string]int)
	filter := model.AuditFilter{Limit: maxQueryLimit}
	for page := 0; ; page++ {
		require.Less(t, page, 10, "paging failed to terminate")

		result, err := reader.QueryPage(context.Background(), filter)
		require.NoError(t, err)
		for _, event := range result.Events {
			seenIDs[event.ID]++
		}
		if !result.Truncated {
			break
		}
		require.False(t, result.NextUntil.IsZero(), "a truncated page must carry a cursor")
		filter.Until = result.NextUntil
	}

	assert.Len(t, seenIDs, dayCount, "every archived event must appear across the pages")
	for id, count := range seenIDs {
		assert.Equal(t, 1, count, "event %s appeared on more than one page", id)
	}
}

// TestQueryPrunesByDayPrefixForOpenEndedSince pins that an open-ended `since` within the
// per-day window lists only the day prefixes it needs, instead of listing the whole
// audit prefix and filtering afterwards.
func TestQueryPrunesByDayPrefixForOpenEndedSince(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	today := truncateToUTCDay(time.Now())
	archiveDays(t, store, today, 6)

	reader := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(newTestArchiveSealer(t)))
	result, err := reader.QueryPage(context.Background(), model.AuditFilter{
		Since: today.AddDate(0, 0, -3),
	})
	require.NoError(t, err)
	assert.Len(t, result.Events, 4, "four days inclusive of today")

	prefixes := store.listPrefixes()
	require.NotEmpty(t, prefixes)
	for _, prefix := range prefixes {
		assert.NotEqual(t, auditKeyPrefix, prefix,
			"an open-ended since must not list the whole audit prefix")
		assert.True(t, strings.HasPrefix(prefix, auditKeyPrefix) && len(prefix) > len(auditKeyPrefix),
			"expected a day prefix, got %q", prefix)
	}
}

// putArchive writes one sealed archive at key, so a test can place an archive whose
// contents do not follow from the normal flush path.
func putArchive(t *testing.T, store *memoryBlobStore, sealer ArchiveSealer, key string, events []model.AuditEvent) {
	t.Helper()

	compressed, err := encodeBatch(events)
	require.NoError(t, err)
	sealed, err := sealer.SealArchive(key, compressed)
	require.NoError(t, err)
	require.NoError(t, store.Put(context.Background(), key, sealed, sealedAuditContentType))
}

// TestPagingCursorNeverSkipsEventsDroppedByTheLimit pins the invariant that matters most
// for an audit trail: the cursor must never jump past events this page dropped.
//
// A single busy UTC day can itself hold more archives than the object budget. That day is
// examined unconditionally, so the very next boundary sees the budget already spent while
// the result limit is filled by events newer than everything remaining. Checking the
// limit short-circuit before the budget is what keeps the page honest: it ends the scan
// as complete instead of handing back a cursor older than the events it just dropped.
func TestPagingCursorNeverSkipsEventsDroppedByTheLimit(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	sealer := newTestArchiveSealer(t)
	busyDay := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	// One very busy day, wider than the object budget on its own.
	for index := range maxArchiveObjectsPerQuery + 5 {
		key := fmt.Sprintf("%s%s/%s-%012d.jsonl.zst.enc",
			auditKeyPrefix, busyDay.Format("2006/01/02"), busyDay.Format("20060102T150405Z"), index)
		putArchive(t, store, sealer, key, []model.AuditEvent{{
			ID:        fmt.Sprintf("evt-busy-%03d", index),
			Timestamp: busyDay.Add(time.Duration(index) * time.Second),
			ActorID:   "id-ci",
			ActorName: "uzir-ci",
			Project:   "uzirctl",
			Action:    "secret.read",
			Outcome:   "allow",
		}})
	}
	// Older days that a cursor could wrongly jump to.
	for dayOffset := 1; dayOffset <= 3; dayOffset++ {
		day := busyDay.AddDate(0, 0, -dayOffset)
		key := fmt.Sprintf("%s%s/%s-%012d.jsonl.zst.enc",
			auditKeyPrefix, day.Format("2006/01/02"), day.Format("20060102T150405Z"), dayOffset)
		putArchive(t, store, sealer, key, []model.AuditEvent{{
			ID:        fmt.Sprintf("evt-older-%03d", dayOffset),
			Timestamp: day.Add(12 * time.Hour),
			ActorID:   "id-ci",
			ActorName: "uzir-ci",
			Project:   "uzirctl",
			Action:    "secret.read",
			Outcome:   "allow",
		}})
	}

	reader := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(sealer))
	result, err := reader.QueryPage(context.Background(), model.AuditFilter{Limit: 2})
	require.NoError(t, err)
	require.Len(t, result.Events, 2, "the page is cut to the limit")

	// The two newest events both come from the busy day.
	assert.Equal(t, "evt-busy-260", result.Events[0].ID)
	assert.Equal(t, "evt-busy-259", result.Events[1].ID)

	oldestReturned := result.Events[len(result.Events)-1].Timestamp
	if result.Truncated {
		assert.False(t, result.NextUntil.Before(oldestReturned),
			"cursor %s is older than the oldest returned event %s, so every event in between is skipped",
			result.NextUntil, oldestReturned)
	}
}

// cancellationProbeStore fails one archive read while another is still in flight, so a
// test can observe which error a concurrent fetch reports.
type cancellationProbeStore struct {
	*memoryBlobStore
	failKey    string
	slowKey    string
	failCalled chan struct{}
}

var errProbeStorageFailure = errors.New("s3: 503 service unavailable")

func (s *cancellationProbeStore) Get(ctx context.Context, key string) ([]byte, error) {
	switch key {
	case s.failKey:
		close(s.failCalled)
		return nil, errProbeStorageFailure
	case s.slowKey:
		// Stay in flight until the sibling read has failed and cancelled the shared
		// fetch context, which is the moment this read would record a cancellation.
		select {
		case <-s.failCalled:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return s.memoryBlobStore.Get(ctx, key)
		}
	}
	return s.memoryBlobStore.Get(ctx, key)
}

// TestConcurrentFetchReportsStorageFailureNotSiblingCancellation pins error precedence in
// the concurrent fetch. A failing read cancels its siblings, so those siblings record a
// cancellation of their own. Reporting one of those would hand the caller a 499 and, with
// cancellation excluded from telemetry capture, make a genuine storage fault invisible --
// the exact blindness this issue is about.
func TestConcurrentFetchReportsStorageFailureNotSiblingCancellation(t *testing.T) {
	t.Parallel()

	day := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	sealer := newTestArchiveSealer(t)
	backing := newMemoryBlobStore()

	// Keys are read newest-first, which for one day is descending order, so the slow
	// read takes the lower index and would be found first by an index-ordered scan.
	slowKey := fmt.Sprintf("%s%s/%s-zzzzzzzzzzzz.jsonl.zst.enc", auditKeyPrefix, day.Format("2006/01/02"), day.Format("20060102T150405Z"))
	failKey := fmt.Sprintf("%s%s/%s-aaaaaaaaaaaa.jsonl.zst.enc", auditKeyPrefix, day.Format("2006/01/02"), day.Format("20060102T150405Z"))
	for index, key := range []string{slowKey, failKey} {
		putArchive(t, backing, sealer, key, []model.AuditEvent{{
			ID:        fmt.Sprintf("evt-%d", index),
			Timestamp: day.Add(time.Duration(index) * time.Minute),
			Action:    "secret.read",
			Outcome:   "allow",
		}})
	}

	store := &cancellationProbeStore{
		memoryBlobStore: backing,
		failKey:         failKey,
		slowKey:         slowKey,
		failCalled:      make(chan struct{}),
	}

	reader := NewLogger(store, 10, time.Hour, 100, WithArchiveSealer(sealer))
	_, err := reader.QueryPage(context.Background(), model.AuditFilter{})

	require.Error(t, err)
	require.ErrorIs(t, err, errProbeStorageFailure, "the genuine storage failure must be reported")
	assert.NotErrorIs(t, err, context.Canceled,
		"a sibling's induced cancellation must not mask the storage failure")
}

// TestPagingDoesNotRepeatRingEventsFromUnreadDays pins that following the cursor returns
// each event exactly once. Ring events are merged in before the archive scan regardless of
// their day, so an event still in the ring from a day the budget never reached would
// otherwise be returned on this page and again on the next one.
func TestPagingDoesNotRepeatRingEventsFromUnreadDays(t *testing.T) {
	t.Parallel()

	store := newMemoryBlobStore()
	sealer := newTestArchiveSealer(t)
	busyDay := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	olderDay := busyDay.AddDate(0, 0, -1)

	// A day wide enough to exhaust the object budget on its own, holding no match.
	for index := range maxArchiveObjectsPerQuery + 5 {
		key := fmt.Sprintf("%s%s/%s-%012d.jsonl.zst.enc",
			auditKeyPrefix, busyDay.Format("2006/01/02"), busyDay.Format("20060102T150405Z"), index)
		putArchive(t, store, sealer, key, []model.AuditEvent{{
			ID:        fmt.Sprintf("evt-busy-%03d", index),
			Timestamp: busyDay.Add(time.Duration(index) * time.Second),
			ActorName: "someone-else",
			Action:    "secret.read",
			Outcome:   "allow",
		}})
	}
	// The only matching event lives on an older day the scan will not reach.
	matchingEvent := model.AuditEvent{
		ID:        "evt-matching",
		Timestamp: olderDay.Add(12 * time.Hour),
		ActorName: "uzir-ci",
		Action:    "secret.read",
		Outcome:   "allow",
	}
	olderKey := fmt.Sprintf("%s%s/%s-000000000000.jsonl.zst.enc",
		auditKeyPrefix, olderDay.Format("2006/01/02"), olderDay.Format("20060102T150405Z"))
	putArchive(t, store, sealer, olderKey, []model.AuditEvent{matchingEvent})

	// The same event is also still live in the ring, as it would be on a real server.
	reader := NewLogger(store, 2000, time.Hour, 5000, WithArchiveSealer(sealer))
	reader.Record(matchingEvent)

	seenCounts := make(map[string]int)
	filter := model.AuditFilter{Actor: "uzir-ci", Limit: maxQueryLimit}
	for page := 0; ; page++ {
		require.Less(t, page, 5, "paging failed to terminate")

		result, err := reader.QueryPage(context.Background(), filter)
		require.NoError(t, err)
		for _, event := range result.Events {
			seenCounts[event.ID]++
		}
		if !result.Truncated {
			break
		}
		require.False(t, result.NextUntil.IsZero(), "a truncated page must carry a cursor")
		filter.Until = result.NextUntil
	}

	assert.Equal(t, 1, seenCounts["evt-matching"],
		"the matching event must appear exactly once across the pages, got %d", seenCounts["evt-matching"])
}
