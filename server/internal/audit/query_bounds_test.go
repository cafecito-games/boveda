// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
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
