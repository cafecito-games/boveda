// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"

	"github.com/cafecito-games/boveda/internal/model"
	"github.com/cafecito-games/boveda/internal/storage"
)

type instrumentedStore struct {
	inner     storage.Store
	telemetry *Telemetry
	logger    *slog.Logger
}

// WrapStore wraps a storage.Store with Observe spans, latency/throughput metrics,
// and structured error logging. Object keys are bucketed into low-cardinality
// categories so secret names and hashes are never emitted as metric dimensions.
func WrapStore(store storage.Store, tel *Telemetry, logger *slog.Logger) storage.Store {
	if store == nil {
		return nil
	}
	if !tel.Enabled() && logger == nil {
		return store
	}
	return &instrumentedStore{
		inner:     store,
		telemetry: tel,
		logger:    logger,
	}
}

func (s *instrumentedStore) Driver() string { return s.inner.Driver() }
func (s *instrumentedStore) Bucket() string { return s.inner.Bucket() }
func (s *instrumentedStore) Prefix() string { return s.inner.Prefix() }

func (s *instrumentedStore) Get(ctx context.Context, key string) ([]byte, error) {
	category := classifyStorageKey(key)
	started := time.Now()
	spanCtx, span := s.telemetry.StartSpan(ctx, "storage.get", "storage", observe.Attributes{
		"storage.driver":   s.inner.Driver(),
		"storage.category": category,
	})

	data, err := s.inner.Get(spanCtx, key)
	durationMs := float64(time.Since(started)) / float64(time.Millisecond)
	result, spanStatus := classifyStorageOutcome(err)
	if err == nil {
		span.SetAttribute("storage.bytes", int64(len(data)))
		s.telemetry.RecordDistribution(spanCtx, "boveda.storage.bytes", float64(len(data)), "byte", observe.Attributes{
			"driver":    s.inner.Driver(),
			"operation": "get",
			"category":  category,
		})
	}
	s.finishOperation(spanCtx, span, "get", category, result, spanStatus, durationMs, err)
	return data, err
}

func (s *instrumentedStore) Put(ctx context.Context, key string, data []byte, contentType string) error {
	category := classifyStorageKey(key)
	started := time.Now()
	spanCtx, span := s.telemetry.StartSpan(ctx, "storage.put", "storage", observe.Attributes{
		"storage.driver":   s.inner.Driver(),
		"storage.category": category,
		"storage.bytes":    int64(len(data)),
	})

	err := s.inner.Put(spanCtx, key, data, contentType)
	durationMs := float64(time.Since(started)) / float64(time.Millisecond)
	result, spanStatus := classifyStorageOutcome(err)
	if err == nil {
		s.telemetry.RecordDistribution(spanCtx, "boveda.storage.bytes", float64(len(data)), "byte", observe.Attributes{
			"driver":    s.inner.Driver(),
			"operation": "put",
			"category":  category,
		})
	}
	s.finishOperation(spanCtx, span, "put", category, result, spanStatus, durationMs, err)
	return err
}

func (s *instrumentedStore) Delete(ctx context.Context, key string) error {
	category := classifyStorageKey(key)
	started := time.Now()
	spanCtx, span := s.telemetry.StartSpan(ctx, "storage.delete", "storage", observe.Attributes{
		"storage.driver":   s.inner.Driver(),
		"storage.category": category,
	})

	err := s.inner.Delete(spanCtx, key)
	durationMs := float64(time.Since(started)) / float64(time.Millisecond)
	result, spanStatus := classifyStorageOutcome(err)
	s.finishOperation(spanCtx, span, "delete", category, result, spanStatus, durationMs, err)
	return err
}

func (s *instrumentedStore) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	category := classifyStorageKey(prefix)
	started := time.Now()
	spanCtx, span := s.telemetry.StartSpan(ctx, "storage.list", "storage", observe.Attributes{
		"storage.driver":   s.inner.Driver(),
		"storage.category": category,
	})

	objects, err := s.inner.List(spanCtx, prefix)
	durationMs := float64(time.Since(started)) / float64(time.Millisecond)
	result, spanStatus := classifyStorageOutcome(err)
	if err == nil {
		span.SetAttribute("storage.object_count", int64(len(objects)))
	}
	s.finishOperation(spanCtx, span, "list", category, result, spanStatus, durationMs, err)
	return objects, err
}

func (s *instrumentedStore) Ping(ctx context.Context) error {
	started := time.Now()
	spanCtx, span := s.telemetry.StartSpan(ctx, "storage.ping", "storage", observe.Attributes{
		"storage.driver": s.inner.Driver(),
	})

	err := s.inner.Ping(spanCtx)
	durationMs := float64(time.Since(started)) / float64(time.Millisecond)
	result, spanStatus := classifyStorageOutcome(err)
	s.finishOperation(spanCtx, span, "ping", "health", result, spanStatus, durationMs, err)
	return err
}

func (s *instrumentedStore) finishOperation(
	ctx context.Context,
	span SpanHandle,
	operation string,
	category string,
	result string,
	spanStatus observe.SpanStatus,
	durationMs float64,
	err error,
) {
	driver := s.inner.Driver()
	span.SetAttribute("storage.result", result)
	span.End(spanStatus)

	s.telemetry.RecordCounter(ctx, "boveda.storage.operations", 1, observe.Attributes{
		"driver":    driver,
		"operation": operation,
		"category":  category,
		"result":    result,
	})
	s.telemetry.RecordDistribution(ctx, "boveda.storage.operation.duration_ms", durationMs, "millisecond", observe.Attributes{
		"driver":    driver,
		"operation": operation,
		"result":    result,
	})

	if err != nil && !errors.Is(err, storage.ErrObjectNotFound) {
		if s.logger != nil {
			s.logger.ErrorContext(ctx, "storage operation failed",
				slog.String("driver", driver),
				slog.String("operation", operation),
				slog.String("category", category),
				slog.Float64("duration_ms", durationMs),
				slog.String("error", SanitizeText(err.Error())),
			)
		}
		s.telemetry.CaptureError(ctx, err, map[string]string{
			"component": "storage",
			"driver":    driver,
			"operation": operation,
			"category":  category,
		}, "")
	}
}

func classifyStorageOutcome(err error) (string, observe.SpanStatus) {
	switch {
	case err == nil:
		return "ok", observe.SpanStatusOK
	case errors.Is(err, storage.ErrObjectNotFound):
		return "not_found", observe.SpanStatusOK
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", observe.SpanStatusDeadlineExceeded
	case errors.Is(err, context.Canceled):
		return "canceled", observe.SpanStatusCanceled
	default:
		return "error", observe.SpanStatusInternalError
	}
}

func classifyStorageKey(key string) string {
	trimmed := strings.TrimPrefix(strings.TrimSpace(key), "/")
	switch {
	case trimmed == model.KeyringObjectKey:
		return "keyring"
	case trimmed == model.RevocationsObjectKey:
		return "revocations"
	case strings.HasPrefix(trimmed, "vault/identities/"):
		return "identity"
	case strings.HasPrefix(trimmed, "vault/projects/") && strings.HasSuffix(trimmed, "/meta.enc"):
		return "project_meta"
	case strings.HasPrefix(trimmed, "vault/projects/") && strings.Contains(trimmed, "/secrets/"):
		return "secret"
	case strings.HasPrefix(trimmed, "audit/"):
		return "audit"
	case strings.HasPrefix(trimmed, "vault/"):
		return "vault"
	default:
		return "other"
	}
}
