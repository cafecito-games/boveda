// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/config"
)

// ErrObjectNotFound is returned when a requested object key does not exist in storage.
var ErrObjectNotFound = errors.New("storage object not found")

// ErrObjectTooLarge is returned when a stored object exceeds the configured read limit.
var ErrObjectTooLarge = errors.New("storage object exceeds the configured size limit")

// DefaultMaxObjectBytes bounds how many bytes a single Get will buffer when the
// configuration does not set storage.max_object_bytes.
const DefaultMaxObjectBytes int64 = 64 << 20 // 64 MiB

func resolveMaxObjectBytes(configured int64) int64 {
	if configured <= 0 {
		return DefaultMaxObjectBytes
	}
	return configured
}

// ObjectInfo describes metadata for a stored object returned by List.
type ObjectInfo struct {
	Key          string
	Size         int64
	LastModified time.Time
	ETag         string
}

// Store abstracts durable encrypted blob persistence over S3, local files, or memory.
type Store interface {
	Driver() string
	Bucket() string
	Prefix() string
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, data []byte, contentType string) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]ObjectInfo, error)
	Ping(ctx context.Context) error
}

// NewFromConfig constructs a Store implementation matching cfg.Driver.
func NewFromConfig(cfg config.StorageConfig) (Store, error) {
	switch strings.TrimSpace(cfg.Driver) {
	case "", "s3":
		return NewS3Store(cfg)
	case "file":
		return NewFileStore(cfg.FileDir, cfg.Prefix, WithFileMaxObjectBytes(cfg.MaxObjectBytes))
	case "memory":
		return NewMemoryStore(cfg.Prefix), nil
	default:
		return nil, fmt.Errorf("unsupported storage driver %q", cfg.Driver)
	}
}

func normalizeObjectKey(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("storage object key cannot be empty")
	}
	if strings.ContainsRune(raw, '\\') || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("storage object key %q contains disallowed characters", raw)
	}
	trimmed := strings.TrimPrefix(raw, "/")
	if trimmed == "" || strings.HasSuffix(trimmed, "/") {
		return "", fmt.Errorf("invalid storage object key %q", raw)
	}
	for segment := range strings.SplitSeq(trimmed, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("storage object key %q contains invalid path segment %q", raw, segment)
		}
	}
	return trimmed, nil
}

func normalizeListPrefix(raw string) (string, error) {
	if raw == "" || raw == "/" {
		return "", nil
	}
	if strings.ContainsRune(raw, '\\') || strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("storage list prefix %q contains disallowed characters", raw)
	}
	trimmed := strings.TrimPrefix(raw, "/")
	hasTrailingSlash := strings.HasSuffix(trimmed, "/")
	cleanBody := strings.TrimSuffix(trimmed, "/")
	if cleanBody == "" {
		return "", nil
	}
	for segment := range strings.SplitSeq(cleanBody, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("storage list prefix %q contains invalid path segment %q", raw, segment)
		}
	}
	if hasTrailingSlash {
		return cleanBody + "/", nil
	}
	return cleanBody, nil
}

func normalizeStorePrefix(raw string) (string, error) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, '\\') || strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("storage prefix %q contains disallowed characters", raw)
	}
	for segment := range strings.SplitSeq(trimmed, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("storage prefix %q contains invalid path segment %q", raw, segment)
		}
	}
	return trimmed, nil
}
