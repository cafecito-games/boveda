// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package storage

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"
)

type memoryObject struct {
	data         []byte
	contentType  string
	lastModified time.Time
	etag         string
}

// MemoryStore is a thread-safe in-memory Store implementation for testing and ephemeral deployments.
type MemoryStore struct {
	mu      sync.RWMutex
	prefix  string
	objects map[string]memoryObject
}

// NewMemoryStore creates an empty MemoryStore reporting the given logical prefix.
func NewMemoryStore(prefix string) *MemoryStore {
	return &MemoryStore{
		prefix:  strings.Trim(strings.TrimSpace(prefix), "/"),
		objects: make(map[string]memoryObject),
	}
}

// Driver returns "memory".
func (m *MemoryStore) Driver() string {
	return "memory"
}

// Bucket returns an empty string because MemoryStore is not bucket-backed.
func (m *MemoryStore) Bucket() string {
	return ""
}

// Prefix returns the configured store prefix.
func (m *MemoryStore) Prefix() string {
	return m.prefix
}

// Get returns a defensive copy of the bytes stored under key, or ErrObjectNotFound if absent.
func (m *MemoryStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalizedKey, err := normalizeObjectKey(key)
	if err != nil {
		return nil, err
	}

	m.mu.RLock()
	object, ok := m.objects[normalizedKey]
	if !ok {
		m.mu.RUnlock()
		return nil, ErrObjectNotFound
	}
	copied := bytes.Clone(object.data)
	m.mu.RUnlock()
	if copied == nil {
		copied = []byte{}
	}
	return copied, nil
}

// Put stores a defensive copy of data under key.
func (m *MemoryStore) Put(ctx context.Context, key string, data []byte, contentType string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	normalizedKey, err := normalizeObjectKey(key)
	if err != nil {
		return err
	}

	copied := bytes.Clone(data)
	if copied == nil {
		copied = []byte{}
	}
	sum := sha256.Sum256(copied)

	m.mu.Lock()
	m.objects[normalizedKey] = memoryObject{
		data:         copied,
		contentType:  contentType,
		lastModified: time.Now().UTC(),
		etag:         hex.EncodeToString(sum[:]),
	}
	m.mu.Unlock()
	return nil
}

// Delete removes key from memory if present.
func (m *MemoryStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	normalizedKey, err := normalizeObjectKey(key)
	if err != nil {
		return err
	}

	m.mu.Lock()
	delete(m.objects, normalizedKey)
	m.mu.Unlock()
	return nil
}

// List returns metadata for all objects whose key starts with prefix, sorted lexicographically by Key.
func (m *MemoryStore) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalizedPrefix, err := normalizeListPrefix(prefix)
	if err != nil {
		return nil, err
	}

	m.mu.RLock()
	results := make([]ObjectInfo, 0, len(m.objects))
	for key, object := range m.objects {
		if normalizedPrefix != "" && !strings.HasPrefix(key, normalizedPrefix) {
			continue
		}
		results = append(results, ObjectInfo{
			Key:          key,
			Size:         int64(len(object.data)),
			LastModified: object.lastModified,
			ETag:         object.etag,
		})
	}
	m.mu.RUnlock()

	slices.SortFunc(results, func(left, right ObjectInfo) int {
		return cmp.Compare(left.Key, right.Key)
	})
	return results, nil
}

// Ping verifies context liveness for the in-memory store.
func (m *MemoryStore) Ping(ctx context.Context) error {
	return ctx.Err()
}
