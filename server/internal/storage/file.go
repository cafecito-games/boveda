// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package storage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	fileStoreDirMode  = 0o700
	fileStoreFileMode = 0o600
	tempFilePrefix    = ".boveda-tmp-"
)

// FileStore persists objects as files on a local filesystem with atomic writes and path traversal checks.
type FileStore struct {
	rootDirectory  string
	baseDirectory  string
	prefix         string
	maxObjectBytes int64
}

// FileOption customizes a FileStore instance.
type FileOption func(*FileStore)

// WithFileMaxObjectBytes bounds how many bytes a single Get will read. Values of zero
// or less select DefaultMaxObjectBytes.
func WithFileMaxObjectBytes(limit int64) FileOption {
	return func(store *FileStore) {
		store.maxObjectBytes = resolveMaxObjectBytes(limit)
	}
}

// NewFileStore creates a FileStore rooted at rootDirectory with an optional logical prefix.
func NewFileStore(rootDirectory, prefix string, options ...FileOption) (*FileStore, error) {
	if strings.TrimSpace(rootDirectory) == "" {
		return nil, errors.New("file storage root directory is required")
	}
	normalizedPrefix, err := normalizeStorePrefix(prefix)
	if err != nil {
		return nil, err
	}

	absoluteRoot, err := filepath.Abs(rootDirectory)
	if err != nil {
		return nil, fmt.Errorf("resolve file storage root directory %q: %w", rootDirectory, err)
	}
	if err := os.MkdirAll(absoluteRoot, fileStoreDirMode); err != nil {
		return nil, fmt.Errorf("create file storage root directory %q: %w", absoluteRoot, err)
	}

	baseDirectory := absoluteRoot
	if normalizedPrefix != "" {
		baseDirectory = filepath.Join(absoluteRoot, filepath.FromSlash(normalizedPrefix))
	}

	store := &FileStore{
		rootDirectory:  absoluteRoot,
		baseDirectory:  baseDirectory,
		prefix:         normalizedPrefix,
		maxObjectBytes: DefaultMaxObjectBytes,
	}
	for _, option := range options {
		if option != nil {
			option(store)
		}
	}
	return store, nil
}

// Driver returns "file".
func (f *FileStore) Driver() string {
	return "file"
}

// Bucket returns an empty string because FileStore is not bucket-backed.
func (f *FileStore) Bucket() string {
	return ""
}

// Prefix returns the configured store prefix.
func (f *FileStore) Prefix() string {
	return f.prefix
}

// Get reads the bytes for key from disk, returning ErrObjectNotFound if the file does not exist.
func (f *FileStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	targetPath, err := f.resolveObjectPath(key)
	if err != nil {
		return nil, err
	}

	file, err := os.Open(targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrObjectNotFound
		}
		return nil, fmt.Errorf("read storage object %q: %w", key, err)
	}
	defer func() { _ = file.Close() }()

	limit := resolveMaxObjectBytes(f.maxObjectBytes)
	// Read one byte past the limit so an oversized object is reported without
	// buffering all of it.
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read storage object %q: %w", key, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrObjectTooLarge, key, limit)
	}
	return data, nil
}

// Put writes data atomically to key using a temporary file with mode 0600 followed by rename.
func (f *FileStore) Put(ctx context.Context, key string, data []byte, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	targetPath, err := f.resolveObjectPath(key)
	if err != nil {
		return err
	}

	parentDirectory := filepath.Dir(targetPath)
	if err := os.MkdirAll(parentDirectory, fileStoreDirMode); err != nil {
		return fmt.Errorf("create parent directory for %q: %w", key, err)
	}

	tempFile, err := os.CreateTemp(parentDirectory, tempFilePrefix+"*")
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", key, err)
	}
	tempPath := tempFile.Name()
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			_ = tempFile.Close()
			_ = os.Remove(tempPath)
		}
	}()

	if err := tempFile.Chmod(fileStoreFileMode); err != nil {
		return fmt.Errorf("chmod temp file for %q: %w", key, err)
	}
	if len(data) > 0 {
		if _, err := tempFile.Write(data); err != nil {
			return fmt.Errorf("write temp file for %q: %w", key, err)
		}
	}
	if err := tempFile.Sync(); err != nil {
		return fmt.Errorf("sync temp file for %q: %w", key, err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temp file for %q: %w", key, err)
	}

	if err := os.Rename(tempPath, targetPath); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", key, err)
	}
	cleanupTemp = false
	return nil
}

// Delete removes key from disk if present.
func (f *FileStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	targetPath, err := f.resolveObjectPath(key)
	if err != nil {
		return err
	}

	if err := os.Remove(targetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete storage object %q: %w", key, err)
	}
	return nil
}

// List walks stored files matching prefix and returns them sorted lexicographically by Key.
func (f *FileStore) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalizedPrefix, err := normalizeListPrefix(prefix)
	if err != nil {
		return nil, err
	}

	if _, err := os.Stat(f.baseDirectory); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []ObjectInfo{}, nil
		}
		return nil, fmt.Errorf("stat file storage directory: %w", err)
	}

	var results []ObjectInfo
	walkErr := filepath.WalkDir(f.baseDirectory, func(currentPath string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if entry.IsDir() {
			return nil
		}
		if strings.HasPrefix(entry.Name(), tempFilePrefix) {
			return nil
		}

		relativePath, err := filepath.Rel(f.baseDirectory, currentPath)
		if err != nil {
			return err
		}
		logicalKey := filepath.ToSlash(relativePath)
		if normalizedPrefix != "" && !strings.HasPrefix(logicalKey, normalizedPrefix) {
			return nil
		}

		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		results = append(results, ObjectInfo{
			Key:          logicalKey,
			Size:         info.Size(),
			LastModified: info.ModTime().UTC(),
		})
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("list storage objects under %q: %w", prefix, walkErr)
	}

	slices.SortFunc(results, func(left, right ObjectInfo) int {
		return cmp.Compare(left.Key, right.Key)
	})
	return results, nil
}

// Ping verifies that the root storage directory exists and is accessible.
func (f *FileStore) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(f.rootDirectory)
	if err != nil {
		return fmt.Errorf("ping file storage %q: %w", f.rootDirectory, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("file storage root %q is not a directory", f.rootDirectory)
	}
	return nil
}

func (f *FileStore) resolveObjectPath(key string) (string, error) {
	normalizedKey, err := normalizeObjectKey(key)
	if err != nil {
		return "", err
	}

	joined := filepath.Join(f.baseDirectory, filepath.FromSlash(normalizedKey))
	cleaned := filepath.Clean(joined)

	relative, err := filepath.Rel(f.baseDirectory, cleaned)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", fmt.Errorf("storage object key %q escapes storage root", key)
	}
	return cleaned, nil
}
