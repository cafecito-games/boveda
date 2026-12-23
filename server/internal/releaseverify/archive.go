// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxArchiveFileBytes  int64 = 256 * 1024 * 1024
	maxArchiveTotalBytes int64 = 512 * 1024 * 1024
)

// InspectAndExtractBinary validates every entry in archivePath before placing
// the extracted binary at destinationPath. It rejects symlinks, hardlinks,
// special files, directory traversal, absolute paths, duplicate entries, and
// oversized payloads, leaving destinationPath untouched on any failure.
func InspectAndExtractBinary(archivePath, format, expectedBinary, destinationPath string) (string, error) {
	if err := validateSafeFilename(expectedBinary); err != nil {
		return "", fmt.Errorf("invalid expected binary name: %w", err)
	}

	switch format {
	case "tar.gz":
		return extractFromTarGz(archivePath, expectedBinary, destinationPath)
	case "zip":
		return extractFromZip(archivePath, expectedBinary, destinationPath)
	default:
		return "", fmt.Errorf("unsupported archive format %q", format)
	}
}

func extractFromTarGz(archivePath, expectedBinary, destinationPath string) (string, error) {
	file, err := os.Open(archivePath)
	if err != nil {
		return "", fmt.Errorf("open tar.gz archive %q: %w", archivePath, err)
	}
	defer func() {
		_ = file.Close()
	}()

	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return "", fmt.Errorf("open gzip stream %q: %w", archivePath, err)
	}
	defer func() {
		_ = gzipReader.Close()
	}()

	tarReader := tar.NewReader(gzipReader)
	seenEntries := make(map[string]struct{})
	var totalBytes int64
	var stagedTempPath string
	var binaryDigest string
	cleanupTemp := true
	defer func() {
		if cleanupTemp && stagedTempPath != "" {
			_ = os.Remove(stagedTempPath)
		}
	}()

	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read tar entry from %q: %w", archivePath, err)
		}

		// Ignore PAX metadata headers (handled by archive/tar automatically,
		// but guard explicitly against anything except regular files).
		if header.Typeflag == tar.TypeXHeader || header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return "", fmt.Errorf("unsafe tar entry %q with non-regular type %d", header.Name, header.Typeflag)
		}
		if err := validateArchiveEntryName(header.Name); err != nil {
			return "", fmt.Errorf("unsafe tar entry %q: %w", header.Name, err)
		}
		if _, duplicate := seenEntries[header.Name]; duplicate {
			return "", fmt.Errorf("duplicate tar entry %q", header.Name)
		}
		seenEntries[header.Name] = struct{}{}

		if header.Size < 0 || header.Size > maxArchiveFileBytes {
			return "", fmt.Errorf("tar entry %q size %d exceeds allowed limit", header.Name, header.Size)
		}
		totalBytes += header.Size
		if totalBytes > maxArchiveTotalBytes {
			return "", fmt.Errorf("archive %q uncompressed size exceeds allowed limit", archivePath)
		}

		if header.Name == expectedBinary {
			tempPath, digest, err := streamEntryToTempFile(
				filepath.Dir(destinationPath),
				io.LimitReader(tarReader, maxArchiveFileBytes+1),
				header.Size,
			)
			if err != nil {
				return "", fmt.Errorf("extract %q from %q: %w", expectedBinary, archivePath, err)
			}
			stagedTempPath = tempPath
			binaryDigest = digest
			continue
		}

		// Drain non-target entries within size limits to confirm stream integrity.
		written, err := io.Copy(io.Discard, io.LimitReader(tarReader, maxArchiveFileBytes+1))
		if err != nil {
			return "", fmt.Errorf("read tar entry %q: %w", header.Name, err)
		}
		if written > maxArchiveFileBytes {
			return "", fmt.Errorf("tar entry %q exceeded size limit while reading", header.Name)
		}
	}

	if stagedTempPath == "" {
		return "", fmt.Errorf("archive %q does not contain expected binary %q", archivePath, expectedBinary)
	}
	if err := os.Rename(stagedTempPath, destinationPath); err != nil {
		return "", fmt.Errorf("move extracted binary to %q: %w", destinationPath, err)
	}
	cleanupTemp = false
	return binaryDigest, nil
}

func extractFromZip(archivePath, expectedBinary, destinationPath string) (string, error) {
	zipReader, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", fmt.Errorf("open zip archive %q: %w", archivePath, err)
	}
	defer func() {
		_ = zipReader.Close()
	}()

	seenEntries := make(map[string]struct{}, len(zipReader.File))
	var totalBytes int64
	var targetEntry *zip.File

	for _, entry := range zipReader.File {
		mode := entry.Mode()
		if mode&os.ModeSymlink != 0 {
			return "", fmt.Errorf("unsafe zip entry %q is a symlink", entry.Name)
		}
		if entry.FileInfo().IsDir() || !mode.IsRegular() {
			return "", fmt.Errorf("unsafe zip entry %q is not a regular file", entry.Name)
		}
		if err := validateArchiveEntryName(entry.Name); err != nil {
			return "", fmt.Errorf("unsafe zip entry %q: %w", entry.Name, err)
		}
		if _, duplicate := seenEntries[entry.Name]; duplicate {
			return "", fmt.Errorf("duplicate zip entry %q", entry.Name)
		}
		seenEntries[entry.Name] = struct{}{}

		if entry.UncompressedSize64 > uint64(maxArchiveFileBytes) {
			return "", fmt.Errorf("zip entry %q size %d exceeds allowed limit", entry.Name, entry.UncompressedSize64)
		}
		totalBytes += int64(entry.UncompressedSize64)
		if totalBytes > maxArchiveTotalBytes {
			return "", fmt.Errorf("zip archive %q uncompressed size exceeds allowed limit", archivePath)
		}

		if entry.Name == expectedBinary {
			targetEntry = entry
		}
	}

	if targetEntry == nil {
		return "", fmt.Errorf("zip archive %q does not contain expected binary %q", archivePath, expectedBinary)
	}

	entryReader, err := targetEntry.Open()
	if err != nil {
		return "", fmt.Errorf("open zip entry %q: %w", expectedBinary, err)
	}
	defer func() {
		_ = entryReader.Close()
	}()

	tempPath, digest, err := streamEntryToTempFile(
		filepath.Dir(destinationPath),
		io.LimitReader(entryReader, maxArchiveFileBytes+1),
		int64(targetEntry.UncompressedSize64),
	)
	if err != nil {
		return "", fmt.Errorf("extract %q from %q: %w", expectedBinary, archivePath, err)
	}
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			_ = os.Remove(tempPath)
		}
	}()

	if err := os.Rename(tempPath, destinationPath); err != nil {
		return "", fmt.Errorf("move extracted binary to %q: %w", destinationPath, err)
	}
	cleanupTemp = false
	return digest, nil
}

func streamEntryToTempFile(directory string, reader io.Reader, expectedSize int64) (string, string, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", "", fmt.Errorf("create extraction directory %q: %w", directory, err)
	}
	tempFile, err := os.CreateTemp(directory, ".boveda-extract-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp extraction file: %w", err)
	}
	tempPath := tempFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()

	if err := tempFile.Chmod(0o755); err != nil {
		_ = tempFile.Close()
		return "", "", fmt.Errorf("chmod extracted binary: %w", err)
	}

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tempFile, hasher), reader)
	if err != nil {
		_ = tempFile.Close()
		return "", "", err
	}
	if written > maxArchiveFileBytes {
		_ = tempFile.Close()
		return "", "", errors.New("extracted binary exceeded allowed size limit")
	}
	if expectedSize >= 0 && written != expectedSize {
		_ = tempFile.Close()
		return "", "", fmt.Errorf("extracted binary size %d does not match archive header size %d", written, expectedSize)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return "", "", err
	}
	if err := tempFile.Close(); err != nil {
		return "", "", err
	}
	cleanup = false
	return tempPath, hex.EncodeToString(hasher.Sum(nil)), nil
}

func validateArchiveEntryName(name string) error {
	if name == "" {
		return errors.New("empty entry name")
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return errors.New("absolute path not allowed")
	}
	if len(name) >= 2 && name[1] == ':' {
		return errors.New("drive-prefixed path not allowed")
	}
	if strings.ContainsAny(name, "/\\\x00\r\n") {
		return errors.New("nested path or control characters not allowed")
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return errors.New("path traversal not allowed")
	}
	return nil
}
