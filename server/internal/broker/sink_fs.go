// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package broker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SinkStorageClass classifies the backing filesystem of a broker token sink path.
type SinkStorageClass string

const (
	// SinkStorageVolatile indicates the sink directory is confirmed memory-backed
	// (e.g. Linux tmpfs/ramfs or a macOS hdiutil RAM disk).
	SinkStorageVolatile SinkStorageClass = "volatile"
	// SinkStoragePersistent indicates the sink directory is backed by persistent disk storage.
	SinkStoragePersistent SinkStorageClass = "persistent"
	// SinkStorageUnknown indicates the backing filesystem could not be classified on this platform or path.
	SinkStorageUnknown SinkStorageClass = "unknown"
)

// SinkFilesystemInfo describes the backing filesystem for a broker token sink path.
type SinkFilesystemInfo struct {
	Path          string           `json:"path"`
	InspectedPath string           `json:"inspected_path"`
	Filesystem    string           `json:"filesystem"`
	MountPoint    string           `json:"mount_point,omitempty"`
	MountSource   string           `json:"mount_source,omitempty"`
	StorageClass  SinkStorageClass `json:"storage_class"`
	Volatile      bool             `json:"volatile"`
	Warning       string           `json:"warning,omitempty"`
}

// InspectSinkFilesystem inspects the backing filesystem for sinkPath (walking up
// to the nearest existing ancestor directory if the sink directory does not yet exist).
func InspectSinkFilesystem(sinkPath string) (SinkFilesystemInfo, error) {
	inspectedPath, err := resolveInspectPath(sinkPath)
	if err != nil {
		return SinkFilesystemInfo{
			Path:         sinkPath,
			Filesystem:   "unknown",
			StorageClass: SinkStorageUnknown,
			Volatile:     false,
			Warning:      "could not inspect token sink backing filesystem; unable to confirm whether short-lived tokens are stored in volatile memory",
		}, err
	}
	return inspectSinkFilesystemOS(sinkPath, inspectedPath)
}

// InspectSinkFilesystem inspects the backing filesystem for this broker's configured SinkPath.
func (b *Broker) InspectSinkFilesystem() (SinkFilesystemInfo, error) {
	inspector := b.sinkInspector
	if inspector == nil {
		inspector = InspectSinkFilesystem
	}
	return inspector(b.config.SinkPath)
}

// LogSinkFilesystem inspects the broker's configured SinkPath and logs the backing
// filesystem type, storage class, and any persistence warning without failing startup.
func (b *Broker) LogSinkFilesystem(ctx context.Context) SinkFilesystemInfo {
	info, err := b.InspectSinkFilesystem()
	if info.Path == "" {
		info.Path = b.config.SinkPath
	}
	if info.Filesystem == "" {
		info.Filesystem = "unknown"
	}
	if info.StorageClass == "" {
		if info.Volatile {
			info.StorageClass = SinkStorageVolatile
		} else {
			info.StorageClass = SinkStorageUnknown
		}
	}

	attrs := []any{
		"sink_path", info.Path,
		"filesystem", info.Filesystem,
		"storage_class", string(info.StorageClass),
		"volatile", info.Volatile,
	}
	if info.InspectedPath != "" {
		attrs = append(attrs, "inspected_path", info.InspectedPath)
	}
	if info.MountPoint != "" {
		attrs = append(attrs, "mount_point", info.MountPoint)
	}
	if info.MountSource != "" {
		attrs = append(attrs, "mount_source", info.MountSource)
	}
	if err != nil {
		attrs = append(attrs, "error", err)
	}

	if info.Volatile {
		b.logger.InfoContext(ctx, "token sink backing filesystem is memory-backed", attrs...)
		return info
	}

	warning := info.Warning
	if warning == "" {
		if err != nil {
			warning = "could not inspect token sink backing filesystem; unable to confirm whether short-lived tokens are stored in volatile memory"
		} else {
			warning = "token sink is not on a confirmed memory-backed filesystem; short-lived tokens may persist on disk"
		}
	}
	info.Warning = warning
	b.logger.WarnContext(ctx, warning, attrs...)
	return info
}

func resolveInspectPath(sinkPath string) (string, error) {
	if strings.TrimSpace(sinkPath) == "" {
		return "", errors.New("sink path is empty")
	}

	// Preserve sinkPath verbatim (do not trim whitespace) so inspection checks the
	// exact directory that writeSinkAtomicFile will create and write into.
	absPath, err := filepath.Abs(sinkPath)
	if err != nil {
		absPath = filepath.Clean(sinkPath)
	}

	candidate := filepath.Dir(absPath)
	for {
		_, statErr := os.Stat(candidate)
		if statErr == nil {
			if resolved, evalErr := filepath.EvalSymlinks(candidate); evalErr == nil {
				return resolved, nil
			}
			return candidate, nil
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return candidate, nil
		}
		parent := filepath.Dir(candidate)
		if parent == candidate {
			return candidate, statErr
		}
		candidate = parent
	}
}

const (
	linuxTmpfsMagic    uint64 = 0x01021994
	linuxRamfsMagic    uint64 = 0x858458f6
	linuxExtSuperMagic uint64 = 0xEF53
	linuxXFSSuperMagic uint64 = 0x58465342
	linuxBtrfsMagic    uint64 = 0x9123683E
	linuxZFSMagic      uint64 = 0x2FC12FC1
	linuxOverlayMagic  uint64 = 0x794C7630
	linuxFuseMagic     uint64 = 0x65735546
	linuxNFSMagic      uint64 = 0x6969
	linuxSquashfsMagic uint64 = 0x73717368
	linuxF2FSMagic     uint64 = 0xF2F52010
	linuxMSDOSMagic    uint64 = 0x4d44
	linuxBcachefsMagic uint64 = 0xca451a4e
	linuxEcryptfsMagic uint64 = 0xf15f
	linux9PMagic       uint64 = 0x01021997
)

func classifyLinuxFilesystem(sinkPath, inspectedPath string, fsType int64) SinkFilesystemInfo {
	magic := uint64(uint32(fsType))
	fsName := linuxFilesystemName(magic)

	info := SinkFilesystemInfo{
		Path:          sinkPath,
		InspectedPath: inspectedPath,
		Filesystem:    fsName,
	}

	if magic == linuxTmpfsMagic || magic == linuxRamfsMagic {
		info.StorageClass = SinkStorageVolatile
		info.Volatile = true
		return info
	}

	info.StorageClass = SinkStoragePersistent
	info.Volatile = false
	info.Warning = fmt.Sprintf(
		"token sink %q is on %s (persistent storage, not tmpfs/ramfs); short-lived tokens may persist across crashes or backups — move sink_path onto a tmpfs mount such as /run/boveda/",
		sinkPath,
		fsName,
	)
	return info
}

func linuxFilesystemName(magic uint64) string {
	switch magic {
	case linuxTmpfsMagic:
		return "tmpfs"
	case linuxRamfsMagic:
		return "ramfs"
	case linuxExtSuperMagic:
		return "ext2/ext3/ext4"
	case linuxXFSSuperMagic:
		return "xfs"
	case linuxBtrfsMagic:
		return "btrfs"
	case linuxZFSMagic:
		return "zfs"
	case linuxOverlayMagic:
		return "overlay"
	case linuxFuseMagic:
		return "fuse"
	case linuxNFSMagic:
		return "nfs"
	case linuxSquashfsMagic:
		return "squashfs"
	case linuxF2FSMagic:
		return "f2fs"
	case linuxMSDOSMagic:
		return "vfat"
	case linuxBcachefsMagic:
		return "bcachefs"
	case linuxEcryptfsMagic:
		return "ecryptfs"
	case linux9PMagic:
		return "9p"
	default:
		return fmt.Sprintf("unknown(0x%x)", magic)
	}
}

type darwinRAMDiskSet struct {
	wholeDisks  map[string]bool
	mountPoints map[string]bool
}

func (s darwinRAMDiskSet) empty() bool {
	return len(s.wholeDisks) == 0 && len(s.mountPoints) == 0
}

func (s darwinRAMDiskSet) matches(mountPoint, mountSource string) bool {
	if normalizedMount := normalizeDarwinMountPoint(mountPoint); normalizedMount != "" && s.mountPoints[normalizedMount] {
		return true
	}
	if wholeDisk := normalizeDarwinWholeDisk(mountSource); wholeDisk != "" && s.wholeDisks[wholeDisk] {
		return true
	}
	return false
}

func classifyDarwinFilesystem(
	sinkPath string,
	inspectedPath string,
	fsTypeName string,
	mountPoint string,
	mountSource string,
	hdiutilPlist []byte,
	fetchDiskutilPlist func(mountSource string) ([]byte, error),
) SinkFilesystemInfo {
	fsName := strings.TrimSpace(fsTypeName)
	if fsName == "" {
		fsName = "unknown"
	}

	info := SinkFilesystemInfo{
		Path:          sinkPath,
		InspectedPath: inspectedPath,
		Filesystem:    fsName,
		MountPoint:    strings.TrimSpace(mountPoint),
		MountSource:   strings.TrimSpace(mountSource),
	}

	lowerFS := strings.ToLower(fsName)
	if lowerFS == "tmpfs" || lowerFS == "ramfs" {
		info.StorageClass = SinkStorageVolatile
		info.Volatile = true
		return info
	}

	ramDisks := parseHDIUtilRAMDisks(hdiutilPlist)
	if !ramDisks.empty() {
		if ramDisks.matches(info.MountPoint, info.MountSource) {
			info.Filesystem = fsName + " (ram disk)"
			info.StorageClass = SinkStorageVolatile
			info.Volatile = true
			return info
		}

		// APFS RAM disks synthesize a container volume (e.g. /dev/disk5s1) backed by
		// a ram:// physical store (e.g. disk4). Query diskutil only when at least one
		// RAM disk is attached and the mount source wasn't matched directly.
		if lowerFS == "apfs" && fetchDiskutilPlist != nil && info.MountSource != "" {
			if diskutilPlist, err := fetchDiskutilPlist(info.MountSource); err == nil {
				for _, store := range parseDiskutilAPFSPhysicalStores(diskutilPlist) {
					if wholeDisk := normalizeDarwinWholeDisk(store); wholeDisk != "" && ramDisks.wholeDisks[wholeDisk] {
						info.Filesystem = fsName + " (ram disk)"
						info.StorageClass = SinkStorageVolatile
						info.Volatile = true
						return info
					}
				}
			}
		}
	}

	info.StorageClass = SinkStoragePersistent
	info.Volatile = false
	info.Warning = fmt.Sprintf(
		"token sink %q is on %s (persistent disk; macOS has no tmpfs) — short-lived tokens can survive crashes, Time Machine backups, and Spotlight indexing unless mounted on a RAM disk created with `hdiutil attach -nomount ram://<blocks>` (see server/configs/launchd/README.md)",
		sinkPath,
		fsName,
	)
	return info
}

func parseHDIUtilRAMDisks(plistBytes []byte) darwinRAMDiskSet {
	set := darwinRAMDiskSet{
		wholeDisks:  make(map[string]bool),
		mountPoints: make(map[string]bool),
	}
	if len(plistBytes) == 0 {
		return set
	}

	parsed, err := parseApplePlist(plistBytes)
	if err != nil {
		return set
	}
	root, ok := parsed.(map[string]any)
	if !ok {
		return set
	}
	images, ok := root["images"].([]any)
	if !ok {
		return set
	}

	for _, rawImage := range images {
		image, ok := rawImage.(map[string]any)
		if !ok {
			continue
		}
		imagePath, _ := image["image-path"].(string)
		imageType, _ := image["image-type"].(string)
		isRAMDisk := strings.HasPrefix(strings.ToLower(strings.TrimSpace(imagePath)), "ram://") ||
			strings.EqualFold(strings.TrimSpace(imageType), "ram disk")
		if !isRAMDisk {
			continue
		}

		entities, ok := image["system-entities"].([]any)
		if !ok {
			continue
		}
		for _, rawEntity := range entities {
			entity, ok := rawEntity.(map[string]any)
			if !ok {
				continue
			}
			if devEntry, ok := entity["dev-entry"].(string); ok {
				if wholeDisk := normalizeDarwinWholeDisk(devEntry); wholeDisk != "" {
					set.wholeDisks[wholeDisk] = true
				}
			}
			if mountPoint, ok := entity["mount-point"].(string); ok {
				if normalizedMount := normalizeDarwinMountPoint(mountPoint); normalizedMount != "" {
					set.mountPoints[normalizedMount] = true
				}
			}
		}
	}
	return set
}

func parseDiskutilAPFSPhysicalStores(plistBytes []byte) []string {
	if len(plistBytes) == 0 {
		return nil
	}
	parsed, err := parseApplePlist(plistBytes)
	if err != nil {
		return nil
	}
	root, ok := parsed.(map[string]any)
	if !ok {
		return nil
	}
	rawStores, ok := root["APFSPhysicalStores"].([]any)
	if !ok {
		return nil
	}
	stores := make([]string, 0, len(rawStores))
	for _, entry := range rawStores {
		storeDict, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if store, ok := storeDict["APFSPhysicalStore"].(string); ok && strings.TrimSpace(store) != "" {
			stores = append(stores, strings.TrimSpace(store))
		}
	}
	return stores
}

func normalizeDarwinWholeDisk(device string) string {
	trimmed := strings.TrimSpace(device)
	trimmed = strings.TrimPrefix(trimmed, "/dev/")
	if strings.HasPrefix(trimmed, "rdisk") {
		trimmed = strings.TrimPrefix(trimmed, "r")
	}
	if !strings.HasPrefix(trimmed, "disk") {
		return ""
	}
	rest := strings.TrimPrefix(trimmed, "disk")
	if rest == "" {
		return ""
	}
	digitCount := 0
	for digitCount < len(rest) && rest[digitCount] >= '0' && rest[digitCount] <= '9' {
		digitCount++
	}
	if digitCount == 0 {
		return ""
	}
	if digitCount < len(rest) && rest[digitCount] != 's' {
		return ""
	}
	return "disk" + rest[:digitCount]
}

func normalizeDarwinMountPoint(mountPoint string) string {
	trimmed := strings.TrimSpace(mountPoint)
	if trimmed == "" {
		return ""
	}
	cleaned := filepath.Clean(trimmed)
	if strings.HasPrefix(cleaned, "/private/var/") || cleaned == "/private/var" ||
		strings.HasPrefix(cleaned, "/private/tmp/") || cleaned == "/private/tmp" {
		cleaned = strings.TrimPrefix(cleaned, "/private")
	}
	return cleaned
}
