// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/config"
)

func TestClassifyLinuxFilesystem(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name            string
		magic           int64
		wantFilesystem  string
		wantClass       SinkStorageClass
		wantVolatile    bool
		wantWarningPart string
	}{
		{
			name:           "tmpfs is volatile",
			magic:          0x01021994,
			wantFilesystem: "tmpfs",
			wantClass:      SinkStorageVolatile,
			wantVolatile:   true,
		},
		{
			name:           "ramfs is volatile",
			magic:          0x858458f6,
			wantFilesystem: "ramfs",
			wantClass:      SinkStorageVolatile,
			wantVolatile:   true,
		},
		{
			name:           "sign-extended 32-bit ramfs magic is volatile",
			magic:          int64(int32(-2054924042)), // 0x858458f6 as int32 on 32-bit Linux
			wantFilesystem: "ramfs",
			wantClass:      SinkStorageVolatile,
			wantVolatile:   true,
		},
		{
			name:            "ext4 is persistent with warning",
			magic:           0xEF53,
			wantFilesystem:  "ext2/ext3/ext4",
			wantClass:       SinkStoragePersistent,
			wantVolatile:    false,
			wantWarningPart: "not tmpfs/ramfs",
		},
		{
			name:            "xfs is persistent with warning",
			magic:           0x58465342,
			wantFilesystem:  "xfs",
			wantClass:       SinkStoragePersistent,
			wantVolatile:    false,
			wantWarningPart: "/run/boveda/",
		},
		{
			name:            "btrfs is persistent",
			magic:           0x9123683E,
			wantFilesystem:  "btrfs",
			wantClass:       SinkStoragePersistent,
			wantVolatile:    false,
			wantWarningPart: "persistent",
		},
		{
			name:            "overlay is persistent",
			magic:           0x794C7630,
			wantFilesystem:  "overlay",
			wantClass:       SinkStoragePersistent,
			wantVolatile:    false,
			wantWarningPart: "tmpfs",
		},
		{
			name:            "unknown magic formats hex and warns",
			magic:           0x12345678,
			wantFilesystem:  "unknown(0x12345678)",
			wantClass:       SinkStoragePersistent,
			wantVolatile:    false,
			wantWarningPart: "tmpfs",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			info := classifyLinuxFilesystem("/var/lib/boveda/token", "/var/lib/boveda", tc.magic)
			assert.Equal(t, "/var/lib/boveda/token", info.Path)
			assert.Equal(t, "/var/lib/boveda", info.InspectedPath)
			assert.Equal(t, tc.wantFilesystem, info.Filesystem)
			assert.Equal(t, tc.wantClass, info.StorageClass)
			assert.Equal(t, tc.wantVolatile, info.Volatile)
			if tc.wantWarningPart == "" {
				assert.Empty(t, info.Warning)
			} else {
				assert.Contains(t, info.Warning, tc.wantWarningPart)
			}
		})
	}
}

func TestClassifyDarwinFilesystem(t *testing.T) {
	t.Parallel()

	ramDiskPlist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>images</key>
	<array>
		<dict>
			<key>image-path</key>
			<string>ram://16384</string>
			<key>image-type</key>
			<string>RAM disk</string>
			<key>system-entities</key>
			<array>
				<dict>
					<key>dev-entry</key>
					<string>/dev/disk4</string>
					<key>mount-point</key>
					<string>/private/var/run/boveda</string>
				</dict>
			</array>
		</dict>
		<dict>
			<key>image-path</key>
			<string>/Users/operator/archive.dmg</string>
			<key>image-type</key>
			<string>UDIF read-only</string>
			<key>system-entities</key>
			<array>
				<dict>
					<key>dev-entry</key>
					<string>/dev/disk6</string>
					<key>mount-point</key>
					<string>/Volumes/ArchiveDMG</string>
				</dict>
			</array>
		</dict>
	</array>
</dict>
</plist>`)

	apfsPhysicalStorePlist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>APFSContainerReference</key>
	<string>disk5</string>
	<key>APFSPhysicalStores</key>
	<array>
		<dict>
			<key>APFSPhysicalStore</key>
			<string>disk4</string>
		</dict>
	</array>
	<key>DeviceNode</key>
	<string>/dev/disk5s1</string>
</dict>
</plist>`)

	t.Run("persistent APFS volume emits actionable macOS warning", func(t *testing.T) {
		t.Parallel()
		info := classifyDarwinFilesystem(
			"/var/run/boveda/app-token",
			"/private/var/run/boveda",
			"apfs",
			"/System/Volumes/Data",
			"/dev/disk3s5",
			ramDiskPlist,
			nil,
		)
		assert.Equal(t, "apfs", info.Filesystem)
		assert.Equal(t, "/System/Volumes/Data", info.MountPoint)
		assert.Equal(t, "/dev/disk3s5", info.MountSource)
		assert.Equal(t, SinkStoragePersistent, info.StorageClass)
		assert.False(t, info.Volatile)
		assert.Contains(t, info.Warning, "persistent disk")
		assert.Contains(t, info.Warning, "Spotlight")
		assert.Contains(t, info.Warning, "hdiutil")
		assert.Contains(t, info.Warning, "backup")
	})

	t.Run("HFS+ RAM disk matched by device entry is volatile", func(t *testing.T) {
		t.Parallel()
		info := classifyDarwinFilesystem(
			"/var/run/boveda/app-token",
			"/private/var/run/boveda",
			"hfs",
			"/private/var/run/boveda",
			"/dev/disk4",
			ramDiskPlist,
			nil,
		)
		assert.Equal(t, "hfs (ram disk)", info.Filesystem)
		assert.Equal(t, SinkStorageVolatile, info.StorageClass)
		assert.True(t, info.Volatile)
		assert.Empty(t, info.Warning)
	})

	t.Run("partitioned HFS+ RAM disk matched by whole disk is volatile", func(t *testing.T) {
		t.Parallel()
		info := classifyDarwinFilesystem(
			"/Volumes/BovedaRAM/app-token",
			"/Volumes/BovedaRAM",
			"hfs",
			"/Volumes/BovedaRAM",
			"/dev/disk4s1",
			ramDiskPlist,
			nil,
		)
		assert.Equal(t, "hfs (ram disk)", info.Filesystem)
		assert.Equal(t, SinkStorageVolatile, info.StorageClass)
		assert.True(t, info.Volatile)
		assert.Empty(t, info.Warning)
	})

	t.Run("APFS synthesized volume backed by RAM disk physical store is volatile", func(t *testing.T) {
		t.Parallel()
		info := classifyDarwinFilesystem(
			"/Volumes/BovedaRAM/app-token",
			"/Volumes/BovedaRAM",
			"apfs",
			"/Volumes/BovedaRAM",
			"/dev/disk5s1",
			ramDiskPlist,
			func(mountSource string) ([]byte, error) {
				assert.Equal(t, "/dev/disk5s1", mountSource)
				return apfsPhysicalStorePlist, nil
			},
		)
		assert.Equal(t, "apfs (ram disk)", info.Filesystem)
		assert.Equal(t, SinkStorageVolatile, info.StorageClass)
		assert.True(t, info.Volatile)
		assert.Empty(t, info.Warning)
	})

	t.Run("file-backed DMG disk image is NOT treated as volatile RAM disk", func(t *testing.T) {
		t.Parallel()
		info := classifyDarwinFilesystem(
			"/Volumes/ArchiveDMG/app-token",
			"/Volumes/ArchiveDMG",
			"hfs",
			"/Volumes/ArchiveDMG",
			"/dev/disk6",
			ramDiskPlist,
			nil,
		)
		assert.Equal(t, "hfs", info.Filesystem)
		assert.Equal(t, SinkStoragePersistent, info.StorageClass)
		assert.False(t, info.Volatile)
		assert.NotEmpty(t, info.Warning)
	})

	t.Run("tmpfs or ramfs filesystem name on darwin is volatile", func(t *testing.T) {
		t.Parallel()
		info := classifyDarwinFilesystem(
			"/var/run/boveda/app-token",
			"/private/var/run/boveda",
			"tmpfs",
			"/private/var/run/boveda",
			"tmpfs",
			nil,
			nil,
		)
		assert.Equal(t, "tmpfs", info.Filesystem)
		assert.Equal(t, SinkStorageVolatile, info.StorageClass)
		assert.True(t, info.Volatile)
		assert.Empty(t, info.Warning)
	})

	t.Run("malformed hdiutil plist falls back gracefully to persistent warning", func(t *testing.T) {
		t.Parallel()
		info := classifyDarwinFilesystem(
			"/var/run/boveda/app-token",
			"/private/var/run/boveda",
			"apfs",
			"/System/Volumes/Data",
			"/dev/disk3s5",
			[]byte("<not-valid-xml"),
			nil,
		)
		assert.Equal(t, "apfs", info.Filesystem)
		assert.Equal(t, SinkStoragePersistent, info.StorageClass)
		assert.False(t, info.Volatile)
		assert.NotEmpty(t, info.Warning)
	})
}

func TestResolveInspectPathWalksToNearestExistingAncestor(t *testing.T) {
	t.Parallel()

	baseDir := t.TempDir()
	nestedSink := filepath.Join(baseDir, "does-not-exist", "deep", "agent-token")

	inspected, err := resolveInspectPath(nestedSink)
	require.NoError(t, err)

	expectedBase, err := filepath.EvalSymlinks(baseDir)
	require.NoError(t, err)
	assert.Equal(t, expectedBase, inspected)
}

func TestInspectSinkFilesystemLiveOS(t *testing.T) {
	t.Parallel()

	sinkPath := filepath.Join(t.TempDir(), "nested", "token")
	info, err := InspectSinkFilesystem(sinkPath)
	require.NoError(t, err)
	assert.Equal(t, sinkPath, info.Path)
	assert.NotEmpty(t, info.InspectedPath)
	assert.NotEmpty(t, info.Filesystem)
	assert.Contains(t, []SinkStorageClass{SinkStorageVolatile, SinkStoragePersistent, SinkStorageUnknown}, info.StorageClass)

	if runtime.GOOS == "linux" {
		if _, statErr := os.Stat("/dev/shm"); statErr == nil {
			shmInfo, shmErr := InspectSinkFilesystem("/dev/shm/boveda-nonexistent/token")
			require.NoError(t, shmErr)
			if shmInfo.Filesystem == "tmpfs" || shmInfo.Filesystem == "ramfs" {
				assert.True(t, shmInfo.Volatile)
				assert.Equal(t, SinkStorageVolatile, shmInfo.StorageClass)
				assert.Empty(t, shmInfo.Warning)
			}
		}
	}
}

func TestBrokerRunLogsSinkFilesystemStartupReport(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		inspector      func(string) (SinkFilesystemInfo, error)
		wantLogLevel   string
		wantLogContain []string
	}{
		{
			name: "volatile tmpfs logs info without warning",
			inspector: func(path string) (SinkFilesystemInfo, error) {
				return SinkFilesystemInfo{
					Path:          path,
					InspectedPath: filepath.Dir(path),
					Filesystem:    "tmpfs",
					StorageClass:  SinkStorageVolatile,
					Volatile:      true,
				}, nil
			},
			wantLogLevel:   "level=INFO",
			wantLogContain: []string{"filesystem=tmpfs", "storage_class=volatile", "volatile=true"},
		},
		{
			name: "persistent disk logs warning with guidance",
			inspector: func(path string) (SinkFilesystemInfo, error) {
				return SinkFilesystemInfo{
					Path:          path,
					InspectedPath: filepath.Dir(path),
					Filesystem:    "apfs",
					MountPoint:    "/System/Volumes/Data",
					StorageClass:  SinkStoragePersistent,
					Volatile:      false,
					Warning:       "token sink is on persistent disk (macOS has no tmpfs)",
				}, nil
			},
			wantLogLevel:   "level=WARN",
			wantLogContain: []string{"persistent disk", "filesystem=apfs", "storage_class=persistent", "volatile=false", "mount_point=/System/Volumes/Data"},
		},
		{
			name: "inspection error logs warning without blocking broker startup",
			inspector: func(path string) (SinkFilesystemInfo, error) {
				return SinkFilesystemInfo{
					Path:         path,
					Filesystem:   "unknown",
					StorageClass: SinkStorageUnknown,
					Volatile:     false,
				}, errors.New("statfs permission denied")
			},
			wantLogLevel:   "level=WARN",
			wantLogContain: []string{"statfs permission denied", "storage_class=unknown", "volatile=false"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sinkPath := filepath.Join(t.TempDir(), "token")
			var logBuffer bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuffer, &slog.HandlerOptions{Level: slog.LevelInfo}))

			written := make(chan struct{}, 1)
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "application/json")
				now := time.Now().UTC()
				_ = json.NewEncoder(writer).Encode(client.TokenResponse{
					AccessToken:  "bvd_tok_never_logged_secret",
					TokenType:    "Bearer",
					ExpiresAt:    now.Add(15 * time.Minute),
					MaxExpiresAt: now.Add(2 * time.Hour),
					IdentityID:   "agent-fs",
					IdentityName: "agent-fs",
				})
				select {
				case written <- struct{}{}:
				default:
				}
			}))
			defer server.Close()

			agentBroker, err := New(config.AgentConfig{
				URL:          server.URL,
				ClientID:     "agent-fs",
				ClientSecret: "bvd_sec_never_logged_secret",
				SinkPath:     sinkPath,
			}, logger, WithHTTPClient(server.Client()), WithSinkInspector(tc.inspector))
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- agentBroker.Run(ctx)
			}()

			select {
			case <-written:
			case <-time.After(3 * time.Second):
				require.FailNow(t, "timed out waiting for broker initial login")
			}

			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				if _, statErr := os.Stat(sinkPath); statErr == nil {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}

			cancel()
			require.NoError(t, <-done)

			logs := logBuffer.String()
			assert.Contains(t, logs, tc.wantLogLevel)
			for _, snippet := range tc.wantLogContain {
				assert.Contains(t, logs, snippet)
			}
			assert.NotContains(t, logs, "bvd_tok_never_logged_secret")
			assert.NotContains(t, logs, "bvd_sec_never_logged_secret")
		})
	}
}

func TestParseApplePlistEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("parses all supported value types", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>str</key><string>hello</string>
	<key>num</key><integer>42</integer>
	<key>flt</key><real>3.5</real>
	<key>yes</key><true/>
	<key>no</key><false/>
	<key>when</key><date>2026-01-01T00:00:00Z</date>
	<key>blob</key><data>YWJj</data>
	<key>list</key><array><string>a</string><integer>2</integer></array>
</dict>
</plist>`)
		parsed, err := parseApplePlist(raw)
		require.NoError(t, err)
		root, ok := parsed.(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "hello", root["str"])
		assert.Equal(t, int64(42), root["num"])
		assert.InDelta(t, float64(3.5), root["flt"], 1e-9)
		assert.Equal(t, true, root["yes"])
		assert.Equal(t, false, root["no"])
		assert.Equal(t, "2026-01-01T00:00:00Z", root["when"])
		assert.Equal(t, "YWJj", root["blob"])
		assert.Equal(t, []any{"a", int64(2)}, root["list"])
	})

	t.Run("rejects key without value before closing dict", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`<plist version="1.0"><dict><key>Orphan</key></dict></plist>`)
		_, err := parseApplePlist(raw)
		require.Error(t, err)
	})

	t.Run("rejects duplicate dict keys", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`<plist version="1.0"><dict><key>Label</key><string>a</string><key>Label</key><string>b</string></dict></plist>`)
		_, err := parseApplePlist(raw)
		require.Error(t, err)
	})
}

func TestResolveInspectPathPreservesLeadingWhitespace(t *testing.T) {
	t.Parallel()

	cwd, err := os.Getwd()
	require.NoError(t, err)
	expectedCWD, err := filepath.EvalSymlinks(cwd)
	require.NoError(t, err)

	// A sinkPath with leading whitespace is treated as a relative path by os.MkdirAll/os.CreateTemp,
	// NOT as /dev/shm/token. resolveInspectPath must inspect the same directory (cwd),
	// not /dev/shm.
	inspected, err := resolveInspectPath(" /dev/shm/token")
	require.NoError(t, err)
	assert.Equal(t, expectedCWD, inspected)
}

func TestAlignDarwinSinkDirectoriesAndTempFile(t *testing.T) {
	t.Parallel()

	t.Run("aligns newly created nested directories under root LaunchDaemon", func(t *testing.T) {
		t.Parallel()
		var chowned []string
		warning, err := alignDarwinSinkDirectories(
			"/var/run/boveda/app",
			[]string{"/var/run/boveda", "/var/run/boveda/app"},
			sinkGroupOps{
				geteuid: func() int { return 0 },
				getegid: func() int { return 501 },
				statUID: func(string) (int, int, bool, error) {
					return 0, 501, true, nil
				},
				lchown: func(path string, uid, gid int) error {
					assert.Equal(t, -1, uid)
					assert.Equal(t, 501, gid)
					chowned = append(chowned, path)
					return nil
				},
			},
		)
		require.NoError(t, err)
		assert.Empty(t, warning)
		assert.Equal(t, []string{"/var/run/boveda", "/var/run/boveda/app"}, chowned)
	})

	t.Run("never chowns pre-existing directory and emits warning when group differs", func(t *testing.T) {
		t.Parallel()
		chownCalled := false
		warning, err := alignDarwinSinkDirectories(
			"/var/run/local-service",
			nil,
			sinkGroupOps{
				geteuid: func() int { return 0 },
				getegid: func() int { return 501 },
				statUID: func(path string) (int, int, bool, error) {
					assert.Equal(t, "/var/run/local-service", path)
					return 0, 0, true, nil
				},
				lchown: func(string, int, int) error {
					chownCalled = true
					return nil
				},
			},
		)
		require.NoError(t, err)
		assert.False(t, chownCalled, "must never chown a pre-existing directory not created by the broker")
		assert.Contains(t, warning, "/var/run/local-service")
		assert.Contains(t, warning, "gid 0")
		assert.Contains(t, warning, "501")
	})

	t.Run("pre-existing directory with matching reader group emits no warning and no chown", func(t *testing.T) {
		t.Parallel()
		chownCalled := false
		warning, err := alignDarwinSinkDirectories(
			"/var/run/boveda",
			nil,
			sinkGroupOps{
				geteuid: func() int { return 0 },
				getegid: func() int { return 501 },
				statUID: func(string) (int, int, bool, error) {
					return 0, 501, true, nil
				},
				lchown: func(string, int, int) error {
					chownCalled = true
					return nil
				},
			},
		)
		require.NoError(t, err)
		assert.False(t, chownCalled)
		assert.Empty(t, warning)
	})

	t.Run("does not chown protected system directories like /var/run or /tmp", func(t *testing.T) {
		t.Parallel()
		var chowned []string
		for _, protected := range []string{"/", "/tmp", "/var/run", "/private/var/run"} {
			warning, err := alignDarwinSinkDirectories(
				protected,
				[]string{protected},
				sinkGroupOps{
					geteuid: func() int { return 0 },
					getegid: func() int { return 501 },
					statUID: func(string) (int, int, bool, error) {
						return 0, 0, true, nil
					},
					lchown: func(path string, _, _ int) error {
						chowned = append(chowned, path)
						return nil
					},
				},
			)
			require.NoError(t, err)
			assert.Empty(t, warning)
		}
		assert.Empty(t, chowned)
	})

	t.Run("egid 0 (wheel, e.g. sudo --once) never overwrites existing reader group", func(t *testing.T) {
		t.Parallel()
		chownCalled := false
		warning, err := alignDarwinSinkDirectories(
			"/var/run/boveda",
			[]string{"/var/run/boveda"},
			sinkGroupOps{
				geteuid: func() int { return 0 },
				getegid: func() int { return 0 },
				statUID: func(string) (int, int, bool, error) {
					return 0, 501, true, nil
				},
				lchown: func(string, int, int) error {
					chownCalled = true
					return nil
				},
			},
		)
		require.NoError(t, err)
		assert.Empty(t, warning)
		assert.False(t, chownCalled)
	})

	t.Run("root lchown error fails closed while non-root is best-effort", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("operation not permitted")

		_, err := alignDarwinSinkDirectories(
			"/var/run/boveda",
			[]string{"/var/run/boveda"},
			sinkGroupOps{
				geteuid: func() int { return 0 },
				getegid: func() int { return 501 },
				statUID: func(string) (int, int, bool, error) { return 0, 0, true, nil },
				lchown:  func(string, int, int) error { return boom },
			},
		)
		require.ErrorIs(t, err, boom)

		warning, err := alignDarwinSinkDirectories(
			"/var/run/boveda",
			[]string{"/var/run/boveda"},
			sinkGroupOps{
				geteuid: func() int { return 502 },
				getegid: func() int { return 501 },
				statUID: func(string) (int, int, bool, error) { return 502, 0, true, nil },
				lchown:  func(string, int, int) error { return boom },
			},
		)
		require.NoError(t, err)
		assert.Empty(t, warning)
	})

	t.Run("aligns temp sink file group when inherited group differs from egid", func(t *testing.T) {
		t.Parallel()
		gotUID, gotGID := 0, 0
		err := alignDarwinTempSinkFile(0, 501, 0, func(uid, gid int) error {
			gotUID, gotGID = uid, gid
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, -1, gotUID)
		assert.Equal(t, 501, gotGID)

		// Matching GID or egid == 0 is a no-op.
		called := false
		require.NoError(t, alignDarwinTempSinkFile(0, 501, 501, func(int, int) error {
			called = true
			return nil
		}))
		require.NoError(t, alignDarwinTempSinkFile(0, 0, 501, func(int, int) error {
			called = true
			return nil
		}))
		assert.False(t, called)
	})
}

func TestMkdirAllTracked(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	nested := filepath.Join(base, "a", "b", "c")

	created, err := mkdirAllTracked(nested, 0o750)
	require.NoError(t, err)
	assert.Equal(t, []string{
		filepath.Join(base, "a"),
		filepath.Join(base, "a", "b"),
		filepath.Join(base, "a", "b", "c"),
	}, created)

	// Calling again on the now-existing directory returns empty (nothing newly created).
	createdAgain, err := mkdirAllTracked(nested, 0o750)
	require.NoError(t, err)
	assert.Empty(t, createdAgain)

	// Existing regular file fails cleanly instead of returning created dirs.
	filePath := filepath.Join(base, "not-a-dir")
	require.NoError(t, os.WriteFile(filePath, []byte("x"), 0o600))
	_, err = mkdirAllTracked(filePath, 0o750)
	require.Error(t, err)
}
