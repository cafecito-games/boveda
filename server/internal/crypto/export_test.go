// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package crypto

import "context"

// AcquireArgon2SlotForTest reserves one Argon2id concurrency slot for tests.
func AcquireArgon2SlotForTest(ctx context.Context) error {
	return acquireArgon2Slot(ctx)
}

// ReleaseArgon2SlotForTest returns one Argon2id concurrency slot reserved by a test.
func ReleaseArgon2SlotForTest() {
	releaseArgon2Slot()
}

// MaxRetainedDEKGenerationsForTest exposes the retention bound so tests can drive the
// keyring up to it without hard-coding the value.
const MaxRetainedDEKGenerationsForTest = maxRetainedDEKGenerations
