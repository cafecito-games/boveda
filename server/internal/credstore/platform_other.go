// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !darwin && !linux && !windows

package credstore

func defaultOSBackends(Options) []Backend {
	return nil
}
