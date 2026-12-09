// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package credstore

func defaultOSBackends(options Options) []Backend {
	return []Backend{
		NewWinCredBackend(options.ServiceName),
	}
}
