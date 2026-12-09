// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build darwin

package credstore

func defaultOSBackends(options Options) []Backend {
	return []Backend{
		NewKeychainBackend(options.ServiceName),
	}
}
