// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build linux

package credstore

func defaultOSBackends(options Options) []Backend {
	return []Backend{
		NewSecretServiceBackend(options.ServiceName),
		NewKWalletBackend(),
	}
}
