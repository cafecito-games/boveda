// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !windows

package credstore

type stubWinCredAPI struct{}

func defaultWinCredAPI() winCredAPI {
	return stubWinCredAPI{}
}

func (stubWinCredAPI) Available() (bool, string) {
	return false, "Windows Credential Manager is only available on Windows"
}

func (stubWinCredAPI) Read(string) ([]byte, error) {
	return nil, ErrUnavailable
}

func (stubWinCredAPI) Write(string, string, string, []byte) error {
	return ErrUnavailable
}

func (stubWinCredAPI) Delete(string) error {
	return ErrUnavailable
}
