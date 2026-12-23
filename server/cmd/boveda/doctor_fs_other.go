// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package main

import (
	"errors"
	"os"
	"strings"
)

type doctorPathRequirement int

const (
	doctorPathPrivateFile doctorPathRequirement = iota
	doctorPathConfigFile
	doctorPathPrivateDir
	doctorPathBrokerSinkFile
	doctorPathBrokerSinkDir
)

type doctorPathInspection struct {
	Exists         bool
	Status         doctorCheckStatus
	ReasonCode     string
	UID            uint32
	GID            uint32
	HasOwnerIDs    bool
	Mode           os.FileMode
	ACLChecked     bool
	ACLUnavailable bool
}

func inspectDoctorPath(path string, _ doctorPathRequirement, _ string, _ *uint32) doctorPathInspection {
	if strings.TrimSpace(path) == "" {
		return doctorPathInspection{
			Status:     doctorStatusUnknown,
			ReasonCode: "acl_inspection_unavailable",
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doctorPathInspection{
				Exists:     false,
				Status:     doctorStatusPass,
				ReasonCode: "path_absent",
			}
		}
		return doctorPathInspection{
			Status:     doctorStatusUnknown,
			ReasonCode: "acl_inspection_unavailable",
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return doctorPathInspection{
			Exists:     true,
			Status:     doctorStatusFail,
			ReasonCode: "unsafe_symlink",
		}
	}
	return doctorPathInspection{
		Exists:         true,
		Status:         doctorStatusUnknown,
		ReasonCode:     "acl_inspection_unavailable",
		ACLUnavailable: true,
	}
}

func readDoctorRegularFileNoFollow(path string, maxBytes int64) ([]byte, bool, string) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, "path_absent"
		}
		return nil, true, "file_unreadable"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, true, "unsafe_symlink"
	}
	if !info.Mode().IsRegular() {
		return nil, true, "unsafe_file_type"
	}
	if info.Size() > maxBytes {
		return nil, true, "file_too_large"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, true, "file_unreadable"
	}
	return data, true, ""
}
