// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build darwin

package main

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDoctorNativeDarwinACLInspection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	filePath := filepath.Join(dir, "profiles.json")
	require.NoError(t, os.WriteFile(filePath, []byte(`{"profiles":{}}`), 0o600))

	// Clean 0600 file with no extended ACL passes.
	clean := inspectDoctorPath(filePath, doctorPathPrivateFile, "", nil)
	assert.Equal(t, doctorStatusPass, clean.Status)
	assert.True(t, clean.ACLChecked)

	// Attach a real macOS extended ACL granting read to everyone; mode remains 0600,
	// so only native ACL inspection catches it.
	if out, err := exec.Command("/bin/chmod", "+a", "group:everyone allow read", filePath).CombinedOutput(); err != nil {
		t.Skipf("filesystem does not support macOS ACLs (%v: %s)", err, string(out))
	}

	unsafe := inspectDoctorPath(filePath, doctorPathPrivateFile, "", nil)
	assert.Equal(t, doctorStatusFail, unsafe.Status)
	assert.Equal(t, "unsafe_acl", unsafe.ReasonCode)

	// Broker sink with matching --broker-group read-only ACL passes, write ACL fails.
	grp, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	require.NoError(t, err)

	sinkFile := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(sinkFile, []byte("tok"), 0o600))
	require.NoError(t, exec.Command("/bin/chmod", "+a", "group:"+grp.Name+" allow read", sinkFile).Run())

	brokerRO := inspectDoctorPath(sinkFile, doctorPathBrokerSinkFile, grp.Name, nil)
	assert.Equal(t, doctorStatusPass, brokerRO.Status)
	assert.True(t, brokerRO.ACLChecked)

	require.NoError(t, exec.Command("/bin/chmod", "+a", "group:"+grp.Name+" allow write", sinkFile).Run())
	brokerRW := inspectDoctorPath(sinkFile, doctorPathBrokerSinkFile, grp.Name, nil)
	assert.Equal(t, doctorStatusFail, brokerRW.Status)
	assert.Equal(t, "broker_sink_unsafe_acl", brokerRW.ReasonCode)
}
