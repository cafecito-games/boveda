// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestAgentAccessAndOperationWireEnumParity(t *testing.T) {
	t.Parallel()

	// Independent literal wire fixtures so spelling regressions are caught even if
	// model and SDK constants drift together.
	expectedAgentAccess := []string{
		"metadata",
		"read",
		"write",
		"read_write",
	}
	expectedOperations := []string{
		"folder.list",
		"folder.create",
		"folder.delete",
		"secret.list",
		"secret.list_values",
		"secret.read",
		"secret.put",
		"secret.delete",
		"secret.versions",
		"secret.versions_values",
		"secret.rollback",
		"admin",
	}

	// Verify model single source of truth matches literals.
	modelCeilings := make([]string, 0, len(model.AllAgentAccessValues()))
	for _, value := range model.AllAgentAccessValues() {
		modelCeilings = append(modelCeilings, string(value))
		assert.True(t, client.ValidAgentAccess(string(value)), "SDK must accept model ceiling %q", value)
	}
	assert.Equal(t, expectedAgentAccess, modelCeilings)

	modelOps := make([]string, 0, len(model.AllOperationSpecs()))
	for _, spec := range model.AllOperationSpecs() {
		modelOps = append(modelOps, string(spec.Operation))
		assert.True(t, client.ValidOperation(string(spec.Operation)), "SDK must accept model operation %q", spec.Operation)
	}
	assert.Equal(t, expectedOperations, modelOps)

	// Verify SDK constants match literals.
	sdkCeilings := []string{
		client.AgentAccessMetadata,
		client.AgentAccessRead,
		client.AgentAccessWrite,
		client.AgentAccessReadWrite,
	}
	assert.Equal(t, expectedAgentAccess, sdkCeilings)

	sdkOps := []string{
		client.OperationFolderList,
		client.OperationFolderCreate,
		client.OperationFolderDelete,
		client.OperationSecretList,
		client.OperationSecretListValues,
		client.OperationSecretRead,
		client.OperationSecretPut,
		client.OperationSecretDelete,
		client.OperationSecretVersions,
		client.OperationSecretVersionsValues,
		client.OperationSecretRollback,
		client.OperationAdmin,
	}
	assert.Equal(t, expectedOperations, sdkOps)
	assert.Equal(t, "agent_access", string(model.CapabilityAgentAccess))
	assert.Equal(t, "agent_access", client.CapabilityAgentAccess)

	// Verify both committed OpenAPI specifications mirror the exact wire enums and strip token_generation.
	readSchema := func(file string) map[string]struct {
		Properties map[string]struct {
			Enum []string `yaml:"enum"`
		} `yaml:"properties"`
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "api", file))
		require.NoError(t, err)
		var doc struct {
			Components struct {
				Schemas map[string]struct {
					Properties map[string]struct {
						Enum []string `yaml:"enum"`
					} `yaml:"properties"`
				} `yaml:"schemas"`
			} `yaml:"components"`
		}
		require.NoError(t, yaml.Unmarshal(raw, &doc))
		return doc.Components.Schemas
	}

	workloadSchemas := readSchema("workload.openapi.yaml")
	assert.Equal(t, expectedAgentAccess, workloadSchemas["WhoAmIResponse"].Properties["agent_access"].Enum)
	assert.Contains(t, workloadSchemas["HealthResponse"].Properties, "capabilities")

	adminSchemas := readSchema("admin.openapi.yaml")
	assert.Equal(t, expectedAgentAccess, adminSchemas["Identity"].Properties["agent_access"].Enum)
	assert.NotContains(t, adminSchemas["Identity"].Properties, "token_generation")
	assert.Equal(t, expectedAgentAccess, adminSchemas["CreateIdentityRequest"].Properties["agent_access"].Enum)
	assert.Equal(t, expectedAgentAccess, adminSchemas["UpdateIdentityRequest"].Properties["agent_access"].Enum)
	assert.Equal(t, expectedAgentAccess, adminSchemas["PolicyCheckResponse"].Properties["agent_access"].Enum)
	assert.Equal(t, expectedOperations, adminSchemas["PolicyCheckRequest"].Properties["operation"].Enum)
	assert.Equal(t, expectedOperations, adminSchemas["PolicyCheckResponse"].Properties["operation"].Enum)
	assert.Contains(t, adminSchemas["VaultStatusResponse"].Properties, "capabilities")
}
