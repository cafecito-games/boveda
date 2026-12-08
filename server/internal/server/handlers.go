// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
)

func (s *Server) handleHealthz(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, _ *http.Request) {
		writeJSON(writer, http.StatusOK, model.HealthResponse{
			Status:   "ok",
			Listener: listener,
			Version:  s.vault.Version(),
		})
	}
}

func (s *Server) handleReadyz(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if err := s.vault.Ping(request.Context()); err != nil {
			writeJSON(writer, http.StatusServiceUnavailable, model.ErrorResponse{
				Error:     "storage backend unavailable",
				Code:      "unavailable",
				RequestID: requestIDFromContext(request.Context()),
			})
			return
		}
		writeJSON(writer, http.StatusOK, model.HealthResponse{
			Status:   "ready",
			Listener: listener,
			Version:  s.vault.Version(),
		})
	}
}

func (s *Server) handleUniversalLogin(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		var payload model.LoginUniversalRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		tokenResponse, err := s.vault.LoginUniversal(
			request.Context(),
			payload,
			listener,
			sourceIPFromContext(request.Context()),
			requestIDFromContext(request.Context()),
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, tokenResponse)
	}
}

func (s *Server) handleOIDCLogin(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		var payload model.LoginOIDCRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		tokenResponse, err := s.vault.LoginOIDC(
			request.Context(),
			payload,
			listener,
			sourceIPFromContext(request.Context()),
			requestIDFromContext(request.Context()),
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, tokenResponse)
	}
}

func (s *Server) handleTokenRenew(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		tokenResponse, err := s.vault.RenewToken(request.Context(), caller)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, tokenResponse)
	}
}

func (s *Server) handleTokenRevoke(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		if err := s.vault.RevokeCurrentToken(request.Context(), caller); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleWhoAmI(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, s.vault.WhoAmI(caller))
	}
}

func (s *Server) handleListFolders(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		recursive, err := parseBoolQuery(request, "recursive", false)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		folderPath := request.URL.Query().Get("path")
		if folderPath == "" {
			folderPath = "/"
		}
		response, err := s.vault.ListFolders(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			folderPath,
			recursive,
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, response)
	}
}

func (s *Server) handleCreateFolder(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.CreateFolderRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		info, err := s.vault.CreateFolder(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			payload.Path,
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusCreated, info)
	}
}

func (s *Server) handleDeleteFolder(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		folderPath := request.URL.Query().Get("path")
		if strings.TrimSpace(folderPath) == "" {
			s.writeError(writer, request, fmt.Errorf("%w: query parameter 'path' is required", model.ErrInvalidInput))
			return
		}
		recursive, err := parseBoolQuery(request, "recursive", false)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		if err := s.vault.DeleteFolder(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			folderPath,
			recursive,
		); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleListSecrets(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		recursive, err := parseBoolQuery(request, "recursive", false)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		includeValues, err := parseBoolQuery(request, "include_values", false)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		folderPath := request.URL.Query().Get("path")
		if folderPath == "" {
			folderPath = "/"
		}
		response, err := s.vault.ListSecrets(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			folderPath,
			recursive,
			includeValues,
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, response)
	}
}

func (s *Server) handleGetSecret(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		folderPath := request.URL.Query().Get("path")
		if folderPath == "" {
			folderPath = "/"
		}
		versionSpec := request.URL.Query().Get("version")
		item, err := s.vault.GetSecret(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			folderPath,
			request.PathValue("name"),
			versionSpec,
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, item)
	}
}

func (s *Server) handlePutSecret(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.PutSecretRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		item, err := s.vault.PutSecret(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			request.PathValue("name"),
			payload,
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, item)
	}
}

func (s *Server) handleDeleteSecret(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		folderPath := request.URL.Query().Get("path")
		if folderPath == "" {
			folderPath = "/"
		}
		if err := s.vault.DeleteSecret(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			folderPath,
			request.PathValue("name"),
		); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleListSecretVersions(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		includeValues, err := parseBoolQuery(request, "include_values", false)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		folderPath := request.URL.Query().Get("path")
		if folderPath == "" {
			folderPath = "/"
		}
		response, err := s.vault.ListSecretVersions(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			folderPath,
			request.PathValue("name"),
			includeValues,
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, response)
	}
}

func (s *Server) handleRollbackSecret(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.RollbackSecretRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		item, err := s.vault.RollbackSecret(
			request.Context(),
			caller,
			request.PathValue("project"),
			request.PathValue("env"),
			request.PathValue("name"),
			payload,
		)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, item)
	}
}

func (s *Server) handleAdminStatus(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		status, err := s.vault.Status(request.Context(), caller)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, status)
	}
}

func (s *Server) handleListProjects(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		projects, err := s.vault.ListProjects(request.Context(), caller)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, model.ListProjectsResponse{Projects: projects})
	}
}

func (s *Server) handleCreateProject(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.CreateProjectRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		project, err := s.vault.CreateProject(request.Context(), caller, payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusCreated, project)
	}
}

func (s *Server) handleGetProject(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		project, err := s.vault.GetProject(request.Context(), caller, request.PathValue("project"))
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, project)
	}
}

func (s *Server) handleUpdateProject(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.UpdateProjectRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		project, err := s.vault.UpdateProject(request.Context(), caller, request.PathValue("project"), payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, project)
	}
}

func (s *Server) handleDeleteProject(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		if err := s.vault.DeleteProject(request.Context(), caller, request.PathValue("project")); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleCreateEnvironment(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.CreateEnvironmentRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		environment, err := s.vault.CreateEnvironment(request.Context(), caller, request.PathValue("project"), payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusCreated, environment)
	}
}

func (s *Server) handleDeleteEnvironment(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		if err := s.vault.DeleteEnvironment(request.Context(), caller, request.PathValue("project"), request.PathValue("env")); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleListIdentities(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		identities, err := s.vault.ListIdentities(request.Context(), caller)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, model.ListIdentitiesResponse{Identities: identities})
	}
}

func (s *Server) handleCreateIdentity(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.CreateIdentityRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		identity, err := s.vault.CreateIdentity(request.Context(), caller, payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusCreated, identity)
	}
}

func (s *Server) handleGetIdentity(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		identity, err := s.vault.GetIdentity(request.Context(), caller, request.PathValue("id"))
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, identity)
	}
}

func (s *Server) handleUpdateIdentity(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.UpdateIdentityRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		identity, err := s.vault.UpdateIdentity(request.Context(), caller, request.PathValue("id"), payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, identity)
	}
}

func (s *Server) handleDeleteIdentity(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		if err := s.vault.DeleteIdentity(request.Context(), caller, request.PathValue("id")); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleCreateClientSecret(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.CreateClientSecretRequest
		if err := decodeJSONBody(request, &payload, true); err != nil {
			s.writeError(writer, request, err)
			return
		}
		created, err := s.vault.CreateClientSecret(request.Context(), caller, request.PathValue("id"), payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusCreated, created)
	}
}

func (s *Server) handleRevokeClientSecret(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		if err := s.vault.RevokeClientSecret(request.Context(), caller, request.PathValue("id"), request.PathValue("secret_id")); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleRevokeIdentityTokens(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		if err := s.vault.RevokeIdentityTokens(request.Context(), caller, request.PathValue("id")); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleCheckPolicy(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.PolicyCheckRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		result, err := s.vault.CheckPolicy(request.Context(), caller, payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, result)
	}
}

func (s *Server) handleSimulateOIDC(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.OIDCSimulateRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		result, err := s.vault.SimulateOIDC(request.Context(), caller, payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, result)
	}
}

func (s *Server) handleQueryAudit(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}

		query := request.URL.Query()
		filter := model.AuditFilter{
			Actor:   strings.TrimSpace(query.Get("actor")),
			Project: strings.TrimSpace(query.Get("project")),
			Action:  strings.TrimSpace(query.Get("action")),
			Outcome: strings.TrimSpace(query.Get("outcome")),
		}
		if rawSince := strings.TrimSpace(query.Get("since")); rawSince != "" {
			parsedSince, parseErr := parseTimestampQuery(rawSince)
			if parseErr != nil {
				s.writeError(writer, request, fmt.Errorf("%w: invalid since timestamp: %v", model.ErrInvalidInput, parseErr))
				return
			}
			filter.Since = parsedSince
		}
		if rawUntil := strings.TrimSpace(query.Get("until")); rawUntil != "" {
			parsedUntil, parseErr := parseTimestampQuery(rawUntil)
			if parseErr != nil {
				s.writeError(writer, request, fmt.Errorf("%w: invalid until timestamp: %v", model.ErrInvalidInput, parseErr))
				return
			}
			filter.Until = parsedUntil
		}
		if rawLimit := strings.TrimSpace(query.Get("limit")); rawLimit != "" {
			parsedLimit, parseErr := strconv.Atoi(rawLimit)
			if parseErr != nil || parsedLimit <= 0 {
				s.writeError(writer, request, fmt.Errorf("%w: limit must be a positive integer", model.ErrInvalidInput))
				return
			}
			filter.Limit = parsedLimit
		}

		events, err := s.vault.QueryAudit(request.Context(), caller, filter)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, model.ListAuditResponse{Events: events})
	}
}

func (s *Server) handleRekey(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		var payload model.RekeyRequest
		if err := decodeJSONBody(request, &payload, false); err != nil {
			s.writeError(writer, request, err)
			return
		}
		result, err := s.vault.Rekey(request.Context(), caller, payload)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, result)
	}
}

func (s *Server) handleExportBackup(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		bundle, err := s.vault.ExportBackup(request.Context(), caller)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.Header().Set("Content-Length", strconv.Itoa(len(bundle)))
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(bundle)
	}
}

func (s *Server) handleRestoreBackup(listener model.ListenerKind) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		bundle, err := io.ReadAll(request.Body)
		if err != nil {
			s.writeError(writer, request, classifyBodyReadError(err))
			return
		}
		if err := s.vault.RestoreBackup(request.Context(), caller, bundle); err != nil {
			s.writeError(writer, request, err)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"status": "restored"})
	}
}

func decodeJSONBody(request *http.Request, target any, allowEmpty bool) error {
	if request.Body == nil {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("%w: request body is required", model.ErrInvalidInput)
	}
	decoder := json.NewDecoder(request.Body)
	if err := decoder.Decode(target); err != nil {
		if errors.Is(err, io.EOF) && allowEmpty {
			return nil
		}
		return classifyBodyReadError(err)
	}
	if err := decoder.Decode(&struct{}{}); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: request body must contain a single JSON object", model.ErrInvalidInput)
	}
	return nil
}

func classifyBodyReadError(err error) error {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		return model.NewAPIError(http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds configured limit", err)
	}
	return fmt.Errorf("%w: invalid JSON request body", model.ErrInvalidInput)
}

func parseBoolQuery(request *http.Request, name string, defaultValue bool) (bool, error) {
	raw := strings.TrimSpace(request.URL.Query().Get(name))
	if raw == "" {
		return defaultValue, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%w: query parameter %q must be a boolean", model.ErrInvalidInput, name)
	}
	return parsed, nil
}

func parseTimestampQuery(raw string) (time.Time, error) {
	if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return parsed.UTC(), nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusInternalServerError)
		_, _ = writer.Write([]byte(`{"error":"internal server error","code":"internal_error"}`))
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded)
}

func (s *Server) writeError(writer http.ResponseWriter, request *http.Request, err error) {
	status, code := model.HTTPStatusForError(err)
	ctx := request.Context()
	requestID := requestIDFromContext(ctx)
	route, _ := normalizeRoutePattern(request.Method, request.Pattern)
	actorID := ""
	if meta := telemetryMetaFromContext(ctx); meta != nil {
		meta.errorCode = code
		actorID = meta.actorID
	}

	message := err.Error()
	if status >= http.StatusInternalServerError {
		message = "internal server error"
		s.telemetry.CaptureError(ctx, err, map[string]string{
			"component": "http_server",
			"method":    request.Method,
			"route":     route,
			"code":      code,
		}, actorID)
		if s.logger != nil {
			s.logger.ErrorContext(ctx, "HTTP handler internal error",
				slog.String("request_id", requestID),
				slog.String("method", request.Method),
				slog.String("route", route),
				slog.String("code", code),
				slog.String("error", telemetry.SanitizeText(err.Error())),
			)
		}
	}

	writeJSON(writer, status, model.ErrorResponse{
		Error:     message,
		Code:      code,
		RequestID: requestID,
	})
}
