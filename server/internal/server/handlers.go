// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
)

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
