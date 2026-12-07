// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"context"
	"log/slog"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"

	"github.com/cafecito-games/boveda/internal/audit"
	"github.com/cafecito-games/boveda/internal/model"
	"github.com/cafecito-games/boveda/internal/telemetry"
)

// CollectMetrics emits point-in-time vault inventory and audit buffer gauges.
func (v *Vault) CollectMetrics(ctx context.Context, tel *telemetry.Telemetry) {
	if !tel.Enabled() {
		return
	}

	v.mu.RLock()
	projectCount := len(v.projects)
	environmentCount := 0
	for _, project := range v.projects {
		environmentCount += len(project.Environments)
	}
	secretCount := 0
	secretVersionCount := 0
	for _, environmentMap := range v.secrets {
		for _, secretMap := range environmentMap {
			secretCount += len(secretMap)
			for _, record := range secretMap {
				secretVersionCount += len(record.Versions)
			}
		}
	}
	identityByType := map[model.AuthType]int{
		model.AuthTypeUniversal: 0,
		model.AuthTypeOIDC:      0,
		model.AuthTypeAdmin:     0,
	}
	disabledIdentities := 0
	for _, identity := range v.identities {
		identityByType[identity.AuthType]++
		if identity.Disabled {
			disabledIdentities++
		}
	}
	revokedTokenCount := len(v.revocations)
	v.mu.RUnlock()

	bufferedAudit, _ := v.auditLogger.Stats()
	ringAudit := v.auditLogger.RingCount()
	uptimeSeconds := max(v.currentTime().Sub(v.startedAt).Seconds(), 0)

	tel.RecordGauge(ctx, "boveda.vault.projects", float64(projectCount), "", nil)
	tel.RecordGauge(ctx, "boveda.vault.environments", float64(environmentCount), "", nil)
	tel.RecordGauge(ctx, "boveda.vault.secrets", float64(secretCount), "", nil)
	tel.RecordGauge(ctx, "boveda.vault.secret_versions", float64(secretVersionCount), "", nil)
	tel.RecordGauge(ctx, "boveda.vault.identities.disabled", float64(disabledIdentities), "", nil)
	for authType, count := range identityByType {
		tel.RecordGauge(ctx, "boveda.vault.identities", float64(count), "", observe.Attributes{
			"auth_type": string(authType),
		})
	}
	tel.RecordGauge(ctx, "boveda.vault.revoked_tokens", float64(revokedTokenCount), "", nil)
	tel.RecordGauge(ctx, "boveda.vault.uptime_seconds", uptimeSeconds, "second", nil)
	tel.RecordGauge(ctx, "boveda.audit.buffered_events", float64(bufferedAudit), "", nil)
	tel.RecordGauge(ctx, "boveda.audit.ring_events", float64(ringAudit), "", nil)
}

func (v *Vault) attachAuditHooks() {
	v.auditLogger.SetHooks(audit.Hooks{
		OnFlush: func(ctx context.Context, eventCount int, compressedBytes int, duration time.Duration, err error) {
			durationMs := float64(duration) / float64(time.Millisecond)
			result := "ok"
			if err != nil {
				result = "error"
			}
			v.telemetry.RecordDistribution(ctx, "boveda.audit.flush.duration_ms", durationMs, "millisecond", observe.Attributes{
				"result": result,
			})
			v.telemetry.RecordCounter(ctx, "boveda.audit.flush.events", int64(eventCount), observe.Attributes{
				"result": result,
			})
			if err == nil {
				v.telemetry.RecordDistribution(ctx, "boveda.audit.flush.bytes", float64(compressedBytes), "byte", nil)
				if v.logger != nil {
					v.logger.DebugContext(ctx, "audit batch archived",
						slog.Int("events", eventCount),
						slog.Int("compressed_bytes", compressedBytes),
						slog.Float64("duration_ms", durationMs),
					)
				}
				return
			}
			if v.logger != nil {
				v.logger.ErrorContext(ctx, "audit batch archive flush failed",
					slog.Int("events", eventCount),
					slog.Float64("duration_ms", durationMs),
					slog.String("error", telemetry.SanitizeText(err.Error())),
				)
			}
			v.telemetry.CaptureError(ctx, err, map[string]string{
				"component": "audit",
				"operation": "flush",
			}, "")
		},
		OnDrop: func(droppedCount int) {
			v.telemetry.RecordCounter(context.Background(), "boveda.audit.dropped_events", int64(droppedCount), nil)
			if v.logger != nil {
				v.logger.Warn("audit pending queue overflow; dropped oldest events",
					slog.Int("dropped_count", droppedCount),
				)
			}
		},
	})
}

func (v *Vault) recordAuditEvent(ctx context.Context, event model.AuditEvent) {
	v.auditLogger.Record(event)

	listener := string(event.Listener)
	if listener == "" {
		listener = "unknown"
	}
	v.telemetry.RecordCounter(ctx, "boveda.vault.operations", 1, observe.Attributes{
		"action":   event.Action,
		"listener": listener,
		"outcome":  event.Outcome,
	})

	if v.logger == nil {
		return
	}

	level := slog.LevelInfo
	if event.Outcome != "allowed" {
		level = slog.LevelWarn
	}

	attrs := make([]slog.Attr, 0, 14)
	attrs = append(attrs,
		slog.String("event_type", "audit"),
		slog.String("action", event.Action),
		slog.String("outcome", event.Outcome),
		slog.String("listener", listener),
	)
	if event.RequestID != "" {
		attrs = append(attrs, slog.String("request_id", event.RequestID))
	}
	if event.ActorID != "" {
		attrs = append(attrs, slog.String("actor_id", event.ActorID))
	}
	if event.ActorName != "" {
		attrs = append(attrs, slog.String("actor_name", event.ActorName))
	}
	if event.AuthMethod != "" {
		attrs = append(attrs, slog.String("auth_method", event.AuthMethod))
	}
	if event.SourceIP != "" {
		attrs = append(attrs, slog.String("source_ip", event.SourceIP))
	}
	if event.Project != "" {
		attrs = append(attrs, slog.String("project", event.Project))
	}
	if event.Environment != "" {
		attrs = append(attrs, slog.String("environment", event.Environment))
	}
	if event.Path != "" {
		attrs = append(attrs, slog.String("path", event.Path))
	}
	if event.SecretName != "" {
		attrs = append(attrs, slog.String("secret_name", event.SecretName))
	}
	if event.ErrorCode != "" {
		attrs = append(attrs, slog.String("error_code", event.ErrorCode))
	}
	if event.Detail != "" {
		attrs = append(attrs, slog.String("detail", audit.SanitizeDetail(event.Detail)))
	}

	v.logger.LogAttrs(ctx, level, "vault audit event", attrs...)
}

func (v *Vault) recordAuthMetric(ctx context.Context, method string, listener model.ListenerKind, outcome string, duration time.Duration) {
	attrs := observe.Attributes{
		"method":   method,
		"listener": string(listener),
		"outcome":  outcome,
	}
	v.telemetry.RecordCounter(ctx, "boveda.auth.attempts", 1, attrs)
	if duration > 0 {
		v.telemetry.RecordDistribution(
			ctx,
			"boveda.auth.login.duration_ms",
			float64(duration)/float64(time.Millisecond),
			"millisecond",
			attrs,
		)
	}
}
