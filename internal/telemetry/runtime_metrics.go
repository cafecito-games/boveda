// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package telemetry

import (
	"context"
	"runtime"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"
)

// StartMetricsLoop launches a background goroutine that periodically emits Go
// runtime gauges and invokes collect (if non-nil) until ctx is canceled.
// When Telemetry is disabled, no goroutine is started and a no-op wait function
// is returned.
func (t *Telemetry) StartMetricsLoop(ctx context.Context, collect func(context.Context, *Telemetry)) (wait func()) {
	if !t.Enabled() {
		return func() {}
	}
	interval := t.MetricsInterval()
	done := make(chan struct{})

	go func() {
		defer close(done)
		t.emitRuntimeMetrics(ctx)
		if collect != nil {
			collect(ctx, t)
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				t.emitRuntimeMetrics(ctx)
				if collect != nil {
					collect(ctx, t)
				}
			}
		}
	}()

	return func() { <-done }
}

func (t *Telemetry) emitRuntimeMetrics(ctx context.Context) {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	t.RecordGauge(ctx, "boveda.runtime.goroutines", float64(runtime.NumGoroutine()), "", nil)
	t.RecordGauge(ctx, "boveda.runtime.memory.alloc_bytes", float64(memStats.Alloc), observe.UnitByte, nil)
	t.RecordGauge(ctx, "boveda.runtime.memory.sys_bytes", float64(memStats.Sys), observe.UnitByte, nil)
	t.RecordGauge(ctx, "boveda.runtime.gc.pause_total_ms", float64(memStats.PauseTotalNs)/float64(time.Millisecond), observe.UnitMillisecond, nil)
}
