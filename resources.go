package main

import (
	"net/http"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

var started = time.Now()

func resources(r *http.Request) object {
	ctx := r.Context()
	result := object{"version": "5.6.0-go-preview", "uptime_seconds": int64(time.Since(started).Seconds()), "mem_total": nil, "mem_used": nil, "disk_total": nil, "disk_used": nil, "cpu_cores": nil, "cpu_usage": nil}
	if m, e := mem.VirtualMemoryWithContext(ctx); e == nil {
		result["mem_total"] = m.Total
		result["mem_used"] = m.Used
		if m.Free <= m.Total && m.Cached <= m.Total-m.Free {
			result["mem_used"] = m.Total - m.Free - m.Cached
		}
	}
	if d, e := disk.UsageWithContext(ctx, "/"); e == nil {
		result["disk_total"] = d.Total
		result["disk_used"] = d.Used
	}
	if n, e := cpu.CountsWithContext(ctx, true); e == nil {
		result["cpu_cores"] = n
	}
	if v, e := cpu.PercentWithContext(ctx, 0, false); e == nil && len(v) > 0 {
		result["cpu_usage"] = v[0]
	}
	return result
}
