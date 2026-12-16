package domain

import "time"

type HealthSnapshot struct {
	Timestamp       time.Time `json:"timestamp"`
	CPURatio        float64   `json:"cpu_ratio"`
	MemRatio        float64   `json:"mem_ratio"`
	ProcessRSSBytes uint64    `json:"process_rss_bytes"`
	HeapAllocBytes  uint64    `json:"heap_alloc_bytes"`
	HeapSysBytes    uint64    `json:"heap_sys_bytes"`
	MemoryLimit     uint64    `json:"memory_limit_bytes"`
	MemorySource    string    `json:"memory_source"`
	CPUSource       string    `json:"cpu_source"`
	Goroutines      int       `json:"goroutines"`
	Inflight        int64     `json:"inflight"`
	NumGC           uint32    `json:"num_gc"`
}

type ResourceReview struct {
	Status          string         `json:"status"`
	Snapshot        HealthSnapshot `json:"snapshot"`
	ActiveSites     int            `json:"active_sites"`
	MaxSites        int            `json:"max_sites"`
	ActiveKeys      int            `json:"active_traffic_keys"`
	MaxKeys         int            `json:"max_traffic_keys"`
	AdaptiveScale   float64        `json:"adaptive_scale"`
	Warnings        []string       `json:"warnings,omitempty"`
}
