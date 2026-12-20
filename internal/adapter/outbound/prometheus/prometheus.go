package prometheus

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type Collector struct {
	mu               sync.RWMutex
	reg              *prometheus.Registry
	extraGatherer    prometheus.Gatherer
	apiRequests      *prometheus.CounterVec
	apiDuration      *prometheus.HistogramVec
	caddyReloads     *prometheus.CounterVec
	sitesActive      prometheus.Gauge
	rateLimitRej     *prometheus.CounterVec
	trafficDecisions *prometheus.CounterVec
	healthCPURatio   prometheus.Gauge
	healthMemRatio   prometheus.Gauge
	healthRSSBytes   prometheus.Gauge
	healthHeapAlloc  prometheus.Gauge
	healthHeapSys    prometheus.Gauge
	healthMemLimit   prometheus.Gauge
	healthGoroutines prometheus.Gauge
	healthInflight   prometheus.Gauge
	healthNumGC      prometheus.Gauge
}

func NewCollector() *Collector {
	reg := prometheus.NewRegistry()

	c := &Collector{
		reg: reg,
		apiRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kekkai",
			Name:      "api_requests_total",
			Help:      "Total number of control API HTTP requests.",
		}, []string{"method", "route", "status"}),
		apiDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "kekkai",
			Name:      "api_request_duration_seconds",
			Help:      "Duration of control API HTTP requests in seconds.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"method", "route"}),
		caddyReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kekkai",
			Name:      "caddy_reloads_total",
			Help:      "Total number of Caddy configuration reload attempts.",
		}, []string{"result"}),
		sitesActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "sites_active",
			Help:      "Number of active sites in committed state.",
		}),
		rateLimitRej: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kekkai",
			Name:      "rate_limit_rejections_total",
			Help:      "Total number of requests rejected by control API rate limiting.",
		}, []string{"scope"}),
		trafficDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kekkai",
			Name:      "traffic_decisions_total",
			Help:      "Total number of traffic control decisions by module and result.",
		}, []string{"module", "result"}),
		healthCPURatio: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_cpu_ratio",
			Help:      "Current CPU utilization ratio.",
		}),
		healthMemRatio: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_mem_ratio",
			Help:      "Current memory utilization ratio.",
		}),
		healthRSSBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_process_rss_bytes",
			Help:      "Process resident set size in bytes.",
		}),
		healthHeapAlloc: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_heap_alloc_bytes",
			Help:      "Go heap allocated bytes.",
		}),
		healthHeapSys: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_heap_sys_bytes",
			Help:      "Go heap system bytes.",
		}),
		healthMemLimit: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_memory_limit_bytes",
			Help:      "Effective memory limit in bytes.",
		}),
		healthGoroutines: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_goroutines",
			Help:      "Number of active goroutines.",
		}),
		healthInflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_inflight",
			Help:      "Number of inflight proxy requests.",
		}),
		healthNumGC: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "kekkai",
			Name:      "health_num_gc",
			Help:      "Completed Go garbage collection cycles.",
		}),
	}

	reg.MustRegister(
		c.apiRequests,
		c.apiDuration,
		c.caddyReloads,
		c.sitesActive,
		c.rateLimitRej,
		c.trafficDecisions,
		c.healthCPURatio,
		c.healthMemRatio,
		c.healthRSSBytes,
		c.healthHeapAlloc,
		c.healthHeapSys,
		c.healthMemLimit,
		c.healthGoroutines,
		c.healthInflight,
		c.healthNumGC,
	)
	return c
}

func (c *Collector) RecordRequest(method, route string, status int, d time.Duration) {
	if c == nil {
		return
	}
	c.apiRequests.WithLabelValues(method, route, strconv.Itoa(status)).Inc()
	c.apiDuration.WithLabelValues(method, route).Observe(d.Seconds())
}

func (c *Collector) RecordReload(result string) {
	if c == nil {
		return
	}
	c.caddyReloads.WithLabelValues(result).Inc()
}

func (c *Collector) SetSitesActive(n int) {
	if c == nil {
		return
	}
	c.sitesActive.Set(float64(n))
}

func (c *Collector) RecordRateLimitRejection(scope string) {
	if c == nil {
		return
	}
	c.rateLimitRej.WithLabelValues(scope).Inc()
}

func (c *Collector) RecordTrafficDecision(module, result string) {
	if c == nil {
		return
	}
	c.trafficDecisions.WithLabelValues(module, result).Inc()
}

func (c *Collector) UpdateHealth(snap domain.HealthSnapshot) {
	if c == nil {
		return
	}
	c.healthCPURatio.Set(snap.CPURatio)
	c.healthMemRatio.Set(snap.MemRatio)
	c.healthRSSBytes.Set(float64(snap.ProcessRSSBytes))
	c.healthHeapAlloc.Set(float64(snap.HeapAllocBytes))
	c.healthHeapSys.Set(float64(snap.HeapSysBytes))
	c.healthMemLimit.Set(float64(snap.MemoryLimit))
	c.healthGoroutines.Set(float64(snap.Goroutines))
	c.healthInflight.Set(float64(snap.Inflight))
	c.healthNumGC.Set(float64(snap.NumGC))
}

func (c *Collector) Registry() *prometheus.Registry {
	if c == nil {
		return nil
	}
	return c.reg
}

func (c *Collector) SetExtraGatherer(g prometheus.Gatherer) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.extraGatherer = g
	c.mu.Unlock()
}

func (c *Collector) Handler(includeDefaultGatherer bool) http.Handler {
	gf := prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
		gatherers := prometheus.Gatherers{c.reg}
		c.mu.RLock()
		extra := c.extraGatherer
		c.mu.RUnlock()
		if extra != nil {
			gatherers = append(gatherers, extra)
		} else if includeDefaultGatherer {
			gatherers = append(gatherers, prometheus.DefaultGatherer)
		}
		return gatherers.Gather()
	})
	return promhttp.HandlerFor(gf, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError})
}
