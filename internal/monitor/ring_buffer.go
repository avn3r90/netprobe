package monitor

import (
	"math"
	"sort"
	"sync"
	"time"

	"netprobe/internal/db"
)

// TargetAggregates stores compact aggregated statistical metrics for a target
type TargetAggregates struct {
	Target          string    `json:"target"`
	SampleCount     int       `json:"sample_count"`
	MinRtt          float64   `json:"min_rtt"`
	AvgRtt          float64   `json:"avg_rtt"`
	MaxRtt          float64   `json:"max_rtt"`
	P50             float64   `json:"p50"`
	P95             float64   `json:"p95"`
	Jitter          float64   `json:"jitter"`
	PacketLoss      float64   `json:"packet_loss"`
	LastUpdated     time.Time `json:"last_updated"`
	BucketUnder15   int       `json:"bucket_under_15"`
	Bucket15To30    int       `json:"bucket_15_to_30"`
	Bucket30To60    int       `json:"bucket_30_to_60"`
	Bucket60To100   int       `json:"bucket_60_to_100"`
	BucketOver100   int       `json:"bucket_over_100"`
}

// PingRingBuffer provides a thread-safe, memory-bounded circular ring buffer
// for the most recent telemetry samples (e.g. last 15 minutes / max 1,000 samples).
type PingRingBuffer struct {
	mu          sync.RWMutex
	capacity    int
	window      time.Duration
	samples     []db.PingSample
	head        int
	count       int
	aggregates  map[string]*TargetAggregates
}

// NewPingRingBuffer creates a bounded ring buffer.
func NewPingRingBuffer(capacity int, window time.Duration) *PingRingBuffer {
	if capacity <= 0 {
		capacity = 1000
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &PingRingBuffer{
		capacity:   capacity,
		window:     window,
		samples:    make([]db.PingSample, capacity),
		aggregates: make(map[string]*TargetAggregates),
	}
}

// Add appends a new PingSample to the circular buffer and updates target aggregates.
func (rb *PingRingBuffer) Add(sample db.PingSample) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	rb.samples[rb.head] = sample
	rb.head = (rb.head + 1) % rb.capacity
	if rb.count < rb.capacity {
		rb.count++
	}

	// Update histogram and running metrics for this target
	agg, exists := rb.aggregates[sample.Target]
	if !exists {
		// Limit the map size to at most 50 distinct targets
		if len(rb.aggregates) >= 50 {
			// Evict the oldest target
			var oldestKey string
			var oldestTime time.Time
			for k, v := range rb.aggregates {
				if oldestKey == "" || v.LastUpdated.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.LastUpdated
				}
			}
			delete(rb.aggregates, oldestKey)
		}

		agg = &TargetAggregates{
			Target: sample.Target,
			MinRtt: sample.RttMin,
		}
		rb.aggregates[sample.Target] = agg
	}

	agg.SampleCount++
	agg.LastUpdated = sample.Timestamp
	if sample.RttMin > 0 && (agg.MinRtt == 0 || sample.RttMin < agg.MinRtt) {
		agg.MinRtt = sample.RttMin
	}
	if sample.RttMax > agg.MaxRtt {
		agg.MaxRtt = sample.RttMax
	}
	if agg.AvgRtt == 0 {
		agg.AvgRtt = sample.RttAvg
	} else {
		// Exponential moving average for bounded memory calculation
		agg.AvgRtt = (agg.AvgRtt * 0.85) + (sample.RttAvg * 0.15)
	}
	agg.Jitter = (agg.Jitter * 0.85) + (sample.Jitter * 0.15)
	agg.PacketLoss = (agg.PacketLoss * 0.85) + (sample.PacketLoss * 0.15)
	if sample.RttP50 > 0 {
		agg.P50 = sample.RttP50
	} else {
		agg.P50 = agg.AvgRtt
	}
	if sample.RttP95 > 0 {
		agg.P95 = sample.RttP95
	} else {
		agg.P95 = agg.MaxRtt
	}

	// Update latency histogram buckets
	if sample.RttAvg < 15.0 {
		agg.BucketUnder15++
	} else if sample.RttAvg < 30.0 {
		agg.Bucket15To30++
	} else if sample.RttAvg < 60.0 {
		agg.Bucket30To60++
	} else if sample.RttAvg < 100.0 {
		agg.Bucket60To100++
	} else {
		agg.BucketOver100++
	}
}

// GetRecent returns samples newer than 'since' (filtered optionally by target).
func (rb *PingRingBuffer) GetRecent(since time.Time, target string) []db.PingSample {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	cutoff := since
	if time.Since(cutoff) > rb.window {
		cutoff = time.Now().Add(-rb.window)
	}

	var result []db.PingSample
	startIdx := (rb.head - rb.count + rb.capacity) % rb.capacity
	for i := 0; i < rb.count; i++ {
		idx := (startIdx + i) % rb.capacity
		s := rb.samples[idx]
		if s.Timestamp.After(cutoff) || s.Timestamp.Equal(cutoff) {
			if target == "" || s.Target == target {
				result = append(result, s)
			}
		}
	}
	return result
}

// GetAggregates returns a copy of current target statistical aggregates.
func (rb *PingRingBuffer) GetAggregates(target string) (TargetAggregates, bool) {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	if agg, ok := rb.aggregates[target]; ok {
		return *agg, true
	}
	return TargetAggregates{}, false
}

// GetAllAggregates returns a snapshot map of all tracked target aggregates.
func (rb *PingRingBuffer) GetAllAggregates() map[string]TargetAggregates {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	res := make(map[string]TargetAggregates, len(rb.aggregates))
	for k, v := range rb.aggregates {
		res[k] = *v
	}
	return res
}

// Truncate empties older items to immediately release memory during watchdog pressure.
func (rb *PingRingBuffer) Truncate() {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	// Keep only the most recent 50 samples
	if rb.count > 50 {
		newSamples := make([]db.PingSample, rb.capacity)
		startIdx := (rb.head - 50 + rb.capacity) % rb.capacity
		for i := 0; i < 50; i++ {
			newSamples[i] = rb.samples[(startIdx+i)%rb.capacity]
		}
		rb.samples = newSamples
		rb.head = 50
		rb.count = 50
	}
}

// CalculatePercentiles calculates exact p50 and p95 from recent in-memory samples for a target.
func (rb *PingRingBuffer) CalculatePercentiles(target string) (p50 float64, p95 float64) {
	recent := rb.GetRecent(time.Now().Add(-15*time.Minute), target)
	if len(recent) == 0 {
		return 0, 0
	}

	rtts := make([]float64, 0, len(recent))
	for _, s := range recent {
		if s.RttAvg > 0 {
			rtts = append(rtts, s.RttAvg)
		}
	}
	if len(rtts) == 0 {
		return 0, 0
	}

	sort.Float64s(rtts)
	p50 = rtts[len(rtts)/2]
	p95Idx := int(math.Ceil(float64(len(rtts))*0.95)) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(rtts) {
		p95Idx = len(rtts) - 1
	}
	p95 = rtts[p95Idx]
	return p50, p95
}
