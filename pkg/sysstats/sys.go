package sysstats

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"

	"github.com/pasarguard/node/common"
)

const sampleInterval = time.Second

var (
	cpuCoresOnce sync.Once
	cpuCores     uint64
	cpuCoresErr  error
)

func cachedCPUCores() (uint64, error) {
	cpuCoresOnce.Do(func() {
		n, err := cpu.Counts(true)
		if err != nil {
			cpuCoresErr = err
			return
		}
		cpuCores = uint64(n)
	})
	return cpuCores, cpuCoresErr
}

func GetSystemStats(ctx context.Context) (*common.SystemStatsResponse, error) {
	var sampler Sampler
	return sampler.Sample(ctx)
}

// Sampler tracks consecutive readings for one polling loop. Its zero value is
// ready for use. The first call waits for a one-second baseline.
type Sampler struct {
	previous counters
}

type counters struct {
	at      time.Time
	cpu     []cpu.TimesStat
	network []net.IOCountersStat
}

func readCounters(ctx context.Context) (counters, error) {
	times, err := cpu.TimesWithContext(ctx, false)
	if err != nil {
		return counters{}, err
	}
	network, err := net.IOCountersWithContext(ctx, true)
	if err != nil {
		return counters{}, err
	}
	return counters{time.Now(), times, network}, nil
}

func (s *Sampler) Sample(ctx context.Context) (*common.SystemStatsResponse, error) {
	stats := &common.SystemStatsResponse{}
	if err := ctx.Err(); err != nil {
		return stats, err
	}

	vm, err := mem.VirtualMemory()
	if err != nil {
		return stats, err
	}
	stats.MemTotal = vm.Total
	stats.MemUsed = vm.Used

	cores, err := cachedCPUCores()
	if err != nil {
		return stats, err
	}
	stats.CpuCores = cores

	first := s.previous
	if first.at.IsZero() {
		first, err = readCounters(ctx)
		if err != nil {
			return stats, err
		}
		if err = waitSample(ctx, sampleInterval); err != nil {
			return stats, err
		}
	}
	second, err := readCounters(ctx)
	if err != nil {
		return stats, err
	}
	s.previous = second
	if len(first.cpu) > 0 && len(second.cpu) > 0 {
		stats.CpuUsage = cpuPercent(first.cpu[0], second.cpu[0])
	}
	stats.IncomingBandwidthSpeed, stats.OutgoingBandwidthSpeed = bandwidthRate(first, second)
	return stats, nil
}

func bandwidthRate(first, second counters) (uint64, uint64) {
	seconds := second.at.Sub(first.at).Seconds()
	if seconds <= 0 {
		return 0, 0
	}
	rx, tx := bandwidthDelta(first.network, second.network)
	return uint64(math.Round(float64(rx) / seconds)), uint64(math.Round(float64(tx) / seconds))
}

func waitSample(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func cpuPercent(t1, t2 cpu.TimesStat) float64 {
	t1All, t1Busy := cpuBusyTotal(t1)
	t2All, t2Busy := cpuBusyTotal(t2)

	if t2Busy <= t1Busy {
		return 0
	}
	if t2All <= t1All {
		return 100
	}
	return math.Min(100, math.Max(0, (t2Busy-t1Busy)/(t2All-t1All)*100))
}

func cpuBusyTotal(t cpu.TimesStat) (all, busy float64) {
	busy = t.User + t.System + t.Nice + t.Iowait + t.Irq + t.Softirq + t.Steal
	return busy + t.Idle, busy
}

// counterDelta returns how far a byte counter moved between two samples. A
// counter that went down was reset (for example the interface was recreated
// between samples), so its current value is the traffic since the reset.
func counterDelta(prev, cur uint64) uint64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}

// bandwidthDelta returns aggregate incoming (rx) and outgoing (tx) bytes
// between two IO counter snapshots. Loopback (lo) is excluded.
func bandwidthDelta(first, second []net.IOCountersStat) (uint64, uint64) {
	prev := make(map[string]net.IOCountersStat, len(first))
	for _, c := range first {
		if c.Name == "lo" {
			continue
		}
		prev[c.Name] = c
	}

	var totalRxBytes, totalTxBytes uint64
	for _, c := range second {
		if c.Name == "lo" {
			continue
		}
		if p, ok := prev[c.Name]; ok {
			totalRxBytes += counterDelta(p.BytesRecv, c.BytesRecv)
			totalTxBytes += counterDelta(p.BytesSent, c.BytesSent)
		}
	}

	return totalRxBytes, totalTxBytes
}
