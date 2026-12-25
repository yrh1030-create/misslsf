package period

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"
	_ "time/tzdata" // Embed full IANA tzdb for Windows and distroless containers
)

const DefaultGCPTimezone = "America/Los_Angeles"

var (
	ErrInvalidResetDay = errors.New("resetDay must be between 1 and 28")
	ErrInvalidInterval = errors.New("interval end must be after start")
)

// Spec defines a policy's natural-month billing/quota cycle in an IANA timezone.
type Spec struct {
	ResetDay int    `json:"resetDay"` // 1..28, default 1
	Timezone string `json:"timezone"` // IANA timezone, e.g. America/Los_Angeles
}

// Window represents a concrete natural-month cycle [StartUtc, EndUtc).
type Window struct {
	PeriodKey string
	StartUtc  time.Time
	EndUtc    time.Time
	Timezone  string
	ResetDay  int
}

// Validate checks spec fields and resolves the IANA location.
func (s Spec) Validate() (*time.Location, error) {
	if s.ResetDay < 1 || s.ResetDay > 28 {
		return nil, ErrInvalidResetDay
	}
	tz := s.Timezone
	if tz == "" {
		tz = DefaultGCPTimezone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("invalid IANA timezone %q: %w", tz, err)
	}
	return loc, nil
}

// WindowAt returns the natural-month Window containing refUtc.
func WindowAt(spec Spec, refUtc time.Time) (Window, error) {
	loc, err := spec.Validate()
	if err != nil {
		return Window{}, err
	}
	localRef := refUtc.UTC().In(loc)
	y, m, d := localRef.Date()

	var startYear int
	var startMonth time.Month
	if d >= spec.ResetDay {
		startYear = y
		startMonth = m
	} else {
		prev := time.Date(y, m, 1, 0, 0, 0, 0, loc).AddDate(0, -1, 0)
		startYear = prev.Year()
		startMonth = prev.Month()
	}

	startLocal := time.Date(startYear, startMonth, spec.ResetDay, 0, 0, 0, 0, loc)
	nextLocal := startLocal.AddDate(0, 1, 0)
	// Re-anchor at midnight local time in case AddDate shifts across DST boundary
	endLocal := time.Date(nextLocal.Year(), nextLocal.Month(), spec.ResetDay, 0, 0, 0, 0, loc)

	tzName := spec.Timezone
	if tzName == "" {
		tzName = DefaultGCPTimezone
	}
	return Window{
		PeriodKey: startLocal.Format("2006-01-02"),
		StartUtc:  startLocal.UTC(),
		EndUtc:    endLocal.UTC(),
		Timezone:  tzName,
		ResetDay:  spec.ResetDay,
	}, nil
}

// Allocation represents the exact byte share allocated to a specific period window.
type Allocation struct {
	Window Window
	Bytes  int64
}

// SplitInterval splits a single interval sample [startUtc, endUtc) with valueBytes across
// one or more natural-month periods proportional to exact elapsed duration.
// Byte conservation is guaranteed: the sum of all returned Allocation.Bytes equals valueBytes,
// with any integer-division remainder strictly assigned to the final (later) segment.
func SplitInterval(spec Spec, startUtc, endUtc time.Time, valueBytes int64) ([]Allocation, error) {
	startUtc = startUtc.UTC()
	endUtc = endUtc.UTC()
	if !endUtc.After(startUtc) {
		return nil, ErrInvalidInterval
	}
	if valueBytes < 0 {
		return nil, errors.New("valueBytes must be >= 0")
	}

	var segments []struct {
		win Window
		dur time.Duration
	}
	cursor := startUtc
	for cursor.Before(endUtc) {
		win, err := WindowAt(spec, cursor)
		if err != nil {
			return nil, err
		}
		segEnd := endUtc
		if win.EndUtc.Before(segEnd) {
			segEnd = win.EndUtc
		}
		segments = append(segments, struct {
			win Window
			dur time.Duration
		}{win: win, dur: segEnd.Sub(cursor)})
		cursor = segEnd
	}

	if len(segments) == 1 {
		return []Allocation{{Window: segments[0].win, Bytes: valueBytes}}, nil
	}

	totalDur := endUtc.Sub(startUtc)
	totalDurBig := big.NewInt(totalDur.Nanoseconds())
	valBig := big.NewInt(valueBytes)

	out := make([]Allocation, len(segments))
	var allocated int64
	for i := 0; i < len(segments)-1; i++ {
		segBig := big.NewInt(segments[i].dur.Nanoseconds())
		num := new(big.Int).Mul(valBig, segBig)
		share := new(big.Int).Quo(num, totalDurBig).Int64()
		out[i] = Allocation{
			Window: segments[i].win,
			Bytes:  share,
		}
		allocated += share
	}
	// Remainder strictly stays in the last (later) segment for exact byte conservation.
	out[len(segments)-1] = Allocation{
		Window: segments[len(segments)-1].win,
		Bytes:  valueBytes - allocated,
	}
	return out, nil
}

// IntervalSpan represents a real monitoring sample interval within a period.
type IntervalSpan struct {
	StartUtc time.Time
	EndUtc   time.Time
	Bytes    int64
}

// ManualAdjustment represents a user-recorded manual backfill covering [CoveredStartUtc, CoveredEndUtc).
type ManualAdjustment struct {
	ID              string
	CoveredStartUtc time.Time
	CoveredEndUtc   time.Time
	Bytes           int64
	Source          string
	Actor           string
}

// ManualReconciliationResult reports effective manual bytes after excluding intervals
// that were later filled by real cloud monitoring samples.
type ManualReconciliationResult struct {
	EffectiveManualBytes int64
	ExcludedManualBytes  int64
	NeedsHumanReview     bool
}

// ReconcileManualOverlap excludes portions of manual backfill ranges that overlap with
// real monitoring intervals so real backfilled data never double-counts manual adjustments.
func ReconcileManualOverlap(realSamples []IntervalSpan, manuals []ManualAdjustment) ManualReconciliationResult {
	if len(manuals) == 0 {
		return ManualReconciliationResult{}
	}
	mergedReal := mergeSpans(realSamples)

	var effTotal, exclTotal int64
	var needsReview bool

	for _, m := range manuals {
		if m.Bytes <= 0 {
			continue
		}
		// Point-in-time adjustment with no span cannot be proportionally subtracted automatically.
		if !m.CoveredEndUtc.After(m.CoveredStartUtc) {
			effTotal += m.Bytes
			continue
		}
		manualDur := m.CoveredEndUtc.Sub(m.CoveredStartUtc)
		var overlapDur time.Duration
		for _, rs := range mergedReal {
			ovStart := maxTime(m.CoveredStartUtc, rs.StartUtc)
			ovEnd := minTime(m.CoveredEndUtc, rs.EndUtc)
			if ovEnd.After(ovStart) {
				overlapDur += ovEnd.Sub(ovStart)
			}
		}
		if overlapDur <= 0 {
			effTotal += m.Bytes
			continue
		}
		needsReview = true
		if overlapDur >= manualDur {
			exclTotal += m.Bytes
			continue
		}
		// Deduct overlapped fraction proportionally using big.Int
		num := new(big.Int).Mul(big.NewInt(m.Bytes), big.NewInt(overlapDur.Nanoseconds()))
		deducted := new(big.Int).Quo(num, big.NewInt(manualDur.Nanoseconds())).Int64()
		exclTotal += deducted
		effTotal += m.Bytes - deducted
	}

	return ManualReconciliationResult{
		EffectiveManualBytes: effTotal,
		ExcludedManualBytes:  exclTotal,
		NeedsHumanReview:     needsReview,
	}
}

func mergeSpans(in []IntervalSpan) []IntervalSpan {
	valid := make([]IntervalSpan, 0, len(in))
	for _, s := range in {
		if s.EndUtc.After(s.StartUtc) {
			valid = append(valid, IntervalSpan{StartUtc: s.StartUtc.UTC(), EndUtc: s.EndUtc.UTC()})
		}
	}
	if len(valid) == 0 {
		return nil
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].StartUtc.Equal(valid[j].StartUtc) {
			return valid[i].EndUtc.Before(valid[j].EndUtc)
		}
		return valid[i].StartUtc.Before(valid[j].StartUtc)
	})
	merged := []IntervalSpan{valid[0]}
	for _, cur := range valid[1:] {
		last := &merged[len(merged)-1]
		if !cur.StartUtc.After(last.EndUtc) {
			if cur.EndUtc.After(last.EndUtc) {
				last.EndUtc = cur.EndUtc
			}
		} else {
			merged = append(merged, cur)
		}
	}
	return merged
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
