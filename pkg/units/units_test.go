package units

import (
	"math"
	"testing"
)

func TestParseQuotaStringExactBytes(t *testing.T) {
	// A03: 200 GB = 200,000,000,000 bytes
	gb200, err := ParseQuotaString("200", UnitGB)
	if err != nil || gb200 != 200_000_000_000 {
		t.Fatalf("expected 200,000,000,000, got %d (err=%v)", gb200, err)
	}

	// A04: 200 GiB = 214,748,364,800 bytes
	gib200, err := ParseQuotaString("200", UnitGiB)
	if err != nil || gib200 != 214_748_364_800 {
		t.Fatalf("expected 214,748,364,800, got %d (err=%v)", gib200, err)
	}
	if gib200 != PresetGCPStandardFreeTierBytes {
		t.Fatalf("preset mismatch: %d != %d", gib200, PresetGCPStandardFreeTierBytes)
	}

	// 3 decimals exact
	dec, err := ParseQuotaString("1.234", UnitGB)
	if err != nil || dec != 1_234_000_000 {
		t.Fatalf("expected 1,234,000,000, got %d (err=%v)", dec, err)
	}

	// TB exact
	tb1, err := ParseQuotaString("1.5", UnitTB)
	if err != nil || tb1 != 1_500_000_000_000 {
		t.Fatalf("expected 1,500,000,000,000, got %d (err=%v)", tb1, err)
	}
}

func TestParseQuotaValidation(t *testing.T) {
	badInputs := []struct {
		raw  string
		unit Unit
	}{
		{"", UnitGB},
		{"0", UnitGB},
		{"0.000", UnitGB},
		{"-10", UnitGB},
		{"+10", UnitGB},
		{"1.2345", UnitGB},          // > 3 decimals
		{"9999999999999", UnitTB},   // int64 overflow
		{"abc", UnitGB},
		{"200", Unit("MB")},
	}
	for _, tc := range badInputs {
		if v, err := ParseQuotaString(tc.raw, tc.unit); err == nil {
			t.Fatalf("expected error for (%q, %q), got %d", tc.raw, tc.unit, v)
		}
	}

	// Reserve allows 0
	z, err := ParseNonNegativeString("0", UnitGB)
	if err != nil || z != 0 {
		t.Fatalf("expected 0 reserve, got %d, err=%v", z, err)
	}
}

func TestExactComparisonNoRoundingTrigger(t *testing.T) {
	// A03: 199,999,999,999 bytes must NOT trigger 200 GB limit; +1 byte triggers.
	limit := int64(200_000_000_000)
	under := limit - 1
	rem := ComputeRemaining(limit, under, UnitGB)
	if rem.RemainingBytes != 1 || rem.ExceededBytes != 0 {
		t.Fatalf("expected remaining=1, exceeded=0, got %+v", rem)
	}
	if FormatDisplay(under, UnitGB) != "200.00 GB" {
		t.Fatalf("display rounded value should be 200.00 GB, got %s", FormatDisplay(under, UnitGB))
	}
	if !rem.IsNearLimit || rem.ExactText != "1 B" {
		t.Fatalf("expected exact remaining '1 B', got %+v", rem)
	}

	at := limit
	remAt := ComputeRemaining(limit, at, UnitGB)
	if remAt.RemainingBytes != 0 || remAt.ExceededBytes != 0 {
		t.Fatalf("expected remaining=0, exceeded=0 at exact threshold, got %+v", remAt)
	}
}

func TestDisplayUnitSwitchPreservesThreshold(t *testing.T) {
	// A04: Switching display unit only formats existing bytes without altering limitBytes
	limitBytes := int64(200_000_000_000)
	if got := FormatDisplay(limitBytes, UnitGB); got != "200.00 GB" {
		t.Fatalf("expected 200.00 GB, got %s", got)
	}
	if got := FormatDisplay(limitBytes, UnitGiB); got != "186.26 GiB" {
		t.Fatalf("expected 186.26 GiB, got %s", got)
	}
	if got := FormatDisplay(PresetGCPStandardFreeTierBytes, UnitGB); got != "214.75 GB" {
		t.Fatalf("expected 214.75 GB, got %s", got)
	}
}

func TestResolveAlertThresholds(t *testing.T) {
	limit := int64(200_000_000_000)
	trigger := int64(195_000_000_000) // 5 GB reserve
	alerts, err := ResolveAlertThresholds(limit, trigger, []AlertSpec{
		{Type: "percent", Percent: 90},
		{Type: "percent", Percent: 80},
		{Type: "bytes", FixedBytes: 160_000_000_000}, // duplicate of 80%
	}, UnitGB)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(alerts) != 2 {
		t.Fatalf("expected deduplicated 2 alerts, got %d: %+v", len(alerts), alerts)
	}
	if alerts[0].ThresholdBytes != 160_000_000_000 || alerts[1].ThresholdBytes != 180_000_000_000 {
		t.Fatalf("unexpected order/values: %+v", alerts)
	}

	// Reject alert >= trigger line (e.g. 98% of 200 GB = 196 GB > 195 GB trigger)
	_, err = ResolveAlertThresholds(limit, trigger, []AlertSpec{
		{Type: "percent", Percent: 98},
	}, UnitGB)
	if err == nil {
		t.Fatalf("expected error when alert exceeds trigger line")
	}
}

func TestMaxInt64WireRoundTrip(t *testing.T) {
	s := BytesToDecimalString(math.MaxInt64)
	v, err := ParseBytesString(s)
	if err != nil || v != math.MaxInt64 {
		t.Fatalf("roundtrip failed: %d, %v", v, err)
	}
}
