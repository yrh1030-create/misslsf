package units

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

const (
	BytesPerKB  int64 = 1_000
	BytesPerMB  int64 = 1_000_000
	BytesPerGB  int64 = 1_000_000_000
	BytesPerGiB int64 = 1_073_741_824
	BytesPerTB  int64 = 1_000_000_000_000

	// PresetGCPStandardFreeTierBytes equals 200 GiB (214,748,364,800 bytes),
	// offered strictly as an optional user-selected preset (never overrides user input).
	PresetGCPStandardFreeTierBytes int64 = 200 * BytesPerGiB
)

type Unit string

const (
	UnitGB  Unit = "GB"
	UnitGiB Unit = "GiB"
	UnitTB  Unit = "TB"
)

var (
	ErrInvalidUnit       = errors.New("invalid unit: must be GB, GiB, or TB")
	ErrInvalidNumber     = errors.New("invalid decimal number")
	ErrTooManyDecimals   = errors.New("at most 3 decimal places are allowed")
	ErrMustBePositive    = errors.New("value must be greater than 0")
	ErrMustBeNonNegative = errors.New("value must be >= 0")
	ErrOverflowInt64     = errors.New("byte value exceeds signed 64-bit integer limit")
)

func Multiplier(u Unit) (int64, error) {
	switch u {
	case UnitGB:
		return BytesPerGB, nil
	case UnitGiB:
		return BytesPerGiB, nil
	case UnitTB:
		return BytesPerTB, nil
	default:
		return 0, ErrInvalidUnit
	}
}

func ValidUnit(u Unit) bool {
	_, err := Multiplier(u)
	return err == nil
}

// ParseQuotaString parses a user-entered positive decimal quota string with up to 3 decimal
// places into exact int64 bytes using big.Int arithmetic (never float64).
func ParseQuotaString(raw string, u Unit) (int64, error) {
	v, err := parseDecimalToBytes(raw, u, false)
	if err != nil {
		return 0, err
	}
	if v <= 0 {
		return 0, ErrMustBePositive
	}
	return v, nil
}

// ParseNonNegativeString parses a user-entered >= 0 decimal amount (e.g. reserveBytes)
// with up to 3 decimal places into exact int64 bytes.
func ParseNonNegativeString(raw string, u Unit) (int64, error) {
	return parseDecimalToBytes(raw, u, true)
}

func parseDecimalToBytes(raw string, u Unit, allowZero bool) (int64, error) {
	mult, err := Multiplier(u)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, ErrInvalidNumber
	}
	if strings.HasPrefix(s, "-") {
		if allowZero {
			return 0, ErrMustBeNonNegative
		}
		return 0, ErrMustBePositive
	}
	if strings.HasPrefix(s, "+") {
		return 0, ErrInvalidNumber
	}

	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, ErrInvalidNumber
	}
	intStr := parts[0]
	fracStr := ""
	if len(parts) == 2 {
		fracStr = parts[1]
	}
	if intStr == "" && fracStr == "" {
		return 0, ErrInvalidNumber
	}
	if intStr == "" {
		intStr = "0"
	}
	if len(fracStr) > 3 {
		return 0, ErrTooManyDecimals
	}
	for _, r := range intStr {
		if r < '0' || r > '9' {
			return 0, ErrInvalidNumber
		}
	}
	for _, r := range fracStr {
		if r < '0' || r > '9' {
			return 0, ErrInvalidNumber
		}
	}

	// Scale to thousandths: scaled = intPart * 1000 + fracPadded
	for len(fracStr) < 3 {
		fracStr += "0"
	}
	combined := intStr + fracStr
	scaled, ok := new(big.Int).SetString(combined, 10)
	if !ok {
		return 0, ErrInvalidNumber
	}

	// bytes = round_half_up(scaled * mult / 1000)
	multBig := big.NewInt(mult)
	denom := big.NewInt(1000)
	half := big.NewInt(500)

	prod := new(big.Int).Mul(scaled, multBig)
	prod.Add(prod, half)
	res := new(big.Int).Quo(prod, denom)

	maxInt64 := big.NewInt(math.MaxInt64)
	if res.Cmp(maxInt64) > 0 {
		return 0, ErrOverflowInt64
	}
	val := res.Int64()
	if !allowZero && val <= 0 {
		return 0, ErrMustBePositive
	}
	return val, nil
}

// BytesToDecimalString formats int64 bytes as a base-10 string for wire transport.
func BytesToDecimalString(b int64) string {
	return strconv.FormatInt(b, 10)
}

// ParseBytesString parses a wire-format base-10 byte string into int64.
func ParseBytesString(s string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte string %q: %w", s, err)
	}
	if v < 0 {
		return 0, ErrMustBeNonNegative
	}
	return v, nil
}

// FormatDisplay formats byte count into the selected display unit with 2 decimal places
// using exact integer rounding (never changes underlying byte thresholds).
func FormatDisplay(b int64, u Unit) string {
	mult, err := Multiplier(u)
	if err != nil {
		mult = BytesPerGB
		u = UnitGB
	}
	neg := b < 0
	absB := b
	if neg {
		absB = -b
	}
	// hundredths = round_half_up(absB * 100 / mult)
	num := new(big.Int).Mul(big.NewInt(absB), big.NewInt(100))
	multBig := big.NewInt(mult)
	half := new(big.Int).Rsh(multBig, 1)
	num.Add(num, half)
	hundredths := new(big.Int).Quo(num, multBig)

	whole := new(big.Int).Quo(hundredths, big.NewInt(100))
	frac := new(big.Int).Rem(hundredths, big.NewInt(100))
	prefix := ""
	if neg {
		prefix = "-"
	}
	return fmt.Sprintf("%s%s.%02d %s", prefix, whole.String(), frac.Int64(), string(u))
}

// FormatDisplayHonest distinguishes verified zero ("0.00 GB") from small non-zero bytes ("<0.01 GB")
// per V1.1 §4.2 so real small traffic is never misread as zero.
func FormatDisplayHonest(b int64, u Unit) string {
	if b == 0 {
		return fmt.Sprintf("0.00 %s", string(u))
	}
	mult, err := Multiplier(u)
	if err != nil {
		mult = BytesPerGB
		u = UnitGB
	}
	if b > 0 && b*100 < mult {
		return fmt.Sprintf("<0.01 %s", string(u))
	}
	return FormatDisplay(b, u)
}

// RemainingSummary computes exact remaining and exceeded bytes without rounding loss.
type RemainingSummary struct {
	RemainingBytes int64
	ExceededBytes  int64
	ExactText      string
	IsNearLimit    bool
}

func ComputeRemaining(limitBytes, usedBytes int64, displayUnit Unit) RemainingSummary {
	if limitBytes <= 0 {
		return RemainingSummary{ExactText: "不限量"}
	}
	if usedBytes >= limitBytes {
		exc := usedBytes - limitBytes
		return RemainingSummary{
			RemainingBytes: 0,
			ExceededBytes:  exc,
			ExactText:      formatExactPrecision(exc, displayUnit),
			IsNearLimit:    true,
		}
	}
	rem := limitBytes - usedBytes
	near := rem < BytesPerGB || (limitBytes > 0 && rem*10 <= limitBytes)
	return RemainingSummary{
		RemainingBytes: rem,
		ExceededBytes:  0,
		ExactText:      formatExactPrecision(rem, displayUnit),
		IsNearLimit:    near,
	}
}

func formatExactPrecision(b int64, u Unit) string {
	switch {
	case b == 0:
		return "0 B"
	case b < BytesPerKB:
		return fmt.Sprintf("%d B", b)
	case b < BytesPerMB:
		return fmt.Sprintf("%.2f KB (%d B)", float64(b)/float64(BytesPerKB), b)
	case b < BytesPerGB:
		return fmt.Sprintf("%.2f MB (%d B)", float64(b)/float64(BytesPerMB), b)
	default:
		return fmt.Sprintf("%s (%d B)", FormatDisplay(b, u), b)
	}
}

// ComputeRateMbps converts bytes transferred over durationSeconds into Mbps (decimal megabits/s).
func ComputeRateMbps(deltaBytes int64, durationSeconds float64) float64 {
	if deltaBytes <= 0 || durationSeconds <= 0 {
		return 0
	}
	return (float64(deltaBytes) * 8.0) / (durationSeconds * 1_000_000.0)
}

// EstimateSuggestedReserveBytes estimates a safety buffer based on peak Mbps and expected delay seconds.
// Returned solely as an advisory suggestion; callers must never silently overwrite user config.
func EstimateSuggestedReserveBytes(peakMbps float64, delaySeconds int64) int64 {
	if peakMbps <= 0 || delaySeconds <= 0 {
		return 0
	}
	bits := peakMbps * 1_000_000.0 * float64(delaySeconds)
	bytes := int64(math.Ceil(bits / 8.0))
	return bytes
}

// AlertSpec represents a single pre-alert threshold (either percent or fixed bytes).
type AlertSpec struct {
	Type       string `json:"type"`                 // "percent" | "bytes"
	Percent    int    `json:"percent,omitempty"`    // 1..99
	FixedBytes int64  `json:"fixedBytes,omitempty"` // > 0
}

// ResolvedAlert is a validated, deduplicated alert threshold sorted ascending by bytes.
type ResolvedAlert struct {
	Key            string
	ThresholdBytes int64
	Label          string
}

// ResolveAlertThresholds validates, converts, deduplicates, and sorts alert thresholds
// strictly within (0, triggerLineBytes).
func ResolveAlertThresholds(limitBytes, triggerLineBytes int64, specs []AlertSpec, displayUnit Unit) ([]ResolvedAlert, error) {
	if triggerLineBytes <= 0 {
		return nil, errors.New("trigger line must be positive")
	}
	seen := make(map[int64]ResolvedAlert)
	for _, s := range specs {
		var tb int64
		var label string
		switch s.Type {
		case "percent":
			if s.Percent <= 0 || s.Percent >= 100 {
				return nil, fmt.Errorf("alert percent must be between 1 and 99, got %d", s.Percent)
			}
			// exact integer threshold = floor(limitBytes * percent / 100)
			num := new(big.Int).Mul(big.NewInt(limitBytes), big.NewInt(int64(s.Percent)))
			tb = new(big.Int).Quo(num, big.NewInt(100)).Int64()
			label = fmt.Sprintf("%d%%", s.Percent)
		case "bytes":
			if s.FixedBytes <= 0 {
				return nil, errors.New("fixed alert threshold must be > 0")
			}
			tb = s.FixedBytes
			label = FormatDisplay(tb, displayUnit)
		default:
			return nil, fmt.Errorf("unknown alert type %q", s.Type)
		}
		if tb <= 0 || tb >= triggerLineBytes {
			return nil, fmt.Errorf("alert threshold %s (%d B) must be strictly between 0 and trigger line (%d B)", label, tb, triggerLineBytes)
		}
		if _, exists := seen[tb]; !exists {
			seen[tb] = ResolvedAlert{
				Key:            fmt.Sprintf("alert_%d", tb),
				ThresholdBytes: tb,
				Label:          label,
			}
		}
	}
	out := make([]ResolvedAlert, 0, len(seen))
	for _, a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ThresholdBytes < out[j].ThresholdBytes
	})
	return out, nil
}
