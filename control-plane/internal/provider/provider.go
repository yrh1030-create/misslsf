package provider

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	ErrInstanceNotFound = errors.New("cloud instance not found")
	ErrTimeout          = errors.New("cloud provider request timed out")
)

// PermissionError carries exact missing cloud permissions and a copyable repair guide.
type PermissionError struct {
	MissingPermissions []string
	RepairHint         string
	Cause              error
}

func (e *PermissionError) Error() string {
	return fmt.Sprintf("missing cloud permissions %v: %v", e.MissingPermissions, e.Cause)
}

func (e *PermissionError) Unwrap() error { return e.Cause }

func IsPermissionError(err error) (*PermissionError, bool) {
	var pe *PermissionError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}

// InstanceInfo is the cloud-agnostic VM metadata model.
type InstanceInfo struct {
	ProjectID              string
	Zone                   string
	InstanceID             string // Immutable 64-bit numeric ID string
	Name                   string
	State                  string // RUNNING, STOPPING, TERMINATED, STAGING, SUSPENDED
	NetworkTier            string // STANDARD, PREMIUM, UNKNOWN
	PublicIP               string
	IsManagedInstanceGroup bool
	PowerAuthorized        bool
}

// NetworkDeltaSample represents a single interval delta returned by cloud monitoring.
type NetworkDeltaSample struct {
	ProjectID     string
	Zone          string
	InstanceID    string
	MetricType    string // "egress" | "ingress"
	LabelsHash    string // canonical hash of full metric + resource labels
	IntervalStart time.Time
	IntervalEnd   time.Time
	Bytes         int64
}

// OperationStatus describes an asynchronous cloud power operation.
type OperationStatus struct {
	OperationID string
	Done        bool
	ErrorCode   string
	ErrorMsg    string
}

// CloudProvider abstracts cloud-specific discovery, traffic monitoring, and VM power control.
type CloudProvider interface {
	ProviderName() string
	ListInstances(ctx context.Context, projectID string) ([]InstanceInfo, error)
	GetInstance(ctx context.Context, projectID, zone, name string) (InstanceInfo, error)
	QueryNetworkBytes(ctx context.Context, projectID string, instanceIDs []string, startUtc, endUtc time.Time) (samples []NetworkDeltaSample, paginationComplete bool, err error)
	StartInstance(ctx context.Context, projectID, zone, name string) (operationID string, err error)
	StopInstance(ctx context.Context, projectID, zone, name string) (operationID string, err error)
	GetZoneOperation(ctx context.Context, projectID, zone, operationID string) (OperationStatus, error)
}
