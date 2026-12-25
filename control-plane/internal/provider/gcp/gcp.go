package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	monitoring "cloud.google.com/go/monitoring/apiv3/v2"
	"cloud.google.com/go/monitoring/apiv3/v2/monitoringpb"
	"github.com/misslsf/misslsf/control-plane/internal/provider"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	metricSentBytes     = "compute.googleapis.com/instance/network/sent_bytes_count"
	metricReceivedBytes = "compute.googleapis.com/instance/network/received_bytes_count"
)

// Provider implements provider.CloudProvider using official Google Cloud Compute Engine
// and Cloud Monitoring SDKs authenticated via Cloud Run Application Default Credentials.
type Provider struct {
	instancesClient *compute.InstancesClient
	zoneOpsClient   *compute.ZoneOperationsClient
	metricsClient   *monitoring.MetricClient
}

func NewProvider(ctx context.Context) (*Provider, error) {
	ic, err := compute.NewInstancesRESTClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("create compute instances client: %w", err)
	}
	zc, err := compute.NewZoneOperationsRESTClient(ctx)
	if err != nil {
		_ = ic.Close()
		return nil, fmt.Errorf("create zone operations client: %w", err)
	}
	mc, err := monitoring.NewMetricClient(ctx)
	if err != nil {
		_ = ic.Close()
		_ = zc.Close()
		return nil, fmt.Errorf("create monitoring metric client: %w", err)
	}
	return &Provider{
		instancesClient: ic,
		zoneOpsClient:   zc,
		metricsClient:   mc,
	}, nil
}

func (p *Provider) Close() error {
	var firstErr error
	for _, fn := range []func() error{p.instancesClient.Close, p.zoneOpsClient.Close, p.metricsClient.Close} {
		if err := fn(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *Provider) ProviderName() string { return "gcp" }

func (p *Provider) ListInstances(ctx context.Context, projectID string) ([]provider.InstanceInfo, error) {
	it := p.instancesClient.AggregatedList(ctx, &computepb.AggregatedListInstancesRequest{
		Project: projectID,
	})
	var out []provider.InstanceInfo
	for {
		pair, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, wrapGCPError(err, projectID, "", "", []string{"compute.instances.list"})
		}
		for _, inst := range pair.Value.GetInstances() {
			info := mapComputeInstance(projectID, inst)
			info.PowerAuthorized = p.checkPowerPerm(ctx, projectID, info.Zone, info.Name)
			out = append(out, info)
		}
	}
	return out, nil
}

func (p *Provider) GetInstance(ctx context.Context, projectID, zone, name string) (provider.InstanceInfo, error) {
	inst, err := p.instancesClient.Get(ctx, &computepb.GetInstanceRequest{
		Project:  projectID,
		Zone:     zone,
		Instance: name,
	})
	if err != nil {
		return provider.InstanceInfo{}, wrapGCPError(err, projectID, zone, name, []string{"compute.instances.get"})
	}
	info := mapComputeInstance(projectID, inst)
	info.PowerAuthorized = p.checkPowerPerm(ctx, projectID, zone, name)
	return info, nil
}

func (p *Provider) checkPowerPerm(ctx context.Context, projectID, zone, name string) bool {
	resp, err := p.instancesClient.TestIamPermissions(ctx, &computepb.TestIamPermissionsInstanceRequest{
		Project:  projectID,
		Zone:     zone,
		Resource: name,
		TestPermissionsRequestResource: &computepb.TestPermissionsRequest{
			Permissions: []string{"compute.instances.stop", "compute.instances.start"},
		},
	})
	if err != nil {
		return false
	}
	hasStop, hasStart := false, false
	for _, perm := range resp.GetPermissions() {
		if perm == "compute.instances.stop" {
			hasStop = true
		}
		if perm == "compute.instances.start" {
			hasStart = true
		}
	}
	return hasStop && hasStart
}

func (p *Provider) QueryNetworkBytes(ctx context.Context, projectID string, instanceIDs []string, startUtc, endUtc time.Time) ([]provider.NetworkDeltaSample, bool, error) {
	var all []provider.NetworkDeltaSample
	for _, m := range []struct {
		metric string
		dir    string
	}{
		{metricSentBytes, "egress"},
		{metricReceivedBytes, "ingress"},
	} {
		part, complete, err := p.querySingleMetric(ctx, projectID, instanceIDs, m.metric, m.dir, startUtc, endUtc)
		if err != nil {
			return nil, false, err
		}
		if !complete {
			return nil, false, nil
		}
		all = append(all, part...)
	}
	return all, true, nil
}

func (p *Provider) querySingleMetric(ctx context.Context, projectID string, instanceIDs []string, metricType, dir string, startUtc, endUtc time.Time) ([]provider.NetworkDeltaSample, bool, error) {
	filter := fmt.Sprintf(`metric.type = %q AND resource.type = "gce_instance"`, metricType)
	if len(instanceIDs) > 0 {
		var quoted []string
		for _, id := range instanceIDs {
			quoted = append(quoted, fmt.Sprintf(`resource.labels.instance_id = %q`, id))
		}
		filter += " AND (" + strings.Join(quoted, " OR ") + ")"
	}

	req := &monitoringpb.ListTimeSeriesRequest{
		Name:   "projects/" + projectID,
		Filter: filter,
		Interval: &monitoringpb.TimeInterval{
			StartTime: timestamppb.New(startUtc.UTC()),
			EndTime:   timestamppb.New(endUtc.UTC()),
		},
		View: monitoringpb.ListTimeSeriesRequest_FULL,
	}

	it := p.metricsClient.ListTimeSeries(ctx, req)
	var samples []provider.NetworkDeltaSample
	for {
		ts, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, false, wrapGCPError(err, projectID, "", "", []string{"monitoring.timeSeries.list"})
		}

		resLabels := ts.GetResource().GetLabels()
		metLabels := ts.GetMetric().GetLabels()
		instID := resLabels["instance_id"]
		zone := resLabels["zone"]
		labelsHash := hashLabelMaps(resLabels, metLabels)

		for _, pt := range ts.GetPoints() {
			iv := pt.GetInterval()
			if iv == nil || iv.GetStartTime() == nil || iv.GetEndTime() == nil {
				continue
			}
			val := pt.GetValue().GetInt64Value()
			if val == 0 {
				if dv := pt.GetValue().GetDoubleValue(); dv > 0 {
					val = int64(dv)
				}
			}
			if val < 0 {
				continue
			}
			samples = append(samples, provider.NetworkDeltaSample{
				ProjectID:     projectID,
				Zone:          zone,
				InstanceID:    instID,
				MetricType:    dir,
				LabelsHash:    labelsHash,
				IntervalStart: iv.GetStartTime().AsTime().UTC(),
				IntervalEnd:   iv.GetEndTime().AsTime().UTC(),
				Bytes:         val,
			})
		}
	}
	return samples, true, nil
}

func (p *Provider) StartInstance(ctx context.Context, projectID, zone, name string) (string, error) {
	op, err := p.instancesClient.Start(ctx, &computepb.StartInstanceRequest{
		Project:  projectID,
		Zone:     zone,
		Instance: name,
	})
	if err != nil {
		return "", wrapGCPError(err, projectID, zone, name, []string{"compute.instances.start"})
	}
	return op.Name(), nil
}

func (p *Provider) StopInstance(ctx context.Context, projectID, zone, name string) (string, error) {
	op, err := p.instancesClient.Stop(ctx, &computepb.StopInstanceRequest{
		Project:  projectID,
		Zone:     zone,
		Instance: name,
	})
	if err != nil {
		return "", wrapGCPError(err, projectID, zone, name, []string{"compute.instances.stop"})
	}
	return op.Name(), nil
}

func (p *Provider) GetZoneOperation(ctx context.Context, projectID, zone, operationID string) (provider.OperationStatus, error) {
	op, err := p.zoneOpsClient.Get(ctx, &computepb.GetZoneOperationRequest{
		Project:   projectID,
		Zone:      zone,
		Operation: operationID,
	})
	if err != nil {
		return provider.OperationStatus{}, wrapGCPError(err, projectID, zone, "", []string{"compute.zoneOperations.get"})
	}
	res := provider.OperationStatus{
		OperationID: operationID,
		Done:        op.GetStatus() == computepb.Operation_DONE,
	}
	if op.GetError() != nil && len(op.GetError().GetErrors()) > 0 {
		e0 := op.GetError().GetErrors()[0]
		res.ErrorCode = e0.GetCode()
		res.ErrorMsg = e0.GetMessage()
	}
	return res, nil
}

func mapComputeInstance(projectID string, inst *computepb.Instance) provider.InstanceInfo {
	zoneParts := strings.Split(inst.GetZone(), "/")
	zone := zoneParts[len(zoneParts)-1]

	netTier := "UNKNOWN"
	publicIP := ""
	for _, ni := range inst.GetNetworkInterfaces() {
		for _, ac := range ni.GetAccessConfigs() {
			if ac.GetNatIP() != "" {
				publicIP = ac.GetNatIP()
			}
			if ac.GetNetworkTier() != "" {
				netTier = ac.GetNetworkTier()
			}
		}
	}

	isMIG := false
	if md := inst.GetMetadata(); md != nil {
		for _, item := range md.GetItems() {
			if item.GetKey() == "created-by" && strings.Contains(item.GetValue(), "instanceGroupManagers") {
				isMIG = true
			}
		}
	}

	return provider.InstanceInfo{
		ProjectID:              projectID,
		Zone:                   zone,
		InstanceID:             strconv.FormatUint(inst.GetId(), 10),
		Name:                   inst.GetName(),
		State:                  inst.GetStatus(),
		NetworkTier:            netTier,
		PublicIP:               publicIP,
		IsManagedInstanceGroup: isMIG,
	}
}

func hashLabelMaps(res, met map[string]string) string {
	var pairs []string
	for k, v := range res {
		pairs = append(pairs, "r:"+k+"="+v)
	}
	for k, v := range met {
		pairs = append(pairs, "m:"+k+"="+v)
	}
	sort.Strings(pairs)
	sum := sha256.Sum256([]byte(strings.Join(pairs, "&")))
	return hex.EncodeToString(sum[:8])
}

func wrapGCPError(err error, projectID, zone, instanceName string, perms []string) error {
	if err == nil {
		return nil
	}
	isPerm := false
	isNotFound := false
	var gErr *googleapi.Error
	if errors.As(err, &gErr) {
		if gErr.Code == 403 {
			isPerm = true
		} else if gErr.Code == 404 {
			isNotFound = true
		}
	}
	if st, ok := status.FromError(err); ok {
		if st.Code() == codes.PermissionDenied {
			isPerm = true
		} else if st.Code() == codes.NotFound {
			isNotFound = true
		}
	}
	if isNotFound {
		return fmt.Errorf("%w: %v", provider.ErrInstanceNotFound, err)
	}
	if isPerm {
		hint := fmt.Sprintf("请在 Cloud Shell 运行部署脚本授权，或对项目 %s 授予最小角色 misslsf.viewer", projectID)
		if instanceName != "" && zone != "" {
			hint = fmt.Sprintf("./deploy/gcp-deploy.sh grant-vm --project %s --zone %s --instance %s", projectID, zone, instanceName)
		}
		return &provider.PermissionError{
			MissingPermissions: perms,
			RepairHint:         hint,
			Cause:              err,
		}
	}
	return err
}
