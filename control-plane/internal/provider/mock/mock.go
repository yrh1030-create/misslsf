package mock

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/provider"
)

// Provider is a programmable in-memory CloudProvider for A01-A22 acceptance tests and demos.
type Provider struct {
	mu                 sync.Mutex
	instances          map[string]provider.InstanceInfo // key: project|zone|name
	samples            []provider.NetworkDeltaSample
	operations         map[string]provider.OperationStatus
	nextOpSeq          int
	stopErrByKey       map[string]error
	startErrByKey      map[string]error
	queryErr           error
	incompletePage     bool
	stopCalls          map[string]int
	startCalls         map[string]int
	ephemeralIPOnStart map[string]string
}

func New() *Provider {
	return &Provider{
		instances:          make(map[string]provider.InstanceInfo),
		operations:         make(map[string]provider.OperationStatus),
		stopErrByKey:       make(map[string]error),
		startErrByKey:      make(map[string]error),
		stopCalls:          make(map[string]int),
		startCalls:         make(map[string]int),
		ephemeralIPOnStart: make(map[string]string),
	}
}

func instKey(project, zone, name string) string {
	return project + "/" + zone + "/" + name
}

func (m *Provider) ProviderName() string { return "gcp" }

func (m *Provider) PutInstance(info provider.InstanceInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.instances[instKey(info.ProjectID, info.Zone, info.Name)] = info
}

func (m *Provider) SetInstanceState(project, zone, name, state string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := instKey(project, zone, name)
	if inst, ok := m.instances[k]; ok {
		inst.State = state
		m.instances[k] = inst
	}
}

func (m *Provider) RebuildInstanceWithNewID(project, zone, name, newNumericID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := instKey(project, zone, name)
	if inst, ok := m.instances[k]; ok {
		inst.InstanceID = newNumericID
		m.instances[k] = inst
	}
}

func (m *Provider) SetNextStartIP(project, zone, name, newIP string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ephemeralIPOnStart[instKey(project, zone, name)] = newIP
}

func (m *Provider) SetStopError(project, zone, name string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := instKey(project, zone, name)
	if err == nil {
		delete(m.stopErrByKey, k)
	} else {
		m.stopErrByKey[k] = err
	}
}

func (m *Provider) SetQueryError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queryErr = err
}

func (m *Provider) SetIncompletePagination(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.incompletePage = v
}

func (m *Provider) AddSamples(samples ...provider.NetworkDeltaSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.samples = append(m.samples, samples...)
}

func (m *Provider) StopCallCount(project, zone, name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopCalls[instKey(project, zone, name)]
}

func (m *Provider) StartCallCount(project, zone, name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.startCalls[instKey(project, zone, name)]
}

func (m *Provider) ListInstances(_ context.Context, projectID string) ([]provider.InstanceInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []provider.InstanceInfo
	for _, inst := range m.instances {
		if projectID == "" || inst.ProjectID == projectID {
			out = append(out, inst)
		}
	}
	return out, nil
}

func (m *Provider) GetInstance(_ context.Context, projectID, zone, name string) (provider.InstanceInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[instKey(projectID, zone, name)]
	if !ok {
		return provider.InstanceInfo{}, provider.ErrInstanceNotFound
	}
	return inst, nil
}

func (m *Provider) QueryNetworkBytes(_ context.Context, projectID string, instanceIDs []string, startUtc, endUtc time.Time) ([]provider.NetworkDeltaSample, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.queryErr != nil {
		return nil, false, m.queryErr
	}
	allowed := make(map[string]bool, len(instanceIDs))
	for _, id := range instanceIDs {
		allowed[id] = true
	}
	var out []provider.NetworkDeltaSample
	for _, sm := range m.samples {
		if projectID != "" && sm.ProjectID != projectID {
			continue
		}
		if len(allowed) > 0 && !allowed[sm.InstanceID] {
			continue
		}
		if !sm.IntervalEnd.After(startUtc) || !sm.IntervalStart.Before(endUtc) {
			continue
		}
		out = append(out, sm)
	}
	return out, !m.incompletePage, nil
}

func (m *Provider) StartInstance(_ context.Context, projectID, zone, name string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := instKey(projectID, zone, name)
	m.startCalls[k]++
	if err, ok := m.startErrByKey[k]; ok {
		return "", err
	}
	inst, ok := m.instances[k]
	if !ok {
		return "", provider.ErrInstanceNotFound
	}
	if !inst.PowerAuthorized {
		return "", &provider.PermissionError{
			MissingPermissions: []string{"compute.instances.start"},
			RepairHint:         fmt.Sprintf("gcloud compute instances add-iam-policy-binding %s --zone=%s --role=projects/%s/roles/misslsf.instancePower", name, zone, projectID),
		}
	}
	inst.State = "RUNNING"
	if nextIP, has := m.ephemeralIPOnStart[k]; has && nextIP != "" {
		inst.PublicIP = nextIP
		delete(m.ephemeralIPOnStart, k)
	}
	m.instances[k] = inst
	m.nextOpSeq++
	opID := fmt.Sprintf("op-start-%d", m.nextOpSeq)
	m.operations[opID] = provider.OperationStatus{OperationID: opID, Done: true}
	return opID, nil
}

func (m *Provider) StopInstance(_ context.Context, projectID, zone, name string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := instKey(projectID, zone, name)
	m.stopCalls[k]++
	if err, ok := m.stopErrByKey[k]; ok {
		return "", err
	}
	inst, ok := m.instances[k]
	if !ok {
		return "", provider.ErrInstanceNotFound
	}
	if !inst.PowerAuthorized {
		return "", &provider.PermissionError{
			MissingPermissions: []string{"compute.instances.stop"},
			RepairHint:         fmt.Sprintf("gcloud compute instances add-iam-policy-binding %s --zone=%s --role=projects/%s/roles/misslsf.instancePower", name, zone, projectID),
		}
	}
	inst.State = "TERMINATED"
	m.instances[k] = inst
	m.nextOpSeq++
	opID := fmt.Sprintf("op-stop-%d", m.nextOpSeq)
	m.operations[opID] = provider.OperationStatus{OperationID: opID, Done: true}
	return opID, nil
}

func (m *Provider) GetZoneOperation(_ context.Context, _, _, operationID string) (provider.OperationStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	op, ok := m.operations[operationID]
	if !ok {
		return provider.OperationStatus{OperationID: operationID, Done: true}, nil
	}
	return op, nil
}
