package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

// Client performs outbound-only HTTPS calls to the user's Cloud Run control plane,
// signing every request with the node's local Ed25519 private key (no inbound port required).
type Client struct {
	endpoint   string
	agentID    string
	privateKey ed25519.PrivateKey
	httpClient *http.Client
	lastETag   string
}

func New(endpoint, agentID string, priv ed25519.PrivateKey) *Client {
	return &Client{
		endpoint:   strings.TrimRight(endpoint, "/"),
		agentID:    agentID,
		privateKey: priv,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
}

func Register(ctx context.Context, endpoint string, req apiv1.AgentRegisterRequest) (apiv1.AgentRegisterResponse, error) {
	b, _ := json.Marshal(req)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(endpoint, "/")+"/agent/v1/register", bytes.NewReader(b))
	if err != nil {
		return apiv1.AgentRegisterResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(httpReq)
	if err != nil {
		return apiv1.AgentRegisterResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return apiv1.AgentRegisterResponse{}, fmt.Errorf("register HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out apiv1.AgentRegisterResponse
	err = json.NewDecoder(resp.Body).Decode(&out)
	return out, err
}

// PollSync fetches desired peer configuration with ETag caching (returns changed=false on 304 Not Modified).
func (c *Client) PollSync(ctx context.Context, stats ...apiv1.QueueStats) (resp apiv1.AgentSyncResponse, changed bool, err error) {
	httpReq, err := c.signedRequest(ctx, http.MethodGet, "/agent/v1/sync", nil)
	if err != nil {
		return apiv1.AgentSyncResponse{}, false, err
	}
	if len(stats) > 0 {
		raw, _ := json.Marshal(stats[0])
		httpReq.Header.Set("X-Misslsf-Queue", string(raw))
	}
	if c.lastETag != "" {
		httpReq.Header.Set("If-None-Match", c.lastETag)
	}
	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return apiv1.AgentSyncResponse{}, false, err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode == http.StatusNotModified {
		return apiv1.AgentSyncResponse{}, false, nil
	}
	if httpResp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(httpResp.Body, 4096))
		return apiv1.AgentSyncResponse{}, false, fmt.Errorf("sync HTTP %d: %s", httpResp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if err := json.NewDecoder(httpResp.Body).Decode(&resp); err != nil {
		return apiv1.AgentSyncResponse{}, false, err
	}
	if et := httpResp.Header.Get("ETag"); et != "" {
		c.lastETag = et
	}
	return resp, true, nil
}

func (c *Client) ResetETag() { c.lastETag = "" }

func (c *Client) SendAck(ctx context.Context, req apiv1.AgentAckRequest) error {
	raw, _ := json.Marshal(req)
	httpReq, err := c.signedRequest(ctx, http.MethodPost, "/agent/v1/ack", raw)
	if err != nil {
		return err
	}
	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(httpResp.Body, 4096))
		return fmt.Errorf("ack HTTP %d: %s", httpResp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

type UploadError struct {
	Status     int
	RetryAfter time.Time
}

func (e *UploadError) Error() string { return fmt.Sprintf("HTTP %d", e.Status) }
func retryAfter(s string, now time.Time) time.Time {
	if seconds, err := strconv.ParseUint(s, 10, 32); err == nil {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	t, _ := http.ParseTime(s)
	return t
}

func (c *Client) SendUsage(ctx context.Context, req apiv1.AgentUsageReportRequest) error {
	raw, _ := json.Marshal(req)
	httpReq, err := c.signedRequest(ctx, http.MethodPost, "/agent/v1/usage", raw)
	if err != nil {
		return err
	}
	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		return &UploadError{httpResp.StatusCode, retryAfter(httpResp.Header.Get("Retry-After"), time.Now())}
	}
	var ack struct{ Status string }
	if err := json.NewDecoder(io.LimitReader(httpResp.Body, 4096)).Decode(&ack); err != nil || ack.Status != "ok" {
		return fmt.Errorf("unconfirmed usage response")
	}
	return nil
}

func (c *Client) signedRequest(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	tsStr := fmt.Sprintf("%d", time.Now().UTC().Unix())
	bodyHash := sha256.Sum256(body)
	payload := []byte(fmt.Sprintf("%s\n%s\n%s\n%s",
		strings.ToUpper(method), path, tsStr, hex.EncodeToString(bodyHash[:])))
	sig := ed25519.Sign(c.privateKey, payload)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Misslsf-Agent-Id", c.agentID)
	req.Header.Set("X-Misslsf-Timestamp", tsStr)
	req.Header.Set("X-Misslsf-Signature", base64.StdEncoding.EncodeToString(sig))
	return req, nil
}
