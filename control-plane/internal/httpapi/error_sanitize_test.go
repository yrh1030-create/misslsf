package httpapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeUserErrorHidesRPCAndInternalLinks(t *testing.T) {
	rawIndexErr := `rpc error: code = FailedPrecondition desc = The query requires an index. You can create it here: https://console.firebase.google.com/v1/r/project/secret-proj-999/firestore/indexes?create_composite=Clxwcm9qZWN0`
	status, code, msg := sanitizeUserError(http.StatusInternalServerError, "TRENDS_FAILED", rawIndexErr)
	if status != http.StatusServiceUnavailable || code != "DB_INDEX_REQUIRED" {
		t.Fatalf("expected 503 DB_INDEX_REQUIRED, got %d %s", status, code)
	}
	for _, forbidden := range []string{"FailedPrecondition", "rpc error", "console.firebase.google.com", "secret-proj-999", "create_composite"} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("sanitized message leaked forbidden token %q: %s", forbidden, msg)
		}
	}
	if !strings.Contains(msg, "索引") {
		t.Fatalf("expected helpful Chinese index hint, got: %s", msg)
	}

	rawRPCErr := `googleapi: Error 403: PermissionDenied on projects/secret-proj-999/databases/(default)/documents`
	_, _, msg2 := sanitizeUserError(http.StatusInternalServerError, "INTERNAL", rawRPCErr)
	if strings.Contains(msg2, "secret-proj-999") || strings.Contains(msg2, "googleapi") {
		t.Fatalf("leaked internal RPC details: %s", msg2)
	}

	// Normal Chinese domain error must remain untouched
	_, _, okMsg := sanitizeUserError(http.StatusBadRequest, "INVALID_POLICY", "提前停机安全余量必须小于月额度")
	if okMsg != "提前停机安全余量必须小于月额度" {
		t.Fatalf("unexpectedly altered domain message: %s", okMsg)
	}
}

func TestFirestoreIndexesManifestCoversAllCompositeQueries(t *testing.T) {
	manifestPath := filepath.Join("..", "..", "..", "deploy", "firestore.indexes.json")
	rootPath := filepath.Join("..", "..", "..", "firestore.indexes.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("failed to read deploy/firestore.indexes.json: %v", err)
	}
	rootRaw, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatalf("failed to read root firestore.indexes.json: %v", err)
	}
	if strings.TrimSpace(string(raw)) != strings.TrimSpace(string(rootRaw)) {
		t.Fatalf("root firestore.indexes.json and deploy/firestore.indexes.json diverged")
	}
	var parsed struct {
		Indexes []struct {
			CollectionGroup string `json:"collectionGroup"`
			QueryScope      string `json:"queryScope"`
			Fields          []struct {
				FieldPath string `json:"fieldPath"`
				Order     string `json:"order"`
			} `json:"fields"`
		} `json:"indexes"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON in firestore.indexes.json: %v", err)
	}
	hasUsageBuckets := false
	hasNodeAgents3 := false
	hasNodeAgents2 := false
	hasGuestReqStatus := false
	hasAuditUnreadLatest := false
	for _, idx := range parsed.Indexes {
		if idx.CollectionGroup == "usage_buckets" && len(idx.Fields) == 2 &&
			idx.Fields[0].FieldPath == "nodeKey" && idx.Fields[0].Order == "ASCENDING" &&
			idx.Fields[1].FieldPath == "bucketHour" && idx.Fields[1].Order == "ASCENDING" {
			hasUsageBuckets = true
		}
		if idx.CollectionGroup == "node_agents" && len(idx.Fields) == 3 &&
			idx.Fields[0].FieldPath == "OwnerID" && idx.Fields[1].FieldPath == "NodeKey" && idx.Fields[2].FieldPath == "Revoked" {
			hasNodeAgents3 = true
		}
		if idx.CollectionGroup == "node_agents" && len(idx.Fields) == 2 &&
			idx.Fields[0].FieldPath == "OwnerID" && idx.Fields[1].FieldPath == "Revoked" {
			hasNodeAgents2 = true
		}
		if idx.CollectionGroup == "guest_requests" && len(idx.Fields) == 2 &&
			idx.Fields[0].FieldPath == "OwnerID" && idx.Fields[1].FieldPath == "Status" {
			hasGuestReqStatus = true
		}
		if idx.CollectionGroup == "audit_events" && len(idx.Fields) == 2 &&
			idx.Fields[0].FieldPath == "Read" && idx.Fields[0].Order == "ASCENDING" &&
			idx.Fields[1].FieldPath == "TimestampUtc" && idx.Fields[1].Order == "DESCENDING" {
			hasAuditUnreadLatest = true
		}
	}
	if !hasUsageBuckets || !hasNodeAgents3 || !hasNodeAgents2 || !hasGuestReqStatus || !hasAuditUnreadLatest {
		t.Fatalf("missing required composite indexes: usageBuckets=%v nodeAgents3=%v nodeAgents2=%v guestReq=%v auditUnreadLatest=%v",
			hasUsageBuckets, hasNodeAgents3, hasNodeAgents2, hasGuestReqStatus, hasAuditUnreadLatest)
	}
}
