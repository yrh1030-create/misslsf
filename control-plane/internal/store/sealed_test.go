package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
)

func TestSealedSettings(t *testing.T) {
	ctx := context.Background()
	raw := memstore.New()
	_ = raw.UpsertAccount(ctx, store.Account{OwnerID: "o"})
	// Plaintext written by an older version.
	_ = raw.SaveNotificationSettings(ctx, store.NotificationSettings{OwnerID: "o", SMTPUsername: "u", SMTPPassword: "app-pass", WebhookToken: "hook"})
	sealed, err := store.NewSealedRepository(raw, []byte("key-one"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := sealed.GetNotificationSettings(ctx, "o"); got.SMTPPassword != "app-pass" {
		t.Fatal("legacy value unreadable")
	}
	if err := sealed.SealLegacySettings(ctx); err != nil {
		t.Fatal(err)
	}
	saved, _ := raw.GetNotificationSettings(ctx, "o")
	for _, v := range []string{saved.SMTPPassword, saved.WebhookToken} {
		if !strings.HasPrefix(v, "enc:v1:") || strings.Contains(v, "app-pass") || strings.Contains(v, "hook") {
			t.Fatalf("not sealed: %q", v)
		}
	}
	if err := sealed.SealLegacySettings(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := raw.GetNotificationSettings(ctx, "o"); again.SMTPPassword != saved.SMTPPassword {
		t.Fatal("sealed twice")
	}
	got, err := sealed.GetNotificationSettings(ctx, "o")
	if err != nil || got.SMTPPassword != "app-pass" || got.WebhookToken != "hook" || got.SMTPUsername != "u" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	other, _ := store.NewSealedRepository(raw, []byte("key-two"))
	if got, err := other.GetNotificationSettings(ctx, "o"); err != nil || got.SMTPPassword != "" || got.SMTPUsername != "u" {
		t.Fatalf("wrong key: %+v %v", got, err)
	}
}
