package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/httpapi"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/provider"
	gcpprovider "github.com/misslsf/misslsf/control-plane/internal/provider/gcp"
	mockprovider "github.com/misslsf/misslsf/control-plane/internal/provider/mock"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	fsstore "github.com/misslsf/misslsf/control-plane/internal/store/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	port := envOrDefault("PORT", "8080")
	projectID := os.Getenv("MISSLSF_GCP_PROJECT")
	firestoreDB := envOrDefault("MISSLSF_FIRESTORE_DB", "(default)")
	ownerID := envOrDefault("MISSLSF_OWNER_ID", "owner_default")
	publicEndpoint := envOrDefault("MISSLSF_PUBLIC_URL", "http://localhost:"+port)
	schedulerEmail := os.Getenv("MISSLSF_SCHEDULER_SA_EMAIL")
	signingKey := os.Getenv("MISSLSF_JWT_SIGNING_KEY")
	providerMode := envOrDefault("MISSLSF_PROVIDER", "gcp")
	storeMode := envOrDefault("MISSLSF_STORE", "firestore")

	if signingKey == "" {
		if providerMode == "mock" {
			signingKey = "ephemeral-dev-only-" + auth.RandomHex(16)
			log.Println("[WARN] MISSLSF_JWT_SIGNING_KEY not set in mock mode; generated ephemeral key")
		} else {
			log.Fatal("MISSLSF_JWT_SIGNING_KEY is required in production mode (inject via Secret Manager)")
		}
	}

	var repo store.Repository
	if storeMode == "memory" {
		repo = memstore.New()
		log.Println("Using in-memory store (development/test mode)")
	} else {
		if projectID == "" {
			log.Fatal("MISSLSF_GCP_PROJECT is required when MISSLSF_STORE=firestore")
		}
		fs, err := fsstore.New(ctx, projectID, firestoreDB)
		if err != nil {
			log.Fatalf("init firestore: %v", err)
		}
		defer fs.Close()
		repo = fs
	}

	sealed, err := store.NewSealedRepository(repo, []byte(signingKey))
	if err != nil {
		log.Fatalf("init settings encryption: %v", err)
	}
	repo = sealed
	if err := sealed.SealLegacySettings(ctx); err != nil {
		log.Printf("[WARN] encrypt existing notification credentials: %v", err)
	}

	var prov provider.CloudProvider
	if providerMode == "mock" {
		prov = mockprovider.New()
		log.Println("Using mock cloud provider")
	} else {
		gp, err := gcpprovider.NewProvider(ctx)
		if err != nil {
			log.Fatalf("init gcp provider: %v", err)
		}
		defer gp.Close()
		prov = gp
	}

	// Ensure default account record exists
	now := time.Now().UTC()
	if _, err := repo.GetAccount(ctx, ownerID); err != nil {
		_ = repo.UpsertAccount(ctx, store.Account{
			OwnerID:         ownerID,
			ConnectionID:    "conn_" + auth.RandomHex(8),
			Provider:        prov.ProviderName(),
			ProjectID:       projectID,
			ControlEndpoint: publicEndpoint,
			CreatedAt:       now,
			UpdatedAt:       now,
		})
	}

	// Optional Gmail/SMTP bootstrap from environment / Secret Manager if user provided during deploy
	if smtpUser := os.Getenv("MISSLSF_SMTP_USERNAME"); smtpUser != "" {
		smtpPass := os.Getenv("MISSLSF_SMTP_PASSWORD")
		recip := envOrDefault("MISSLSF_ALERT_EMAIL", smtpUser)
		smtpHost := envOrDefault("MISSLSF_SMTP_HOST", "smtp.gmail.com")
		smtpPort, _ := strconv.Atoi(envOrDefault("MISSLSF_SMTP_PORT", "587"))
		if existing, err := repo.GetNotificationSettings(ctx, ownerID); err != nil || !existing.EmailEnabled {
			_ = repo.SaveNotificationSettings(ctx, store.NotificationSettings{
				OwnerID:        ownerID,
				EmailEnabled:   smtpPass != "",
				EmailProvider:  "gmail",
				SMTPHost:       smtpHost,
				SMTPPort:       smtpPort,
				SMTPUsername:   smtpUser,
				SMTPPassword:   smtpPass,
				RecipientEmail: recip,
				UpdatedAt:      now,
			})
		}
	}

	authSvc := auth.NewService(repo, []byte(signingKey), publicEndpoint, schedulerEmail)
	notifier := notify.NewDispatcher(repo, func() string { return "ev_" + auth.RandomHex(10) })
	samplingEng := engine.NewSamplingEngine(repo, prov, notifier)
	policyEng := engine.NewPolicyEngine(repo, prov, samplingEng, notifier)
	memberEng := engine.NewMemberEngine(repo, notifier)

	srv := httpapi.NewServer(repo, prov, authSvc, samplingEng, policyEng, memberEng, notifier, ownerID, projectID, publicEndpoint)

	httpServer := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("misslsf control-plane listening on :%s (provider=%s, store=%s)", port, providerMode, storeMode)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}

func envOrDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
