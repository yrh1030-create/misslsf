package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"strings"
)

const sealedPrefix = "enc:v1:"

// SealedRepository encrypts notification credentials before they reach the database.
// The key is derived from the signing key held in Secret Manager, so reading Firestore
// alone never reveals the Gmail app password or webhook token.
type SealedRepository struct {
	Repository
	aead cipher.AEAD
}

func NewSealedRepository(repo Repository, masterKey []byte) (*SealedRepository, error) {
	if len(masterKey) == 0 {
		return nil, errors.New("empty settings encryption key")
	}
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("misslsf/notification-settings/v1"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SealedRepository{Repository: repo, aead: aead}, nil
}

func (s *SealedRepository) seal(owner, field, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := s.aead.Seal(nonce, nonce, []byte(plain), []byte(owner+"\x00"+field))
	return sealedPrefix + base64.RawStdEncoding.EncodeToString(out), nil
}

// open returns legacy plaintext unchanged so existing installations keep working.
func (s *SealedRepository) open(owner, field, value string) (string, error) {
	if !strings.HasPrefix(value, sealedPrefix) {
		return value, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value, sealedPrefix))
	if err != nil || len(raw) < s.aead.NonceSize() {
		return "", errors.New("malformed sealed credential")
	}
	n := s.aead.NonceSize()
	plain, err := s.aead.Open(nil, raw[:n], raw[n:], []byte(owner+"\x00"+field))
	return string(plain), err
}

func (s *SealedRepository) SaveNotificationSettings(ctx context.Context, cfg NotificationSettings) error {
	var err error
	if cfg.SMTPPassword, err = s.seal(cfg.OwnerID, "smtp", cfg.SMTPPassword); err != nil {
		return err
	}
	if cfg.WebhookToken, err = s.seal(cfg.OwnerID, "webhook", cfg.WebhookToken); err != nil {
		return err
	}
	return s.Repository.SaveNotificationSettings(ctx, cfg)
}

func (s *SealedRepository) GetNotificationSettings(ctx context.Context, owner string) (NotificationSettings, error) {
	cfg, err := s.Repository.GetNotificationSettings(ctx, owner)
	if err != nil {
		return cfg, err
	}
	// An unreadable credential (rotated signing key) is treated as missing, so the app
	// asks for it again while the other settings stay usable.
	if cfg.SMTPPassword, err = s.open(owner, "smtp", cfg.SMTPPassword); err != nil {
		log.Print("[WARN] SMTP password cannot be decrypted; enter it again in the app")
		cfg.SMTPPassword = ""
	}
	if cfg.WebhookToken, err = s.open(owner, "webhook", cfg.WebhookToken); err != nil {
		log.Print("[WARN] webhook token cannot be decrypted; enter it again in the app")
		cfg.WebhookToken = ""
	}
	return cfg, nil
}

// SealLegacySettings encrypts credentials saved in plaintext by versions before 1.3.3.
func (s *SealedRepository) SealLegacySettings(ctx context.Context) error {
	accounts, err := s.Repository.ListAccounts(ctx)
	if err != nil {
		return err
	}
	legacy := func(v string) bool { return v != "" && !strings.HasPrefix(v, sealedPrefix) }
	var failures []error
	for _, acc := range accounts {
		cfg, err := s.Repository.GetNotificationSettings(ctx, acc.OwnerID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if !legacy(cfg.SMTPPassword) && !legacy(cfg.WebhookToken) {
			continue
		}
		// Decrypt any already sealed field first; never overwrite one we cannot read.
		if cfg.SMTPPassword, err = s.open(acc.OwnerID, "smtp", cfg.SMTPPassword); err != nil {
			failures = append(failures, err)
			continue
		}
		if cfg.WebhookToken, err = s.open(acc.OwnerID, "webhook", cfg.WebhookToken); err != nil {
			failures = append(failures, err)
			continue
		}
		cfg.OwnerID = acc.OwnerID
		if err := s.SaveNotificationSettings(ctx, cfg); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
