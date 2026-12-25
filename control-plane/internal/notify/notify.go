package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
)

// Message represents a single outbound alert or operational notification.
// Public server IPs MUST be omitted from notifications by default (PRD §6.3).
type Message struct {
	OwnerID   string
	Category  string
	Severity  string // info | warning | critical
	Title     string
	Body      string
	NodeAlias string
	PeriodKey string
	Direction string
	Bytes     int64
	Action    string
	Result    string
}

// DeliveryResult summarizes the outcome across configured channels.
type DeliveryResult struct {
	InAppSaved   bool   `json:"inAppSaved"`
	EmailAttempt bool   `json:"emailAttempted"`
	EmailSent    bool   `json:"emailSent"`
	EmailError   string `json:"emailError,omitempty"`
	WebhookSent  bool   `json:"webhookSent"`
	WebhookError string `json:"webhookError,omitempty"`
}

// EmailSender allows swapping real Gmail/SMTP sending with a spy in unit tests.
type EmailSender interface {
	SendEmail(ctx context.Context, cfg store.NotificationSettings, subject, body string) error
}

// Dispatcher persists every alert into in-app history first, then fans out to user-configured
// Gmail/SMTP email and optional webhook channels. Channel errors NEVER block power stop actions.
type Dispatcher struct {
	repo        store.Repository
	emailSender EmailSender
	httpClient  *http.Client
	idGen       func() string
}

func NewDispatcher(repo store.Repository, idGen func() string) *Dispatcher {
	return &Dispatcher{
		repo:        repo,
		emailSender: &SMTPSender{},
		httpClient:  &http.Client{Timeout: 8 * time.Second},
		idGen:       idGen,
	}
}

func (d *Dispatcher) WithEmailSender(s EmailSender) {
	if s != nil {
		d.emailSender = s
	}
}

// Dispatch records the in-app event unconditionally and attempts configured external delivery.
func (d *Dispatcher) Dispatch(ctx context.Context, msg Message) DeliveryResult {
	res := DeliveryResult{}

	ev := store.AuditEvent{
		EventID:      d.idGen(),
		OwnerID:      msg.OwnerID,
		TimestampUtc: time.Now().UTC(),
		Category:     msg.Category,
		Severity:     msg.Severity,
		NodeAlias:    msg.NodeAlias,
		PeriodKey:    msg.PeriodKey,
		Direction:    msg.Direction,
		Bytes:        msg.Bytes,
		Action:       msg.Action,
		Result:       msg.Result,
		Message:      fmt.Sprintf("%s — %s", msg.Title, msg.Body),
		Read:         false,
	}
	if err := d.repo.AppendAuditEvent(ctx, ev); err == nil {
		res.InAppSaved = true
	}

	cfg, err := d.repo.GetNotificationSettings(ctx, msg.OwnerID)
	if err != nil {
		return res
	}

	if cfg.EmailEnabled && cfg.RecipientEmail != "" {
		res.EmailAttempt = true
		subject := fmt.Sprintf("[misslsf] %s", msg.Title)
		fullBody := fmt.Sprintf("%s\n\n%s\n\n---\n时间 (UTC): %s\n节点: %s\n周期: %s\n(为保护隐私，邮件通知默认隐藏服务器公网 IP)\n",
			msg.Title, msg.Body, ev.TimestampUtc.Format(time.RFC3339), safeDash(msg.NodeAlias), safeDash(msg.PeriodKey))
		if err := d.emailSender.SendEmail(ctx, cfg, subject, fullBody); err != nil {
			res.EmailError = err.Error()
		} else {
			res.EmailSent = true
		}
	}

	if cfg.WebhookEnabled && cfg.WebhookURL != "" {
		if err := d.sendWebhook(ctx, cfg, msg); err != nil {
			res.WebhookError = err.Error()
		} else {
			res.WebhookSent = true
		}
	}
	return res
}

func safeDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (d *Dispatcher) sendWebhook(ctx context.Context, cfg store.NotificationSettings, msg Message) error {
	var bodyReader *bytes.Reader
	contentType := "application/json"

	switch cfg.WebhookType {
	case "ntfy":
		bodyReader = bytes.NewReader([]byte(msg.Body))
		contentType = "text/plain; charset=utf-8"
	case "telegram":
		payload, _ := json.Marshal(map[string]string{
			"text": fmt.Sprintf("[misslsf] %s\n%s", msg.Title, msg.Body),
		})
		bodyReader = bytes.NewReader(payload)
	default:
		payload, _ := json.Marshal(map[string]any{
			"app":       "misslsf",
			"category":  msg.Category,
			"severity":  msg.Severity,
			"title":     msg.Title,
			"body":      msg.Body,
			"nodeAlias": msg.NodeAlias,
			"periodKey": msg.PeriodKey,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		bodyReader = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if cfg.WebhookType == "ntfy" {
		req.Header.Set("Title", msg.Title)
		if cfg.WebhookToken != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.WebhookToken)
		}
	} else if cfg.WebhookToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.WebhookToken)
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// SMTPSender sends UTF-8 emails via Gmail SMTP (smtp.gmail.com:587 STARTTLS or 465 SSL)
// or any user-configured SMTP relay using standard App Password authentication.
type SMTPSender struct{}

func (s *SMTPSender) SendEmail(ctx context.Context, cfg store.NotificationSettings, subject, body string) error {
	host := strings.TrimSpace(cfg.SMTPHost)
	port := cfg.SMTPPort
	if cfg.EmailProvider == "" || cfg.EmailProvider == "gmail" {
		if host == "" {
			host = "smtp.gmail.com"
		}
		if port == 0 {
			port = 587
		}
	}
	if host == "" || port <= 0 {
		return errors.New("SMTP host/port is not configured")
	}
	if cfg.SMTPUsername == "" || cfg.SMTPPassword == "" {
		return errors.New("Gmail/SMTP 用户名或应用专用密码未配置（请前往 Google 账号生成 16 位应用专用密码）")
	}
	if cfg.RecipientEmail == "" {
		return errors.New("收件人邮箱未配置")
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	rawMsg := buildUTF8Email(cfg.SMTPUsername, cfg.RecipientEmail, subject, body)

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var client *smtp.Client
	var err error

	if port == 465 {
		tlsConn, dialErr := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		if dialErr != nil {
			return fmt.Errorf("SMTP SSL connect failed: %w", dialErr)
		}
		client, err = smtp.NewClient(tlsConn, host)
		if err != nil {
			_ = tlsConn.Close()
			return fmt.Errorf("SMTP client init failed: %w", err)
		}
	} else {
		conn, dialErr := dialer.DialContext(ctx, "tcp", addr)
		if dialErr != nil {
			return fmt.Errorf("SMTP connect failed: %w", dialErr)
		}
		client, err = smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("SMTP client init failed: %w", err)
		}
		if ok, _ := client.Extension("STARTTLS"); ok {
			if tlsErr := client.StartTLS(&tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			}); tlsErr != nil {
				_ = client.Close()
				return fmt.Errorf("SMTP STARTTLS failed: %w", tlsErr)
			}
		}
	}
	defer client.Close()

	auth := smtp.PlainAuth("", cfg.SMTPUsername, cfg.SMTPPassword, host)
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("Gmail/SMTP 认证失败（请确认已开启两步验证并使用 16 位应用专用密码）: %w", err)
	}
	if err := client.Mail(cfg.SMTPUsername); err != nil {
		return err
	}
	if err := client.Rcpt(cfg.RecipientEmail); err != nil {
		return err
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(rawMsg)); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func buildUTF8Email(from, to, subject, body string) string {
	encodedSubject := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subject)) + "?="
	encodedBody := base64.StdEncoding.EncodeToString([]byte(body))
	var b strings.Builder
	b.WriteString("From: misslsf Alert <" + sanitizeHeader(from) + ">\r\n")
	b.WriteString("To: " + sanitizeHeader(to) + "\r\n")
	b.WriteString("Subject: " + encodedSubject + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("\r\n")
	for i := 0; i < len(encodedBody); i += 76 {
		end := i + 76
		if end > len(encodedBody) {
			end = len(encodedBody)
		}
		b.WriteString(encodedBody[i:end] + "\r\n")
	}
	return b.String()
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(s))
}
