package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-message"
	"github.com/emersion/go-message/mail"
	smtpd "github.com/emersion/go-smtp"
)

type Config struct {
	ListenAddr          string
	Hostname            string
	MaxMessageBytes     int64
	ForwardTo           []string
	ForwardFromEnvelope string

	RelayHost string
	RelayPort int
	RelayUser string
	RelayPass string

	RelayStartTLS            bool
	RelayUseImplicitTLS      bool // for port 465
	RelayInsecureSkipVerify  bool
	RelayHelloName           string
	RelayTimeout             time.Duration
	AddReceivedHeader        bool
	ReceivedHeaderIdentifier string
}

func getenv(key, def string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	return v
}

func getenvBool(key string, def bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "y", "on":
		return true
	case "0", "false", "no", "n", "off":
		return false
	default:
		return def
	}
}

func getenvInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func getenvInt64(key string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func parseCSVEmails(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

func loadConfig() (Config, error) {
	cfg := Config{
		ListenAddr:          getenv("LISTEN_ADDR", ":25"),
		Hostname:            getenv("HOSTNAME", "cem-forwarder"),
		MaxMessageBytes:     getenvInt64("MAX_MESSAGE_BYTES", 25*1024*1024), // 25MB
		ForwardTo:           parseCSVEmails(os.Getenv("FORWARD_TO")),
		ForwardFromEnvelope: strings.TrimSpace(os.Getenv("FORWARD_FROM_ENVELOPE")),

		RelayHost: getenv("RELAY_HOST", ""),
		RelayPort: getenvInt("RELAY_PORT", 587),
		RelayUser: getenv("RELAY_USER", ""),
		RelayPass: getenv("RELAY_PASS", ""),

		RelayStartTLS:            getenvBool("RELAY_STARTTLS", true),
		RelayUseImplicitTLS:      getenvBool("RELAY_IMPLICIT_TLS", false),
		RelayInsecureSkipVerify:  getenvBool("RELAY_INSECURE_SKIP_VERIFY", false),
		RelayHelloName:           getenv("RELAY_HELO_NAME", ""),
		RelayTimeout:             time.Duration(getenvInt("RELAY_TIMEOUT_SECONDS", 20)) * time.Second,
		AddReceivedHeader:        getenvBool("ADD_RECEIVED_HEADER", true),
		ReceivedHeaderIdentifier: getenv("RECEIVED_HEADER_ID", "CEM"),
	}

	if len(cfg.ForwardTo) == 0 {
		return cfg, errors.New("FORWARD_TO is required (comma-separated allowed)")
	}
	if cfg.ForwardFromEnvelope == "" {
		return cfg, errors.New("FORWARD_FROM_ENVELOPE is required (used as outbound MAIL FROM)")
	}
	if cfg.RelayHost == "" {
		return cfg, errors.New("RELAY_HOST is required (outbound SMTP relay)")
	}
	if cfg.RelayHelloName == "" {
		// Reasonable default for HELO/EHLO
		cfg.RelayHelloName = cfg.Hostname
	}
	return cfg, nil
}

type Backend struct {
	cfg Config
}

func (b *Backend) NewSession(conn *smtpd.Conn) (smtpd.Session, error) {
	return &Session{
		cfg:      b.cfg,
		remoteIP: conn.Conn().RemoteAddr().String(),
	}, nil
}

type Session struct {
	cfg      Config
	remoteIP string

	mailFrom string
	rcptTo   []string
}

func (s *Session) Reset() {
	s.mailFrom = ""
	s.rcptTo = nil
}

func (s *Session) Logout() error {
	return nil
}

func (s *Session) Mail(from string, opts *smtpd.MailOptions) error {
	s.mailFrom = from
	return nil
}

func (s *Session) Rcpt(to string, opts *smtpd.RcptOptions) error {
	// Catch-all: accept any recipient.
	s.rcptTo = append(s.rcptTo, to)
	return nil
}

func (s *Session) Data(r io.Reader) error {
	// Protect memory and prevent oversized DATA.
	lr := io.LimitReader(r, s.cfg.MaxMessageBytes+1)
	raw, err := io.ReadAll(lr)
	if err != nil {
		return fmt.Errorf("read DATA: %w", err)
	}
	if int64(len(raw)) > s.cfg.MaxMessageBytes {
		return fmt.Errorf("message too large: %d bytes > MAX_MESSAGE_BYTES=%d", len(raw), s.cfg.MaxMessageBytes)
	}

	forwarded, meta, err := transformMessage(raw, s.cfg)
	if err != nil {
		return fmt.Errorf("transform message: %w", err)
	}

	err = relaySend(s.cfg, s.cfg.ForwardFromEnvelope, s.cfg.ForwardTo, forwarded)
	if err != nil {
		log.Printf("forward failed remote=%s mailFrom=%q rcpt=%v parsedFrom=%q subj=%q err=%v",
			s.remoteIP, s.mailFrom, s.rcptTo, meta.FromAddr, meta.OrigSubject, err)
		return fmt.Errorf("forward failed")
	}

	log.Printf("forwarded ok remote=%s mailFrom=%q rcpt=%v parsedFrom=%q -> forwardTo=%v subj=%q",
		s.remoteIP, s.mailFrom, s.rcptTo, meta.FromAddr, s.cfg.ForwardTo, meta.NewSubject)
	return nil
}

type MessageMeta struct {
	FromName    string
	FromAddr    string
	OrigSubject string
	NewSubject  string
}

func decodeMIMEHeader(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	dec := new(mime.WordDecoder)
	out, err := dec.DecodeHeader(s)
	if err != nil {
		// If decoding fails, keep original (better than losing data).
		return s
	}
	return out
}

func firstFromAddress(h mail.Header) (name string, addr string) {
	// Try to use mail.Header parsing if possible.
	fromList, err := h.AddressList("From")
	if err == nil && len(fromList) > 0 {
		a := fromList[0]
		return strings.TrimSpace(a.Name), strings.TrimSpace(a.Address)
	}

	// Fallback: raw header parse.
	raw := strings.TrimSpace(h.Get("From"))
	if raw == "" {
		return "", ""
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil {
		return "", raw
	}
	return strings.TrimSpace(parsed.Name), strings.TrimSpace(parsed.Address)
}

func transformMessage(raw []byte, cfg Config) ([]byte, MessageMeta, error) {
	var meta MessageMeta

	ent, err := message.Read(bytes.NewReader(raw))
	if err != nil {
		return nil, meta, err
	}

	// Convert to mail.Header for better helpers
	mh := mail.Header{Header: ent.Header}

	name, addr := firstFromAddress(mh)
	meta.FromName = decodeMIMEHeader(name)
	meta.FromAddr = addr

	origSubj := decodeMIMEHeader(mh.Get("Subject"))
	meta.OrigSubject = origSubj

	// Build new subject
	// Template: "[CEM] {EMAIL FROM NAME} {EMAIL FROM ADDRESS} {ORIGINAL SUBJECT}"
	parts := []string{"[CEM]"}
	if meta.FromName != "" {
		parts = append(parts, meta.FromName)
	}
	if meta.FromAddr != "" {
		parts = append(parts, meta.FromAddr)
	}
	if meta.OrigSubject != "" {
		parts = append(parts, meta.OrigSubject)
	}
	newSubject := strings.Join(parts, " ")
	meta.NewSubject = newSubject

	// Set Subject (encode handled by library)
	mh.Set("Subject", newSubject)

	// Set Reply-To if missing (leave existing as-is)
	if strings.TrimSpace(mh.Get("Reply-To")) == "" && meta.FromAddr != "" {
		mh.Set("Reply-To", meta.FromAddr)
	}

	// Optionally add a Received header (useful for traceability)
	if cfg.AddReceivedHeader {
		now := time.Now().UTC().Format(time.RFC1123Z)
		received := fmt.Sprintf("from %s by %s with SMTP; %s",
			sanitizeReceivedToken(cfg.ReceivedHeaderIdentifier),
			sanitizeReceivedToken(cfg.Hostname),
			now,
		)
		// Prepend Received (top-most)
		mh.Add("Received", received)
	}

	// Rebuild entity with updated header
	ent.Header = mh.Header

	var buf bytes.Buffer
	if err := ent.WriteTo(&buf); err != nil {
		return nil, meta, err
	}

	return buf.Bytes(), meta, nil
}

func sanitizeReceivedToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	// Keep it simple: allow alnum, dash, dot
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "unknown"
	}
	return out
}

func relaySend(cfg Config, envelopeFrom string, to []string, msg []byte) error {
	addr := net.JoinHostPort(cfg.RelayHost, strconv.Itoa(cfg.RelayPort))

	dialer := func() (*smtp.Client, error) {
		if cfg.RelayUseImplicitTLS {
			tlsCfg := &tls.Config{
				ServerName:         cfg.RelayHost,
				InsecureSkipVerify: cfg.RelayInsecureSkipVerify,
				MinVersion:         tls.VersionTLS12,
			}
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: cfg.RelayTimeout}, "tcp", addr, tlsCfg)
			if err != nil {
				return nil, err
			}
			c, err := smtp.NewClient(conn, cfg.RelayHost)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			return c, nil
		}

		conn, err := net.DialTimeout("tcp", addr, cfg.RelayTimeout)
		if err != nil {
			return nil, err
		}
		c, err := smtp.NewClient(conn, cfg.RelayHost)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return c, nil
	}

	c, err := dialer()
	if err != nil {
		return fmt.Errorf("dial relay: %w", err)
	}
	defer func() { _ = c.Quit() }()

	// Set deadline-ish behavior (best-effort)
	_ = c.Hello(cfg.RelayHelloName)

	// STARTTLS if requested and supported and not already on implicit TLS
	if !cfg.RelayUseImplicitTLS && cfg.RelayStartTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			tlsCfg := &tls.Config{
				ServerName:         cfg.RelayHost,
				InsecureSkipVerify: cfg.RelayInsecureSkipVerify,
				MinVersion:         tls.VersionTLS12,
			}
			if err := c.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("starttls: %w", err)
			}
		}
	}

	// AUTH if user provided
	if cfg.RelayUser != "" {
		auth := smtp.PlainAuth("", cfg.RelayUser, cfg.RelayPass, cfg.RelayHost)
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(auth); err != nil {
				return fmt.Errorf("auth: %w", err)
			}
		}
	}

	if err := c.Mail(envelopeFrom); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("RCPT TO %s: %w", rcpt, err)
		}
	}

	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return fmt.Errorf("write msg: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("end DATA: %w", err)
	}

	return nil
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	be := &Backend{cfg: cfg}

	s := smtpd.NewServer(be)
	s.Addr = cfg.ListenAddr
	s.Domain = cfg.Hostname
	s.ReadTimeout = 30 * time.Second
	s.WriteTimeout = 30 * time.Second
	s.MaxMessageBytes = cfg.MaxMessageBytes
	s.MaxRecipients = 1000 // catch-all, keep it generous
	s.AllowInsecureAuth = true

	log.Printf("listening on %s (hostname=%s) forwardTo=%v relay=%s:%d starttls=%v implicitTLS=%v",
		cfg.ListenAddr, cfg.Hostname, cfg.ForwardTo, cfg.RelayHost, cfg.RelayPort, cfg.RelayStartTLS, cfg.RelayUseImplicitTLS)

	if err := s.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
