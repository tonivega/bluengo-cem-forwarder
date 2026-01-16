Golang catch-all SMTP MX forwarder:

Listens on port 25 (MX points here), accepts any RCPT (catch-all)

Forwards each message to FORWARD_TO (env)

Uses FORWARD_FROM_ENVELOPE as the SMTP envelope MAIL FROM (env)

Rewrites Subject to:
"[CEM] {EMAIL FROM NAME} {EMAIL FROM ADDRESS} {ORIGINAL SUBJECT}"

Sets Reply-To to the original From address only if Reply-To isn’t already present

Relays outbound mail via your SMTP provider (AUTH / STARTTLS / implicit TLS supported)
