# Mac — certificate authority owner

**Source folder on Mac:** `~/mqtt-ca/` (created November 15, 2026). `ca.key` is an encrypted, sensitive private key and **must stay outside the repository**.

Nonsecret files to capture with `scripts/capture-current-state.sh`:

- `ca.cnf` — CA OpenSSL extension configuration.
- `ca.crt` — public self-signed Root CA certificate; clients must trust it.
- `server.ext` — requested server certificate restrictions and SANs.
- `server.csr` — public certificate signing request from Pi.
- `server.crt` — issued public server certificate.

**Do not copy** `~/mqtt-ca/ca.key` or `ca.srl` to GitHub. `ca.srl` is issuer serial-number state; retain locally with CA backups if continuing to issue certificates.

Certificate issuance used a 3072-bit RSA Root CA protected with passphrase; validity approximately ten years, with the signed server certificate valid one year. The CA is only needed when signing/renewing, not to broker MQTT connections.

The original Mac directory is not moved or altered by the capture script.
