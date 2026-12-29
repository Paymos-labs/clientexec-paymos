# Paymos Payments for Clientexec

Zero-dependency PHP 8.1+ payment gateway plugin integrating [Paymos](https://paymos.io) custodial crypto checkout into **Clientexec**.

## Capabilities

- **Supported settlement assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 decimal places) kept strictly separate from gold-backed `XAUT` (6 decimal places).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `SOL`, `TON`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Fiat invoicing:** All 45 Paymos ISO 4217 fiat currencies (`JPY`, `KRW`, `VND`, `CLP` at 0dp; `BHD`, `KWD` at 3dp; 39 currencies at 2dp).
- **Single API origin:** `https://api.paymos.io` for both Production (`pk_live_*` / `sk_live_*`) and Sandbox (`pk_test_*` / `sk_test_*`).
- **Refunds:** Native Clientexec `credit()` integration posting server-calculated `full` or `overpayment` refunds via `POST /v1/refunds`.
- **Fail-closed webhook security:**
  - Constant-time `X-Webhook-Signature` HMAC-SHA256 verification with primary + rotated previous `whsec_*` secret support and zero secret-presence oracle (`401`).
  - Atomic `flock(LOCK_EX)` claim-before-dispatch deduplication (`409` on concurrent `in_progress`, claim rollback on failure).
  - Mandatory reverse-verification (`GET /v1/invoices/{invoice_id}`) on all terminal `invoice.*` events (`invoice.paid`, `invoice.paid_over`, `invoice.underpaid`, `invoice.expired`, `invoice.cancelled`), never called on `invoice.paid_late` (note-only without reopening).
  - Strict cross-environment isolation (`is_test` boolean validation against active gateway environment and stored invoice snapshot) with `manual_review` note + `200 OK` commit on mismatch.
  - Linear `O(N)` secret redaction across logs and RFC 9457 `application/problem+json; charset=utf-8` responses.

## Installation

1. Download or build the deterministic release archive:
   ```bash
   php scripts/build-zip.php
   ```
2. Extract the archive into your Clientexec root directory so the files live at:
   ```text
   plugins/gateways/paymos/
   ├── PluginPaymos.php
   ├── PluginPaymosCallback.php
   ├── callback.php
   └── src/
       ├── Client.php
       ├── Constants.php
       ├── FileStateStore.php
       ├── PaymosException.php
       ├── ProblemDetails.php
       ├── Redactor.php
       ├── Signer.php
       ├── StateStoreInterface.php
       ├── WebhookProcessor.php
       └── WebhookVerifier.php
   ```
3. In Clientexec admin, open **Settings -> Plugins -> Payment Processors -> Paymos**:
   - **API Key:** `pk_live_*` (Production) or `pk_test_*` (Sandbox)
   - **API Secret:** `sk_live_*` or `sk_test_*` (write-only password field)
   - **Project ID:** `prj_*`
   - **Webhook Secret:** `whsec_*` (write-only password field)
   - **Previous Webhook Secret (optional):** previous `whsec_*` during rotation
   - **State Storage Directory (optional):** private writable directory outside your webroot for atomic `flock()` state persistence
4. In the Paymos Dashboard, configure your project webhook URL:
   ```text
   https://<your-clientexec-domain>/plugins/gateways/paymos/callback.php
   ```

## Testing

No external runtime dependencies are required:

```bash
# Standalone zero-dependency test runner (PHP 8.1-8.4)
php tests/run.php

# Or with PHPUnit 10 via Composer
composer install
composer test

# Build deterministic release ZIP
php scripts/build-zip.php --output=dist/paymos-clientexec.zip
```

## License

MIT License. Copyright (c) 2026 Paymos Labs.
