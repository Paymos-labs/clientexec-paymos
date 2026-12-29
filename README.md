# Paymos for Clientexec

**English** | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | [Español](README.es.md) | [Deutsch](README.de.md) | [Türkçe](README.tr.md)

Official Paymos custodial crypto payment gateway plugin for **Clientexec**, powered by [`paymos/php-sdk`](https://github.com/Paymos-labs/php-sdk).

Accept **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** and **gold-backed `XAUT`** across 13 mainnet deposit networks (11 networks for payouts; NEAR and Sui are deposit-only). Once an on-chain deposit confirms, the plugin verifies it live against the Paymos API and settles the Clientexec invoice natively via `PluginGateway::paymentAccepted()`.

## Requirements

- Clientexec with PHP **8.1, 8.2, 8.3, or 8.4**
- PHP extensions: `curl`, `hash`, `json`, `mbstring`, `openssl`, and `pdo`
- An **HTTPS** Clientexec installation URL — plain HTTP origins are rejected by One-Click Connect
- A Paymos account with the target project selected in the Paymos Dashboard

No Composer step is required on the Clientexec server: each release archive bundles `paymos/php-sdk` (`^1.14`) under `plugins/gateways/paymos/vendor/paymos/php-sdk/` with `bundle-manifest.json` and prepends its own autoloader so older SDK copies in a host directory cannot shadow it. Admin and checkout strings ship in 6 locales: English (`en`), Russian (`ru`), German (`de`), Spanish (`es`), Turkish (`tr`), and Simplified Chinese (`zh-Hans`).

## Install and connect

1. Download the latest `paymos-clientexec-vX.Y.Z.zip` release package from [GitHub Releases](https://github.com/Paymos-labs/clientexec-paymos/releases/latest).
2. Extract the archive into your Clientexec root directory so the layout matches:

   ```text
   plugins/gateways/paymos/
     PluginPaymos.php
     PluginPaymosCallback.php
     callback.php
     src/
     lang/
     vendor/paymos/php-sdk/
   ```

3. Open **Settings → Plugins → Payment Processors → Paymos** in Clientexec.
4. Select your project in the Paymos Dashboard, then click **Connect Paymos** inside the Paymos processor settings and approve this Clientexec installation.

Every installation downloads the same package with zero embedded credentials or secrets. A single approval provisions both **Sandbox** and **Live** environments atomically and registers the signed webhook endpoint:

```text
https://<your-clientexec-domain>/plugins/gateways/paymos/callback.php
```

After connecting, the gateway settings expose only **Signup Name**, **Mode** (`Sandbox` or `Live`), and the **One-Click Connection** status — there are no manual API key, API secret, project ID, or webhook secret fields.

## Encrypted credential storage

Provisioned Sandbox and Live credentials and temporary device-flow state are sealed in authenticated **AES-256-GCM** envelopes (`Paymos\Plugin\AesGcmEnvelope`) keyed from Clientexec's encryption key (`INSTALLED_ENCRYPTION_KEY`, `NE_Settings`, or `config.php`) and stored in `paymos_clientexec_settings`. Secrets are redacted from logs, debug output (`__debugInfo`), and HTTP responses.

## Checkout, webhooks, and reconciliation

- **Crash-safe checkout (`singlepayment`):** Persists a `creating` intent before sending `POST /v1/invoices`, normalizes line items via `InvoicePresentation::normalizeProducts()`, and replays the identical payload if an HTTP response is lost.
- **Fail-closed replacement:** When the invoice amount, currency, mode, or project changes — or a previous Paymos invoice expires — the gateway closes the prior invoice via `InvoiceReplacement::close()` before minting a new one.
- **Multi-environment signed webhooks (`PluginPaymosCallback` & `callback.php`):**
  - Verifies `X-Webhook-Signature` across Sandbox and Live using `MultiEnvironmentWebhookVerifier` (constant-time HMAC-SHA256, dual-`v1=` rotation, 300-second window) with owner-fenced deduplication in `paymos_clientexec_webhook_events` (`200` on committed duplicate, `409` on in-flight delivery, `401` on invalid/stale signature).
  - Enforces strict `is_test` and active-mode isolation via `EnvironmentGuard` (cross-environment events record an idempotent manual-review note and never settle the invoice).
  - Reverse-verifies terminal invoice events via `GET /v1/invoices/{id}` (`InvoiceReverseVerifier`), checks amounts with `AmountGuard`, calls `PluginGateway::paymentAccepted()` at most once, and handles `invoice.paid_late` strictly as an idempotent note without reopening the invoice.
- **Scheduled reconciliation (`runScheduledReconciliation`):** Throttled to 600 seconds (30-second jitter), sweeps up to 50 unpaid Paymos invoices from the last 24 hours and reconciles pending refunds.

## Async-safe refunds

Supports server-calculated `full` and `overpayment` (`paid_over`) refunds via `POST /v1/refunds`, sending funds strictly to the verified `first_sender` of the original deposit:

- Rejects unmanaged fields (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) and arbitrary partial amounts before any API call.
- `PluginPaymos::credit()` never marks a Clientexec invoice refunded while a Paymos refund is `created`, `processing`, or `unknown`. Once Paymos confirms `completed` (via signed `withdrawal.completed` webhook or scheduled reconciliation), `RefundAdapter::applyCompleted()` projects the `full` refund once via `PluginGateway::PaymentRefunded()` or records a note for `overpayment` while keeping the invoice paid.
- Discovers refunds created directly in the Paymos Dashboard via `RefundDiscovery` with strict 4-condition cross-environment isolation before any local projection.

## Testing

```bash
# Run standalone test suite (PHP 8.1-8.4) with local or cloned paymos/php-sdk
PAYMOS_SDK_SRC=/path/to/php-sdk/src php tests/run.php

# Validate composer metadata
composer validate --strict
```

## Links & License

- [Documentation](https://paymos.io/docs/overview)
- [Source & Issues](https://github.com/Paymos-labs/clientexec-paymos)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [Support](mailto:support@paymos.io)
- License: [MIT](LICENSE) — © 2026 Paymos Labs
