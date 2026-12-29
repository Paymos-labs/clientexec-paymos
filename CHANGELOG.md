# Changelog

All notable changes to `Paymos` for Clientexec are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-29

- feat(commercial-plugins): refactor 6 commercial plugins onto paymos/php-sdk with One-Click Connect and refunds

### Changed
- Migrated 100% of HTTP signing, One-Click Connect, webhook verification, reverse verification, reconciliation, encryption, and refund orchestration to the official `paymos/php-sdk` (`^1.14`, PHP 8.1–8.4).
- Replaced manual API Key, API Secret, Project ID, and Webhook Secret settings with One-Click Connect (`DeviceConnectClient`, slug `clientexec`) and authenticated AES-256-GCM storage (`AesGcmEnvelope`) keyed from Clientexec's encryption key.
- Added 5-table PDO storage (`paymos_clientexec_{settings,webhook_events,invoice_snapshots,refund_intents,refund_observations}`) with crash-safe `creating` checkout intents, `InvoiceReplacement`, `InvoicePresentation`, scheduled reconciliation, and async-safe `full` / `overpayment` refunds via `RefundCoordinator` and `RefundDiscovery`.
- Added 6 canonical localization catalogs (`en`, `ru`, `de`, `es`, `tr`, `zh-Hans`) and 6 localized README guides.
- Removed legacy standalone protocol files and added deterministic release packaging workflow bundling `vendor/paymos/php-sdk` with `bundle-manifest.json`.

## [1.0.0] - 2026-12-29

### Added
- Initial release of the zero-dependency Paymos payment gateway plugin for Clientexec (PHP 8.1–8.4).
- Canonical Paymos Merchant API v1 core (`Paymos\Clientexec\Constants`, `Redactor`, `Signer`, `Client`, `ProblemDetails`, `PaymosException`, `WebhookVerifier`, `StateStoreInterface`, `FileStateStore`, `WebhookProcessor`) passing 20/20 conformance vectors.
- Native Clientexec `PluginPaymos extends GatewayPlugin` (`getVariables()`, `singlepayment()`, `credit()`), `PluginPaymosCallback extends PluginCallback` (`processCallback()`), and `callback.php` entrypoint with explicit `http_response_code()`.
- Mandatory reverse-verification (`GET /v1/invoices/{id}`) on terminal `invoice.*` events, note-only `invoice.paid_late` handling without `GET`, strict cross-environment isolation (`is_test`), and atomic `flock()` state persistence.
- Deterministic pure-PHP PKZIP 2.0 release packager (`scripts/build-zip.php`) supporting `--output=<path>` without requiring `ext-zip`.
