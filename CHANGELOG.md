# Changelog

All notable changes to `Paymos` for Clientexec are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-29

### Added
- Initial release of the zero-dependency Paymos payment gateway plugin for Clientexec (PHP 8.1–8.4).
- Canonical Paymos Merchant API v1 core (`Paymos\Clientexec\Constants`, `Redactor`, `Signer`, `Client`, `ProblemDetails`, `PaymosException`, `WebhookVerifier`, `StateStoreInterface`, `FileStateStore`, `WebhookProcessor`) passing 20/20 conformance vectors.
- Native Clientexec `PluginPaymos extends GatewayPlugin` (`getVariables()`, `singlepayment()`, `credit()`), `PluginPaymosCallback extends PluginCallback` (`processCallback()`), and `callback.php` entrypoint with explicit `http_response_code()`.
- Mandatory reverse-verification (`GET /v1/invoices/{id}`) on terminal `invoice.*` events, note-only `invoice.paid_late` handling without `GET`, strict cross-environment isolation (`is_test`), and atomic `flock()` state persistence.
- Deterministic pure-PHP PKZIP 2.0 release packager (`scripts/build-zip.php`) supporting `--output=<path>` without requiring `ext-zip`.
