<?php

/**
 * Paymos Payments for Clientexec — Fail-Closed Webhook Processor with Reverse Verification
 * and Cross-Environment Isolation.
 *
 * @package Paymos\Clientexec
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec;

use Throwable;

/**
 * End-to-end webhook request processor enforcing:
 * - Full HTTP status matrix (405, 415 with application/json; charset=utf-8 allowed, 413, 400,
 *   uniform 401 zero oracle, 409 in_progress, 200 idempotent/manual_review/processed, 500 w/ claim rollback)
 * - Strict boolean data.is_test validation (400 if absent or non-bool)
 * - Atomic claim-before-dispatch event_id deduplication via StateStoreInterface
 * - Mandatory GET /v1/invoices/{invoice_id} reverse-verification on terminal invoice.* events
 *   (invoice.paid, invoice.paid_over, invoice.underpaid, invoice.expired, invoice.cancelled)
 * - NO reverse-verification GET on invoice.paid_late (note-only without reopening)
 * - Cross-environment, project_id, order.external_id, amount, and currency verification ->
 *   on verified mismatch, records idempotent manual_review note without settling, commits event_id,
 *   and returns HTTP 200 OK to prevent retry storms
 * - Monotonic terminal state transitions (terminal statuses never roll back)
 */
final class WebhookProcessor
{
    private Client $client;
    private StateStoreInterface $store;
    private string $webhookSecret;
    private ?string $previousWebhookSecret;
    private int $toleranceSeconds;
    private ?string $expectedProjectId;
    private ?bool $gatewayIsTest;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock
     */
    public function __construct(
        Client $client,
        StateStoreInterface $store,
        string $webhookSecret,
        ?string $previousWebhookSecret = null,
        int $toleranceSeconds = Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        ?callable $clock = null,
        ?string $expectedProjectId = null,
        ?bool $gatewayIsTest = null
    ) {
        $this->client = $client;
        $this->store = $store;
        $this->webhookSecret = $webhookSecret;
        $this->previousWebhookSecret = ($previousWebhookSecret !== null && $previousWebhookSecret !== '')
            ? $previousWebhookSecret
            : null;
        $this->toleranceSeconds = $toleranceSeconds;
        $this->clock = $clock ?? static fn(): int => time();
        $this->expectedProjectId = ($expectedProjectId !== null && trim($expectedProjectId) !== '')
            ? trim($expectedProjectId)
            : ($client->getProjectId() !== '' ? $client->getProjectId() : null);
        $this->gatewayIsTest = $gatewayIsTest;
    }

    /**
     * Process an incoming HTTP webhook request and return a complete HTTP response envelope.
     *
     * @param array<int|string, mixed>              $headers
     * @param callable(array<string, mixed>): void  $onEvent
     * @return array{
     *   status:int,
     *   headers:array<string, string>,
     *   body:string,
     *   outcome:string,
     *   event_id:?string,
     *   event_type:?string
     * }
     */
    public function processHttpRequest(
        string $method,
        array $headers,
        string $rawBody,
        callable $onEvent
    ): array {
        if (strtoupper(trim($method)) !== 'POST') {
            return $this->problemResponse(WebhookVerifier::problemForFailure(405), 'method_not_allowed');
        }

        $encodingProblem = WebhookVerifier::validateContentEncoding($headers);
        if ($encodingProblem !== null) {
            return $this->problemResponse($encodingProblem, 'invalid_content_encoding');
        }

        if (!WebhookVerifier::hasValidJsonContentType($headers)) {
            return $this->problemResponse(WebhookVerifier::problemForFailure(415), 'unsupported_media_type');
        }

        $framingProblem = WebhookVerifier::validateRequestFraming($headers);
        if ($framingProblem !== null) {
            return $this->problemResponse($framingProblem, 'invalid_framing');
        }

        if (strlen($rawBody) > Constants::MAX_WEBHOOK_BODY_BYTES) {
            return $this->problemResponse(WebhookVerifier::problemForFailure(413), 'payload_too_large');
        }

        if (preg_match('//u', $rawBody) !== 1) {
            return $this->problemResponse(WebhookVerifier::problemForFailure(400), 'invalid_utf8');
        }

        $now = ($this->clock)();
        $verification = WebhookVerifier::verifyHeaders(
            $rawBody,
            $headers,
            $this->webhookSecret,
            $this->previousWebhookSecret,
            $this->toleranceSeconds,
            $now,
            Constants::MAX_WEBHOOK_BODY_BYTES
        );

        if (!$verification['valid']) {
            if ($verification['reason'] === 'payload_too_large') {
                return $this->problemResponse(WebhookVerifier::problemForFailure(413), 'payload_too_large');
            }

            // Uniform 401 zero-oracle response for all auth / secret / header / replay failures.
            return $this->problemResponse(WebhookVerifier::problemForFailure(401), 'invalid_signature');
        }

        try {
            $envelope = WebhookVerifier::decodeAndValidateEnvelope($rawBody, [1, 2]);
        } catch (\RuntimeException) {
            return $this->problemResponse(WebhookVerifier::problemForFailure(400), 'invalid_payload');
        }

        $eventId = (string) $envelope['event_id'];
        $eventType = (string) $envelope['event_type'];
        /** @var array<string, mixed> $data */
        $data = $envelope['data'];

        // Strict boolean is_test required on every webhook payload.
        if (!array_key_exists('is_test', $data) || !is_bool($data['is_test'])) {
            return $this->problemResponse(WebhookVerifier::problemForFailure(400), 'invalid_is_test', $eventId, $eventType);
        }

        $payloadError = $this->validateRequiredEventFields($eventType, $data);
        if ($payloadError !== null) {
            return $this->problemResponse(WebhookVerifier::problemForFailure(400), $payloadError, $eventId, $eventType);
        }

        $claim = $this->store->tryClaimEvent($eventId, $now);
        if ($claim === 'processed') {
            return $this->jsonResponse(200, 'duplicate_ignored', $eventId, $eventType);
        }
        if ($claim === 'in_progress') {
            return $this->problemResponse(WebhookVerifier::problemForFailure(409), 'event_in_progress', $eventId, $eventType);
        }

        try {
            $outcome = $this->dispatchEvent($envelope, $now, $onEvent);
            $this->store->markEventProcessed($eventId, $now);

            return $this->jsonResponse(200, $outcome, $eventId, $eventType);
        } catch (Throwable) {
            $this->store->releaseEventClaim($eventId);

            return $this->problemResponse(WebhookVerifier::problemForFailure(500), 'processing_failed', $eventId, $eventType);
        }
    }

    /**
     * @param array<string, mixed> $data
     */
    private function validateRequiredEventFields(string $eventType, array $data): ?string
    {
        if (str_starts_with($eventType, 'invoice.')) {
            $invoiceId = $data['invoice_id'] ?? null;
            if (!is_string($invoiceId) || trim($invoiceId) === '') {
                return 'missing_invoice_id';
            }
            try {
                Client::validatePrefixedInvoiceId($invoiceId);
            } catch (\InvalidArgumentException) {
                return 'invalid_invoice_id';
            }

            if (array_key_exists('order', $data) && $data['order'] !== null && !is_array($data['order'])) {
                return 'invalid_order_object';
            }
        } elseif (str_starts_with($eventType, 'withdrawal.')) {
            $withdrawalId = $data['withdrawal_id'] ?? null;
            if (!is_string($withdrawalId) || trim($withdrawalId) === '') {
                return 'missing_withdrawal_id';
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed>                 $envelope
     * @param callable(array<string, mixed>): void $onEvent
     */
    private function dispatchEvent(array $envelope, int $now, callable $onEvent): string
    {
        $eventId = (string) $envelope['event_id'];
        $eventType = (string) $envelope['event_type'];
        /** @var array<string, mixed> $data */
        $data = $envelope['data'];
        $webhookIsTest = (bool) $data['is_test'];
        $activeGatewayIsTest = $this->resolveGatewayIsTest();

        if (str_starts_with($eventType, 'invoice.')) {
            return $this->handleInvoiceEvent($eventId, $eventType, $data, $webhookIsTest, $activeGatewayIsTest, $now, $onEvent);
        }

        if (str_starts_with($eventType, 'withdrawal.')) {
            return $this->handleWithdrawalEvent($eventId, $eventType, $data, $webhookIsTest, $activeGatewayIsTest, $now, $onEvent);
        }

        if (str_starts_with($eventType, 'payment_channel.deposit.')) {
            if ($webhookIsTest !== $activeGatewayIsTest) {
                $onEvent([
                    'action'       => 'manual_review',
                    'event_id'     => $eventId,
                    'event_type'   => $eventType,
                    'reason'       => 'cross_environment_mismatch',
                    'is_test'      => $webhookIsTest,
                    'data'         => $data,
                ]);

                return 'manual_review';
            }
            $onEvent([
                'action'     => 'channel_deposit_update',
                'event_id'   => $eventId,
                'event_type' => $eventType,
                'is_test'    => $webhookIsTest,
                'data'       => $data,
            ]);

            return 'processed';
        }

        return 'ignored_event_type';
    }

    /**
     * @param array<string, mixed>                 $data
     * @param callable(array<string, mixed>): void $onEvent
     */
    private function handleInvoiceEvent(
        string $eventId,
        string $eventType,
        array $data,
        bool $webhookIsTest,
        bool $activeGatewayIsTest,
        int $now,
        callable $onEvent
    ): string {
        $invoiceId = (string) $data['invoice_id'];
        $webhookOrder = (isset($data['order']) && is_array($data['order'])) ? $data['order'] : [];
        $webhookExternalId = is_string($webhookOrder['external_id'] ?? null) ? trim($webhookOrder['external_id']) : '';
        $webhookAmount = is_string($webhookOrder['amount'] ?? null) ? trim($webhookOrder['amount']) : null;
        $webhookCurrency = is_string($webhookOrder['currency'] ?? null) ? strtoupper(trim($webhookOrder['currency'])) : null;
        $webhookProjectId = is_string($data['project_id'] ?? null) ? trim($data['project_id']) : null;
        $webhookStatus = is_string($data['status'] ?? null) ? trim($data['status']) : null;

        $order = $this->findStoredOrder($webhookExternalId, $invoiceId);
        $resolvedExternalId = $webhookExternalId !== ''
            ? $webhookExternalId
            : (is_string($order['external_order_id'] ?? null) ? (string) $order['external_order_id'] : '');

        // Pre-check cross-environment isolation on webhook payload + stored order snapshot.
        $preMismatch = $this->checkEnvironmentAndOrderPreconditions(
            $webhookIsTest,
            $activeGatewayIsTest,
            $webhookProjectId,
            $order
        );
        if ($preMismatch !== null) {
            return $this->recordManualReview(
                $eventId,
                $eventType,
                $invoiceId,
                $resolvedExternalId,
                $order,
                $preMismatch,
                $now,
                $onEvent
            );
        }

        // invoice.paid_late: NEVER calls reverse-verification GET; note-only without reopening.
        if ($eventType === 'invoice.paid_late') {
            $note = "Paymos late payment received for invoice {$invoiceId} (event {$eventId}); manual review required without reopening.";
            if ($resolvedExternalId !== '') {
                $this->appendOrderNote($resolvedExternalId, $order, $invoiceId, $webhookIsTest, $note, false, $now);
            }
            $onEvent([
                'action'            => 'paid_late_note',
                'event_id'          => $eventId,
                'event_type'        => $eventType,
                'invoice_id'        => $invoiceId,
                'external_order_id' => $resolvedExternalId,
                'order_id'          => $order['order_id'] ?? null,
                'is_test'           => $webhookIsTest,
                'note'              => $note,
                'data'              => $data,
            ]);

            return 'paid_late_noted';
        }

        // Terminal invoice.* events: MANDATORY reverse-verification GET /v1/invoices/{invoice_id}.
        if (Constants::isTerminalInvoiceWebhookEvent($eventType)) {
            $expectedStatus = substr($eventType, strlen('invoice.'));
            try {
                $authoritative = $this->client->getInvoice($invoiceId);
            } catch (PaymosException $e) {
                // Non-transient 4xx (400, 403, 404, 410): record manual_review and commit dedup (200 OK)
                // to prevent 16-hour WebhookDeliveryWorker retry storms. Keep 429/5xx/network retryable (500).
                if (in_array($e->getHttpStatus(), [400, 403, 404, 410], true)) {
                    return $this->recordManualReview(
                        $eventId,
                        $eventType,
                        $invoiceId,
                        $resolvedExternalId,
                        $order,
                        'reverse_verify_http_' . $e->getHttpStatus(),
                        $now,
                        $onEvent
                    );
                }
                throw $e;
            }

            $authExternalId = '';
            $authOrder = (isset($authoritative['order']) && is_array($authoritative['order'])) ? $authoritative['order'] : [];
            if (is_string($authOrder['external_id'] ?? null)) {
                $authExternalId = trim($authOrder['external_id']);
            }
            if ($order === null && $authExternalId !== '') {
                $order = $this->store->findOrderAttempt($authExternalId);
            }
            if ($resolvedExternalId === '' && $authExternalId !== '') {
                $resolvedExternalId = $authExternalId;
            }

            $mismatchReason = $this->verifyAuthoritativeInvoice(
                $authoritative,
                $invoiceId,
                $expectedStatus,
                $webhookIsTest,
                $activeGatewayIsTest,
                $webhookStatus,
                $webhookProjectId,
                $webhookExternalId,
                $webhookAmount,
                $webhookCurrency,
                $order
            );

            if ($mismatchReason !== null) {
                return $this->recordManualReview(
                    $eventId,
                    $eventType,
                    $invoiceId,
                    $resolvedExternalId,
                    $order,
                    $mismatchReason,
                    $now,
                    $onEvent
                );
            }

            $authStatus = (string) $authoritative['status'];
            $authAmount = (string) $authOrder['amount'];
            $authCurrency = strtoupper(trim((string) $authOrder['currency']));
            $authProjectId = is_string($authoritative['project_id'] ?? null)
                ? trim($authoritative['project_id'])
                : ($this->expectedProjectId ?? '');

            // Monotonic terminal state guard: never roll back an already terminal invoice/order.
            $existingStatus = is_string($order['status'] ?? null) ? (string) $order['status'] : '';
            if ($existingStatus !== '' && Constants::isTerminalInvoiceStatus($existingStatus)) {
                if ($existingStatus !== $authStatus && $resolvedExternalId !== '') {
                    $this->appendOrderNote(
                        $resolvedExternalId,
                        $order,
                        $invoiceId,
                        $webhookIsTest,
                        "Ignored transition from terminal status '{$existingStatus}' to '{$authStatus}' for {$invoiceId} (event {$eventId}).",
                        false,
                        $now
                    );
                }

                return 'terminal_status_preserved';
            }

            $action = Constants::isSettledInvoiceStatus($authStatus) ? 'settle' : 'fail';
            $onEvent([
                'action'            => $action,
                'event_id'          => $eventId,
                'event_type'        => $eventType,
                'invoice_id'        => $invoiceId,
                'external_order_id' => $resolvedExternalId,
                'order_id'          => $order['order_id'] ?? null,
                'status'            => $authStatus,
                'amount'            => $authAmount,
                'currency'          => $authCurrency,
                'project_id'        => $authProjectId,
                'is_test'           => (bool) $authoritative['is_test'],
                'invoice'           => $authoritative,
                'order'             => $order,
            ]);

            if ($resolvedExternalId !== '') {
                $this->store->saveOrderAttempt($resolvedExternalId, [
                    'invoice_id'  => $invoiceId,
                    'is_test'     => (bool) $authoritative['is_test'],
                    'project_id'  => $authProjectId,
                    'amount'      => $authAmount,
                    'currency'    => $authCurrency,
                    'status'      => $authStatus,
                    'updated_at'  => $now,
                ]);
            }

            return 'processed';
        }

        // Non-terminal invoice.* events (awaiting_payment, confirming, underpaid_waiting).
        $existingStatus = is_string($order['status'] ?? null) ? (string) $order['status'] : '';
        if ($existingStatus !== '' && Constants::isTerminalInvoiceStatus($existingStatus)) {
            return 'terminal_status_preserved';
        }

        $nextStatus = $webhookStatus !== null && Constants::isInvoiceStatus($webhookStatus)
            ? $webhookStatus
            : substr($eventType, strlen('invoice.'));

        $onEvent([
            'action'            => 'status_update',
            'event_id'          => $eventId,
            'event_type'        => $eventType,
            'invoice_id'        => $invoiceId,
            'external_order_id' => $resolvedExternalId,
            'order_id'          => $order['order_id'] ?? null,
            'status'            => $nextStatus,
            'is_test'           => $webhookIsTest,
            'data'              => $data,
        ]);

        if ($resolvedExternalId !== '' && Constants::isInvoiceStatus($nextStatus)) {
            $update = [
                'invoice_id' => $invoiceId,
                'is_test'    => $webhookIsTest,
                'status'     => $nextStatus,
                'updated_at' => $now,
            ];
            if ($webhookProjectId !== null && $webhookProjectId !== '') {
                $update['project_id'] = $webhookProjectId;
            }
            if ($webhookAmount !== null && $webhookAmount !== '') {
                $update['amount'] = $webhookAmount;
            }
            if ($webhookCurrency !== null && $webhookCurrency !== '') {
                $update['currency'] = $webhookCurrency;
            }
            $this->store->saveOrderAttempt($resolvedExternalId, $update);
        }

        return 'processed';
    }

    /**
     * @param array<string, mixed>                 $data
     * @param callable(array<string, mixed>): void $onEvent
     */
    private function handleWithdrawalEvent(
        string $eventId,
        string $eventType,
        array $data,
        bool $webhookIsTest,
        bool $activeGatewayIsTest,
        int $now,
        callable $onEvent
    ): string {
        $withdrawalId = (string) $data['withdrawal_id'];
        $externalOrderId = is_string($data['external_order_id'] ?? null) ? trim($data['external_order_id']) : '';
        $amount = is_string($data['amount'] ?? null) ? trim($data['amount']) : null;
        $currency = is_string($data['currency'] ?? null) ? strtoupper(trim($data['currency'])) : null;
        $isRefund = (($data['type'] ?? null) === 'refund');
        $invoiceId = is_string($data['invoice_id'] ?? null) ? trim($data['invoice_id']) : '';
        $projectId = is_string($data['project_id'] ?? null) ? trim($data['project_id']) : null;

        $order = $invoiceId !== '' ? $this->store->findOrderAttemptByInvoiceId($invoiceId) : null;
        if ($order === null && $externalOrderId !== '') {
            $order = $this->store->findOrderAttempt($externalOrderId);
        }

        if (
            $webhookIsTest !== $activeGatewayIsTest
            || ($order !== null && array_key_exists('is_test', $order) && is_bool($order['is_test']) && $order['is_test'] !== $webhookIsTest)
            || ($this->expectedProjectId !== null && $projectId !== null && $projectId !== '' && !hash_equals($this->expectedProjectId, $projectId))
        ) {
            return $this->recordManualReview(
                $eventId,
                $eventType,
                $invoiceId !== '' ? $invoiceId : $withdrawalId,
                is_string($order['external_order_id'] ?? null) ? (string) $order['external_order_id'] : $externalOrderId,
                $order,
                'withdrawal_environment_or_project_mismatch',
                $now,
                $onEvent
            );
        }

        $onEvent([
            'action'            => $isRefund ? 'refund_update' : 'withdrawal_update',
            'event_id'          => $eventId,
            'event_type'        => $eventType,
            'withdrawal_id'     => $withdrawalId,
            'invoice_id'        => $invoiceId,
            'external_order_id' => $externalOrderId,
            'order_id'          => $order['order_id'] ?? null,
            'amount'            => $amount,
            'currency'          => $currency,
            'status'            => is_string($data['status'] ?? null) ? (string) $data['status'] : null,
            'is_refund'         => $isRefund,
            'is_test'           => $webhookIsTest,
            'data'              => $data,
        ]);

        return 'processed';
    }

    /**
     * @param array<string, mixed>|null $order
     */
    private function checkEnvironmentAndOrderPreconditions(
        bool $webhookIsTest,
        bool $activeGatewayIsTest,
        ?string $webhookProjectId,
        ?array $order
    ): ?string {
        if ($webhookIsTest !== $activeGatewayIsTest) {
            return 'cross_environment_gateway_mismatch';
        }
        if ($order !== null && array_key_exists('is_test', $order) && is_bool($order['is_test']) && $order['is_test'] !== $webhookIsTest) {
            return 'cross_environment_order_mismatch';
        }
        if ($this->expectedProjectId !== null && $webhookProjectId !== null && $webhookProjectId !== '') {
            if (!hash_equals($this->expectedProjectId, $webhookProjectId)) {
                return 'project_id_mismatch';
            }
        }

        return null;
    }

    /**
     * Verify authoritative GET /v1/invoices/{id} response against webhook, gateway env, and stored order.
     *
     * @param array<string, mixed>      $authoritative
     * @param array<string, mixed>|null $order
     */
    private function verifyAuthoritativeInvoice(
        array $authoritative,
        string $expectedInvoiceId,
        string $expectedStatus,
        bool $webhookIsTest,
        bool $activeGatewayIsTest,
        ?string $webhookStatus,
        ?string $webhookProjectId,
        string $webhookExternalId,
        ?string $webhookAmount,
        ?string $webhookCurrency,
        ?array $order
    ): ?string {
        $authInvoiceId = is_string($authoritative['invoice_id'] ?? null) ? trim($authoritative['invoice_id']) : '';
        if ($authInvoiceId === '' || !hash_equals($expectedInvoiceId, $authInvoiceId)) {
            return 'reverse_verify_invoice_id_mismatch';
        }

        if (!array_key_exists('is_test', $authoritative) || !is_bool($authoritative['is_test'])) {
            return 'reverse_verify_invalid_is_test';
        }
        $authIsTest = $authoritative['is_test'];
        if ($authIsTest !== $activeGatewayIsTest || $authIsTest !== $webhookIsTest) {
            return 'reverse_verify_cross_environment_mismatch';
        }
        if ($order !== null && array_key_exists('is_test', $order) && is_bool($order['is_test']) && $order['is_test'] !== $authIsTest) {
            return 'reverse_verify_order_environment_mismatch';
        }

        $authStatus = is_string($authoritative['status'] ?? null) ? trim($authoritative['status']) : '';
        if (!Constants::isInvoiceStatus($authStatus) || $authStatus !== $expectedStatus) {
            return 'reverse_verify_status_mismatch';
        }
        if ($webhookStatus !== null && $webhookStatus !== '' && $webhookStatus !== $authStatus) {
            return 'reverse_verify_webhook_status_mismatch';
        }

        $authProjectId = is_string($authoritative['project_id'] ?? null) ? trim($authoritative['project_id']) : '';
        if ($this->expectedProjectId !== null) {
            if ($authProjectId === '' || !hash_equals($this->expectedProjectId, $authProjectId)) {
                return 'reverse_verify_project_id_mismatch';
            }
        }
        if ($webhookProjectId !== null && $webhookProjectId !== '' && $authProjectId !== '' && !hash_equals($webhookProjectId, $authProjectId)) {
            return 'reverse_verify_webhook_project_mismatch';
        }
        if ($order !== null && is_string($order['project_id'] ?? null) && $order['project_id'] !== '') {
            if ($authProjectId === '' || !hash_equals($order['project_id'], $authProjectId)) {
                return 'reverse_verify_order_project_mismatch';
            }
        }

        $authOrder = (isset($authoritative['order']) && is_array($authoritative['order'])) ? $authoritative['order'] : null;
        if ($authOrder === null) {
            return 'reverse_verify_missing_order';
        }

        $authExternalId = is_string($authOrder['external_id'] ?? null) ? trim($authOrder['external_id']) : '';
        $authAmount = is_string($authOrder['amount'] ?? null) ? $authOrder['amount'] : '';
        $authCurrency = is_string($authOrder['currency'] ?? null) ? strtoupper(trim($authOrder['currency'])) : '';

        if (
            $authExternalId === ''
            || !Client::isValidPositiveDecimal($authAmount)
            || $authCurrency === ''
            || !Constants::isSupportedCurrency($authCurrency)
        ) {
            return 'reverse_verify_invalid_order_fields';
        }

        if ($webhookExternalId !== '' && !hash_equals($webhookExternalId, $authExternalId)) {
            return 'reverse_verify_external_order_id_mismatch';
        }
        if ($webhookAmount !== null && $webhookAmount !== '' && !Client::decimalStringsEqual($webhookAmount, $authAmount)) {
            return 'reverse_verify_webhook_amount_mismatch';
        }
        if ($webhookCurrency !== null && $webhookCurrency !== '' && $webhookCurrency !== $authCurrency) {
            return 'reverse_verify_webhook_currency_mismatch';
        }

        if ($order !== null) {
            if (is_string($order['external_order_id'] ?? null) && $order['external_order_id'] !== '' && !hash_equals($order['external_order_id'], $authExternalId)) {
                return 'reverse_verify_stored_external_id_mismatch';
            }
            if (is_string($order['invoice_id'] ?? null) && $order['invoice_id'] !== '' && !hash_equals($order['invoice_id'], $authInvoiceId)) {
                return 'reverse_verify_stored_invoice_id_mismatch';
            }
            if (is_string($order['amount'] ?? null) && $order['amount'] !== '' && !Client::decimalStringsEqual($order['amount'], $authAmount)) {
                return 'reverse_verify_amount_mismatch';
            }
            if (is_string($order['currency'] ?? null) && $order['currency'] !== '' && strtoupper($order['currency']) !== $authCurrency) {
                return 'reverse_verify_currency_mismatch';
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed>|null            $order
     * @param callable(array<string, mixed>): void $onEvent
     */
    private function recordManualReview(
        string $eventId,
        string $eventType,
        string $invoiceId,
        string $externalOrderId,
        ?array $order,
        string $reason,
        int $now,
        callable $onEvent
    ): string {
        $safeReason = Redactor::sanitizeForDisplay($reason);
        $note = "Paymos manual review required ({$safeReason}) for {$invoiceId} on {$eventType} (event {$eventId}).";

        if ($externalOrderId !== '') {
            $storedIsTest = ($order !== null && is_bool($order['is_test'] ?? null))
                ? $order['is_test']
                : $this->resolveGatewayIsTest();
            $this->appendOrderNote($externalOrderId, $order, $invoiceId, $storedIsTest, $note, true, $now);
        }

        $onEvent([
            'action'            => 'manual_review',
            'event_id'          => $eventId,
            'event_type'        => $eventType,
            'invoice_id'        => $invoiceId,
            'external_order_id' => $externalOrderId,
            'order_id'          => $order['order_id'] ?? null,
            'reason'            => $safeReason,
            'note'              => $note,
            'manual_review'     => true,
        ]);

        return 'manual_review';
    }

    /**
     * @param array<string, mixed>|null $order
     */
    private function appendOrderNote(
        string $externalOrderId,
        ?array $order,
        string $invoiceId,
        bool $isTest,
        string $note,
        bool $setManualReview,
        int $now
    ): void {
        $notes = (is_array($order['notes'] ?? null)) ? $order['notes'] : [];
        $safeNote = Redactor::sanitizeForDisplay($note);
        if (!in_array($safeNote, $notes, true)) {
            $notes[] = $safeNote;
        }

        $record = [
            'invoice_id'    => is_string($order['invoice_id'] ?? null) && $order['invoice_id'] !== '' ? $order['invoice_id'] : $invoiceId,
            'is_test'       => is_bool($order['is_test'] ?? null) ? $order['is_test'] : $isTest,
            'manual_review' => $setManualReview ? true : (bool) ($order['manual_review'] ?? false),
            'notes'         => $notes,
            'updated_at'    => $now,
        ];

        $this->store->saveOrderAttempt($externalOrderId, $record);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findStoredOrder(string $externalOrderId, string $invoiceId): ?array
    {
        if ($externalOrderId !== '') {
            $found = $this->store->findOrderAttempt($externalOrderId);
            if ($found !== null) {
                return $found;
            }
        }

        return $this->store->findOrderAttemptByInvoiceId($invoiceId);
    }

    private function resolveGatewayIsTest(): bool
    {
        if ($this->gatewayIsTest !== null) {
            return $this->gatewayIsTest;
        }

        return $this->client->isSandbox();
    }

    /**
     * @return array{status:int, headers:array<string, string>, body:string, outcome:string, event_id:?string, event_type:?string}
     */
    private function problemResponse(
        ProblemDetails $problem,
        string $outcome,
        ?string $eventId = null,
        ?string $eventType = null
    ): array {
        $http = $problem->toHttpResponse();

        return [
            'status'     => $http['status'],
            'headers'    => $http['headers'],
            'body'       => $http['body'],
            'outcome'    => $outcome,
            'event_id'   => $eventId,
            'event_type' => $eventType,
        ];
    }

    /**
     * @return array{status:int, headers:array<string, string>, body:string, outcome:string, event_id:?string, event_type:?string}
     */
    private function jsonResponse(
        int $status,
        string $outcome,
        ?string $eventId = null,
        ?string $eventType = null
    ): array {
        $payload = [
            'ok'      => true,
            'outcome' => $outcome,
        ];
        if ($eventId !== null) {
            $payload['event_id'] = $eventId;
        }

        return [
            'status'  => $status,
            'headers' => [
                'Content-Type'           => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control'          => 'no-store',
            ],
            'body'       => json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            'outcome'    => $outcome,
            'event_id'   => $eventId,
            'event_type' => $eventType,
        ];
    }
}
