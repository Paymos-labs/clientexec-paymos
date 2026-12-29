<?php

declare(strict_types=1);

namespace Paymos\Clientexec\Internal;

use Paymos\Client;
use Paymos\Exception\ApiException;
use Paymos\Plugin\AmountGuard;
use Paymos\Plugin\CredentialSet;
use Paymos\Plugin\EnvironmentGuard;
use Paymos\Plugin\NativeProjectionResult;
use Paymos\Plugin\NativeRefundProjectorInterface;
use Paymos\Plugin\RefundCoordinator;
use Paymos\Plugin\RefundCopy;
use Paymos\Plugin\RefundDiscovery;
use Paymos\Plugin\RefundIntent;
use Paymos\Plugin\RefundStates;
use Paymos\Plugin\VerifiedRefund;
use Paymos\Webhook\WebhookEvent;

final class RefundAdapter implements NativeRefundProjectorInterface
{
    private const UNMANAGED_FIELDS = [
        'address',
        'destination_address',
        'network',
        'parts',
        'crypto_amount',
        'recipient',
        'wallet',
    ];

    private const DUE_CURSOR_KEY = 'refund_due_cursor';

    private Config $config;
    private CredentialStore $credentialStore;
    private SnapshotStore $snapshots;
    private RefundIntentStore $store;

    /** @var callable|null */
    private $clientFactory;

    /** @var callable|null */
    private $native;

    /** @var callable */
    private $authorize;

    /** @var callable */
    private $clock;

    /** @var callable */
    private $logger;

    /** @var callable|null */
    private $gatewayFactory;

    public function __construct(
        Config $config,
        CredentialStore $credentialStore,
        SnapshotStore $snapshots,
        RefundIntentStore $store,
        ?callable $clientFactory = null,
        ?callable $native = null,
        ?callable $authorize = null,
        ?callable $clock = null,
        ?callable $logger = null,
        ?callable $gatewayFactory = null
    ) {
        $this->config = $config;
        $this->credentialStore = $credentialStore;
        $this->snapshots = $snapshots;
        $this->store = $store;
        $this->clientFactory = $clientFactory;
        $this->native = $native;
        $this->authorize = $authorize ?: static function (): void {
            throw new \RuntimeException('refund_admin_access_denied');
        };
        $this->clock = $clock ?: static fn (): int => time();
        $this->logger = $logger ?: static function (string $level, string $message, array $context): void {
        };
        $this->gatewayFactory = $gatewayFactory;
    }

    /**
     * Submit a server-calculated full or overpayment refund through RefundCoordinator.
     *
     * @param array<string, mixed> $input
     */
    public function submit(array $input): RefundIntent
    {
        ($this->authorize)();

        $paymentKey = isset($input['invoice_id']) && is_scalar($input['invoice_id'])
            ? trim((string) $input['invoice_id'])
            : '';
        $token = isset($input['request_token']) && is_string($input['request_token'])
            ? strtolower(trim($input['request_token']))
            : '';
        $mode = isset($input['mode']) && is_string($input['mode'])
            ? strtolower(trim($input['mode']))
            : '';

        foreach (self::UNMANAGED_FIELDS as $field) {
            if (array_key_exists($field, $input)) {
                throw new \RuntimeException('refund_managed_input_only');
            }
        }

        if ($paymentKey === '' || !self::isValidUuidV4($token) || !in_array($mode, [RefundStates::FULL, RefundStates::OVERPAYMENT], true)) {
            throw new \RuntimeException('refund_durable_token_required');
        }

        return $this->store->withPaymentLock($paymentKey, function () use ($input, $paymentKey, $token, $mode): RefundIntent {
            $installation = $this->store->installationId();
            $existing = $this->store->findByRequestToken($installation, $token);
            if ($existing !== null) {
                if ($existing->paymentKey() !== $paymentKey || $existing->mode() !== $mode) {
                    throw new \RuntimeException('refund_request_conflict');
                }
                $this->assertRequestInput($input, $existing->fullDraft());
                $intent = $existing;
            } else {
                $nativeSnapshot = $this->nativeCall('snapshot', ['invoice_id' => $paymentKey]);
                $this->assertOriginalPaid($nativeSnapshot);
                $this->store->assertNoExternalReview($paymentKey, (string) ($nativeSnapshot['mapping']['paymos_invoice_id'] ?? ''));

                $draft = $mode === RefundStates::FULL ? $this->buildFullDraft($nativeSnapshot) : null;
                $this->assertRequestInput($input, $draft);

                $mapping = $nativeSnapshot['mapping'];
                $intent = new RefundIntent([
                    'operation_id' => RefundIntentStore::uuid(),
                    'request_token' => $token,
                    'installation_id' => $installation,
                    'platform' => 'clientexec',
                    'native_payment_key' => $paymentKey,
                    'invoice_id' => (string) $mapping['paymos_invoice_id'],
                    'project_id' => (string) $mapping['project_id'],
                    'environment' => (string) $mapping['environment'],
                    'mode' => $mode,
                    'full_draft' => $draft,
                ]);

                $preflightReason = $this->preflight($intent);
                if ($preflightReason !== null) {
                    throw new \RuntimeException(
                        $preflightReason === NativeRefundProjectorInterface::PREFLIGHT_RETRY
                            ? 'refund_preflight_unavailable'
                            : $preflightReason
                    );
                }

                $intent = $this->store->createIntent($intent);
            }

            $this->coordinator($intent)->submit($intent->operationId());
            $this->store->assertOwned();
            $this->reconcile($intent->operationId());

            return $this->store->getIntent($intent->operationId());
        });
    }

    /**
     * Async-safe Clientexec GatewayPlugin::credit() entry point.
     *
     * CRITICAL MONEY SAFETY: Clientexec treats an array return from credit() as a settled
     * refund and debits the invoice immediately. This method returns a settled array ONLY when
     * cash_state === 'completed' and projection_state === 'applied' are verified. While the
     * refund is created / processing / unknown it throws a controlled exception so no premature
     * accounting debit occurs; native projection runs once inside applyCompleted() after
     * verified completion via webhook or scheduled reconciliation.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function nativeRefund(array $params, ?string $locale = null): array
    {
        foreach (self::UNMANAGED_FIELDS as $field) {
            if (array_key_exists($field, $params)) {
                throw new \RuntimeException('refund_managed_input_only');
            }
        }
        if (isset($params['refundExtra']) && is_array($params['refundExtra'])) {
            foreach (self::UNMANAGED_FIELDS as $field) {
                if (array_key_exists($field, $params['refundExtra'])) {
                    throw new \RuntimeException('refund_managed_input_only');
                }
            }
        }

        $paymentKey = '';
        foreach (['invoiceNumber', 'invoiceId', 'invoice_id'] as $key) {
            if (isset($params[$key]) && is_scalar($params[$key]) && trim((string) $params[$key]) !== '') {
                $paymentKey = trim((string) $params[$key]);
                break;
            }
        }

        $txId = '';
        foreach (['invoiceRefundTransactionId', 'transactionId', 'transaction_id'] as $key) {
            if (isset($params[$key]) && is_scalar($params[$key]) && trim((string) $params[$key]) !== '') {
                $txId = trim((string) $params[$key]);
                break;
            }
        }

        if ($paymentKey === '' && $txId !== '') {
            $snap = $this->snapshots->findByTransactionId($txId);
            if ($snap !== null) {
                $paymentKey = (string) ($snap['platform_ref'] ?? '');
            }
        }
        if ($paymentKey === '') {
            throw new \InvalidArgumentException('Clientexec invoiceNumber is required for refund.');
        }

        $mode = strtolower(trim((string) ($params['refundMode'] ?? $params['mode'] ?? RefundStates::FULL)));
        if (!in_array($mode, [RefundStates::FULL, RefundStates::OVERPAYMENT], true)) {
            throw new \InvalidArgumentException('Refund mode must be "full" or "overpayment".');
        }

        $token = '';
        foreach (['request_token', 'requestToken'] as $tKey) {
            if (isset($params[$tKey]) && is_string($params[$tKey]) && trim($params[$tKey]) !== '') {
                $token = strtolower(trim($params[$tKey]));
                break;
            }
        }
        if ($token === '') {
            $installation = $this->store->installationId();
            $token = RefundIntentStore::deterministicUuid(
                'paymos-clientexec-native-refund:' . $installation . ':' . $paymentKey . ':' . $mode . ':' . $txId
            );
        }

        $input = [
            'invoice_id' => $paymentKey,
            'mode' => $mode,
            'request_token' => $token,
        ];

        if ($mode === RefundStates::FULL) {
            $rawAmount = $params['invoiceTotal'] ?? $params['amount'] ?? null;
            if ($rawAmount !== null && $rawAmount !== '') {
                $normalizedAmount = AmountGuard::normalizeDecimal(self::normalizeMoney($rawAmount));
                if ($normalizedAmount === null || $normalizedAmount === '0' || $normalizedAmount[0] === '-') {
                    throw new \InvalidArgumentException('Refund amount must be a positive decimal.');
                }
                $input['amount'] = $normalizedAmount;
            }
            if ($txId !== '') {
                $input['transaction_id'] = $txId;
            }
        }

        $intent = $this->submit($input);

        if ($intent->cashState() === RefundStates::COMPLETED && $intent->projectionState() === RefundStates::PROJECTION_APPLIED) {
            $draft = $intent->fullDraft();
            $obs = $intent->observation();
            $amount = $draft !== null
                ? (string) $draft['amount_decimal']
                : ($obs !== null ? $obs->principalDecimal() : '');

            return [
                'AMOUNT' => $amount,
                'TRANSACTIONID' => (string) ($intent->withdrawalId() ?? ''),
                'STATUS' => 'completed',
                'MODE' => $intent->mode(),
                'OPERATION_ID' => $intent->operationId(),
                'INVOICE_ID' => $intent->invoiceId(),
                'EXTERNAL_ORDER_ID' => $intent->externalOrderId(),
                'APPLIED' => true,
            ];
        }

        if (in_array($intent->cashState(), [RefundStates::FAILED, RefundStates::CANCELLED, RefundStates::REVIEW], true)) {
            $reason = (string) ($intent->toArray()['review_reason'] ?? $intent->cashState());
            throw new \RuntimeException(
                Translation::text('refund_native_failed', $locale) . ($reason !== '' ? ' (' . $reason . ')' : '')
            );
        }

        // Pending / created / processing / unknown: MUST NOT return settled array (prevents premature debit).
        throw new \RuntimeException(Translation::text('refund_native_in_progress', $locale));
    }

    public function preflight(RefundIntent $intent): ?string
    {
        try {
            $nativeSnapshot = $this->nativeCall('snapshot', ['invoice_id' => $intent->paymentKey()]);
            $this->assertMapping($nativeSnapshot, $intent);
            $this->assertOriginalPaid($nativeSnapshot);

            if ($intent->mode() === RefundStates::FULL) {
                if ($this->buildFullDraft($nativeSnapshot) !== $intent->fullDraft()) {
                    throw new \RuntimeException('refund_native_draft_changed');
                }
                if (
                    array_key_exists('transaction', $nativeSnapshot)
                    && $nativeSnapshot['transaction'] === null
                    && empty($nativeSnapshot['unrecorded_paymos_payment'])
                ) {
                    throw new \RuntimeException('refund_native_transaction_missing');
                }
            }

            $refundConfig = $this->credentialStore->refundConfig($intent->environment());
            if (
                !CredentialSet::hasCapability($refundConfig, 'invoice_refunds_v1')
                || $refundConfig['refund_contract_version'] !== 1
                || $refundConfig['refunds_enabled'] !== true
            ) {
                throw new \RuntimeException('refund_reconnect_required');
            }

            try {
                $invoice = $this->client($intent->environment())->invoices()->get($intent->invoiceId());
            } catch (ApiException $error) {
                if ($error->statusCode() === 429 || $error->statusCode() >= 500) {
                    return NativeRefundProjectorInterface::PREFLIGHT_RETRY;
                }
                return $error->errorCode() !== '' ? $error->errorCode() : $error->getMessage();
            } catch (\RuntimeException $error) {
                return NativeRefundProjectorInterface::PREFLIGHT_RETRY;
            }

            $this->store->assertOwned();
            $this->assertInvoiceScope($invoice, $nativeSnapshot, $intent);

            $summary = $this->invoiceSummary($invoice, $intent->paymentKey(), $intent->invoiceId());
            $flag = $intent->mode() === RefundStates::FULL ? 'can_refund_full' : 'can_refund_overpayment';
            $amountKey = $intent->mode() === RefundStates::FULL ? 'full_refund_amount' : 'overpayment_refund_amount';

            if (($summary[$flag] ?? false) !== true) {
                throw new \RuntimeException('refund_mode_unavailable');
            }

            if (array_key_exists('refund_summary', $invoice)) {
                if (
                    !isset($summary[$amountKey])
                    || !is_string($summary[$amountKey])
                    || !preg_match('/^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/D', $summary[$amountKey])
                    || AmountGuard::normalizeDecimal($summary[$amountKey]) === '0'
                ) {
                    throw new \RuntimeException('refund_mode_unavailable');
                }
            }

            return null;
        } catch (\Throwable $error) {
            return $error->getMessage();
        }
    }

    public function inspect(string $operationId): NativeProjectionResult
    {
        $intent = $this->store->getIntent($operationId);
        $nativeSnapshot = $this->nativeCall('snapshot', ['invoice_id' => $intent->paymentKey()]);

        try {
            $this->assertMapping($nativeSnapshot, $intent);
        } catch (\RuntimeException $error) {
            return $this->ambiguous($intent, $error->getMessage());
        }

        if ($intent->mode() === RefundStates::OVERPAYMENT) {
            $projection = $intent->toArray()['projection'];

            return $projection === null
                ? new NativeProjectionResult(NativeProjectionResult::ABSENT, RefundStates::OVERPAYMENT)
                : NativeProjectionResult::fromStorage($projection);
        }

        $markerKey = $intent->withdrawalId() !== null ? 'paymos_refund_' . $intent->withdrawalId() : '';
        $markers = $this->snapshots->readRefundMarkers($nativeSnapshot['mapping']);
        $marker = ($markerKey !== '' && isset($markers[$markerKey]) && is_array($markers[$markerKey]))
            ? $markers[$markerKey]
            : null;

        if ($marker === null) {
            try {
                $this->assertOriginalPaid($nativeSnapshot);
                if ($this->buildFullDraft($nativeSnapshot) !== $intent->fullDraft()) {
                    throw new \RuntimeException('refund_native_draft_changed');
                }
            } catch (\RuntimeException $error) {
                return $this->ambiguous($intent, $error->getMessage());
            }

            return new NativeProjectionResult(NativeProjectionResult::ABSENT, RefundStates::FULL);
        }

        $draft = $intent->fullDraft();
        if (
            $draft === null
            || (string) ($marker['operation_id'] ?? '') !== $intent->operationId()
            || (string) ($marker['withdrawal_id'] ?? '') !== (string) $intent->withdrawalId()
            || (string) ($marker['amount_minor'] ?? '') !== $draft['amount_minor']
            || strtoupper((string) ($marker['currency'] ?? '')) !== strtoupper($draft['currency'])
            || trim((string) ($marker['native_id'] ?? '')) === ''
        ) {
            return $this->ambiguous($intent, 'refund_native_marker_conflict');
        }

        return new NativeProjectionResult(
            NativeProjectionResult::EXACT_MATCH,
            RefundStates::FULL,
            (string) $marker['native_id'],
            $draft['amount_minor'],
            $draft['currency']
        );
    }

    /**
     * Project a verified completed refund into Clientexec billing.
     * NEVER sends HTTP to Paymos.
     */
    public function applyCompleted(RefundIntent $intent, VerifiedRefund $refund): NativeProjectionResult
    {
        $this->store->assertOwned();
        if (
            $refund->status() !== 'completed'
            || $refund->withdrawalId() !== $intent->withdrawalId()
            || $refund->invoiceId() !== $intent->invoiceId()
            || $refund->mode() !== $intent->mode()
        ) {
            return $this->ambiguous($intent, 'refund_completion_required');
        }

        $inspection = $this->inspect($intent->operationId());
        if ($inspection->kind() !== NativeProjectionResult::ABSENT) {
            return $inspection;
        }

        $nativeSnapshot = $this->nativeCall('snapshot', ['invoice_id' => $intent->paymentKey()]);
        $mapping = $nativeSnapshot['mapping'];

        if ($intent->mode() === RefundStates::OVERPAYMENT) {
            $markerId = 'paymos_overpayment_' . $intent->operationId();
            $this->store->outsideTransaction(function () use ($intent, $refund, $markerId): void {
                $this->nativeCall('recordOverpaymentNote', [
                    'invoice_id' => $intent->paymentKey(),
                    'withdrawal_id' => $refund->withdrawalId(),
                    'operation_id' => $intent->operationId(),
                    'amount' => $refund->principalDecimal(),
                    'asset' => $refund->currency() . '/' . $refund->network(),
                    'marker_id' => $markerId,
                ]);
            });

            $this->snapshots->recordRefundMarker((string) $mapping['external_order_id'], $markerId, [
                'mode' => RefundStates::OVERPAYMENT,
                'operation_id' => $intent->operationId(),
                'withdrawal_id' => $refund->withdrawalId(),
                'amount' => $refund->principalDecimal(),
                'asset' => $refund->currency() . '/' . $refund->network(),
                'native_id' => $markerId,
            ]);

            return new NativeProjectionResult(
                NativeProjectionResult::EXACT_MATCH,
                RefundStates::OVERPAYMENT,
                $markerId,
                null,
                null,
                $refund->principalDecimal(),
                $refund->currency() . '/' . $refund->network()
            );
        }

        $draft = $intent->fullDraft();
        if ($draft === null) {
            return $this->ambiguous($intent, 'refund_full_draft_missing');
        }

        $markerKey = 'paymos_refund_' . $intent->withdrawalId();
        $unrecordedPaymosPayment = empty($nativeSnapshot['transaction'])
            && !empty($nativeSnapshot['unrecorded_paymos_payment']);

        if ($unrecordedPaymosPayment) {
            $this->store->outsideTransaction(function () use ($intent, $draft, $refund, $markerKey): void {
                $this->nativeCall('recordUnrecordedRefundNote', [
                    'invoice_id' => $intent->paymentKey(),
                    'withdrawal_id' => $intent->withdrawalId(),
                    'operation_id' => $intent->operationId(),
                    'amount' => $draft['amount_decimal'],
                    'currency' => $draft['currency'],
                    'crypto_amount' => $refund->principalDecimal(),
                    'asset' => $refund->currency() . '/' . $refund->network(),
                    'marker_id' => $markerKey,
                ]);
            });
        } else {
            $this->store->outsideTransaction(function () use ($intent, $draft, $nativeSnapshot, $markerKey): void {
                $this->nativeCall('refundLocally', [
                    'invoice_id' => $intent->paymentKey(),
                    'transaction' => $nativeSnapshot['transaction'] ?? null,
                    'amount' => $draft['amount_decimal'],
                    'currency' => $draft['currency'],
                    'withdrawal_id' => $intent->withdrawalId(),
                    'marker_id' => $markerKey,
                ]);
            });
        }

        $this->snapshots->recordRefundMarker((string) $mapping['external_order_id'], $markerKey, [
            'mode' => RefundStates::FULL,
            'operation_id' => $intent->operationId(),
            'withdrawal_id' => $intent->withdrawalId(),
            'amount_minor' => $draft['amount_minor'],
            'currency' => $draft['currency'],
            'native_id' => $markerKey,
            'unrecorded_payment' => $unrecordedPaymosPayment,
        ]);

        return $this->inspect($intent->operationId());
    }

    public function reconcile(string $operationId): string
    {
        $intent = $this->store->getIntent($operationId);

        return $this->store->withPaymentLock($intent->paymentKey(), function () use ($operationId): string {
            $current = $this->store->getIntent($operationId);
            $action = $this->coordinator($current)->reconcile($operationId);
            $this->store->assertOwned();

            $updated = $this->store->getIntent($operationId);
            if (
                $updated->mode() === RefundStates::FULL
                && $updated->cashState() === RefundStates::COMPLETED
                && $updated->projectionState() === RefundStates::PROJECTION_APPLIED
            ) {
                if ($this->store->claimEffect($updated->operationId(), 'confirmation', 1)->kind() === 'claimed') {
                    $this->store->recordEffectOutcome($updated->operationId(), 'confirmation', 1, RefundStates::EFFECT_SKIPPED);
                }
            }

            return $action;
        });
    }

    /**
     * Handle a signed withdrawal.* refund webhook by triggering signed GET reconciliation.
     */
    public function callback(WebhookEvent $event, string $environment): void
    {
        $payload = $event->toArray();
        $wire = isset($payload['data']) && is_array($payload['data']) ? $payload['data'] : [];
        if (
            ($wire['type'] ?? '') !== 'refund'
            || !isset($wire['withdrawal_id'], $wire['invoice_id'], $wire['project_id'], $wire['is_test'])
            || !is_bool($wire['is_test'])
        ) {
            throw new \RuntimeException('refund_callback_scope_missing');
        }

        if ($wire['is_test'] !== ($environment === Config::ENV_SANDBOX)) {
            throw new \RuntimeException('refund_callback_scope_conflict');
        }

        $withdrawalId = (string) $wire['withdrawal_id'];
        $intent = $this->store->findByWithdrawalId($withdrawalId);
        if ($intent === null && isset($wire['external_order_id']) && is_string($wire['external_order_id'])) {
            $intent = $this->store->findByExternalId($wire['external_order_id']);
        }

        if ($intent === null) {
            $snap = $this->snapshots->findByPaymosInvoiceId((string) $wire['invoice_id']);
            if ($snap === null) {
                return;
            }

            $modeValue = isset($wire['mode']) && is_string($wire['mode']) ? trim($wire['mode']) : '';
            $refundModeValue = isset($wire['refund_mode']) && is_string($wire['refund_mode']) ? trim($wire['refund_mode']) : '';
            if ($modeValue !== '' && $refundModeValue !== '' && $modeValue !== $refundModeValue) {
                throw new \RuntimeException('refund_callback_scope_conflict');
            }
            $effectiveMode = $modeValue !== '' ? $modeValue : $refundModeValue;

            if (
                isset($wire['external_order_id'])
                && is_string($wire['external_order_id'])
                && trim($wire['external_order_id']) !== ''
                && $effectiveMode !== ''
            ) {
                $this->observeExternal([
                    'withdrawal_id' => $withdrawalId,
                    'invoice_id' => (string) $wire['invoice_id'],
                    'project_id' => (string) $wire['project_id'],
                    'mode' => $effectiveMode,
                    'external_order_id' => trim($wire['external_order_id']),
                    'is_test' => $wire['is_test'],
                ], $environment);
                return;
            }
            throw new \RuntimeException('refund_unbound_review');
        }

        if (
            $intent->environment() !== $environment
            || $wire['is_test'] !== ($environment === Config::ENV_SANDBOX)
            || (string) $wire['invoice_id'] !== $intent->invoiceId()
            || (string) $wire['project_id'] !== $intent->projectId()
            || (isset($wire['mode']) && $wire['mode'] !== $intent->mode())
            || (isset($wire['refund_mode']) && $wire['refund_mode'] !== $intent->mode())
            || ($intent->withdrawalId() !== null && $intent->withdrawalId() !== $withdrawalId)
        ) {
            throw new \RuntimeException('refund_callback_scope_conflict');
        }

        $this->reconcile($intent->operationId());
    }

    /**
     * Background reconciliation pass for due intents + RefundDiscovery of external Dashboard refunds.
     */
    public function run(?int $now = null): int
    {
        $now = $now === null ? $this->now() : $now;
        $cursor = $this->credentialStore->getSetting(self::DUE_CURSOR_KEY);
        $page = $this->store->listDue(new \DateTimeImmutable('@' . $now), 100, $cursor !== '' ? $cursor : null);
        $count = 0;

        foreach ($page->items() as $intent) {
            try {
                if ($intent->cashState() === RefundStates::NOT_SUBMITTED && $intent->projectionState() !== RefundStates::NATIVE_REVIEW) {
                    $this->coordinator($intent)->submit($intent->operationId());
                }
                $this->reconcile($intent->operationId());
                $count++;
            } catch (\Throwable $error) {
                $this->log('warning', 'Paymos refund reconcile failed: ' . $error->getMessage(), [
                    'operation_id' => $intent->operationId(),
                ]);
            } finally {
                try {
                    $this->store->withPaymentLock($intent->paymentKey(), function () use ($intent, $now): void {
                        $this->store->defer($intent->operationId(), $now);
                    });
                } catch (\Throwable $deferError) {
                    $this->log('warning', 'Paymos refund backoff defer failed: ' . $deferError->getMessage(), [
                        'operation_id' => $intent->operationId(),
                    ]);
                }
            }
        }

        $nextCursor = $page->nextCursor();
        if ($nextCursor === null) {
            $this->credentialStore->deleteSetting(self::DUE_CURSOR_KEY);
        } else {
            $this->credentialStore->setSetting(self::DUE_CURSOR_KEY, $nextCursor);
        }

        $count += $this->discoverExternal();

        return $count;
    }

    /**
     * Discover refunds initiated outside Clientexec (e.g. Paymos Dashboard/API) via RefundDiscovery::page().
     */
    public function discoverExternal(?string $onlyEnvironment = null): int
    {
        $count = 0;
        $environments = $onlyEnvironment !== null ? [$onlyEnvironment] : [Config::ENV_SANDBOX, Config::ENV_LIVE];

        foreach ($environments as $environment) {
            if (!$this->config->hasEnvironment($environment)) {
                continue;
            }
            try {
                $refundConfig = $this->credentialStore->refundConfig($environment);
                $projectId = $refundConfig['project_id'];
                if ($projectId === '') {
                    continue;
                }

                $cursorKey = 'refund_external_cursor_' . $environment . '_' . substr(hash('sha256', $projectId), 0, 16);
                $cursor = $this->credentialStore->getSetting($cursorKey);

                $result = RefundDiscovery::page(
                    $this->client($environment),
                    $environment,
                    ($cursor !== null && $cursor !== '') ? $cursor : null,
                    function (array $signal, string $env): bool {
                        $intent = $this->store->findByWithdrawalId((string) $signal['withdrawal_id'])
                            ?: $this->store->findByExternalId((string) $signal['external_order_id']);
                        if ($intent !== null) {
                            return false;
                        }

                        return $this->observeExternal($signal, $env);
                    }
                );

                if (!empty($result['next_cursor']) && is_string($result['next_cursor'])) {
                    $this->credentialStore->setSetting($cursorKey, $result['next_cursor']);
                } else {
                    $this->credentialStore->deleteSetting($cursorKey);
                }

                $count += (int) ($result['checked'] ?? 0);
            } catch (\Throwable $error) {
                $this->log('warning', 'Paymos external refund discovery failed: ' . $error->getMessage(), [
                    'environment' => $environment,
                ]);
            }
        }

        return $count;
    }

    /**
     * Independently verify an externally-created refund via signed GETs and project it if completed,
     * enforcing all 4 Contract 2b cross-environment isolation conditions without ever issuing POST /v1/refunds.
     *
     * @param array<string, mixed> $signal
     */
    public function observeExternal(array $signal, string $environment): bool
    {
        if (
            !isset($signal['withdrawal_id'], $signal['invoice_id'], $signal['external_order_id'], $signal['mode'])
            || !EnvironmentGuard::matchesIsTest($signal['is_test'] ?? null, $environment)
        ) {
            throw new \RuntimeException('refund_callback_scope_missing');
        }

        $client = $this->client($environment);
        $wire = $client->refunds()->get((string) $signal['withdrawal_id']);
        $invoice = $client->invoices()->get((string) $signal['invoice_id']);
        $refund = VerifiedRefund::fromApi($wire, $invoice, new \DateTimeImmutable('@' . $this->now()));

        foreach (['withdrawal_id' => 'withdrawalId', 'invoice_id' => 'invoiceId', 'mode' => 'mode', 'external_order_id' => 'externalOrderId'] as $field => $method) {
            if ((string) $signal[$field] !== $refund->$method()) {
                throw new \RuntimeException('refund_callback_scope_conflict');
            }
        }
        if ($refund->environment() !== $environment || (isset($signal['project_id']) && (string) $signal['project_id'] !== $refund->projectId())) {
            throw new \RuntimeException('refund_callback_scope_conflict');
        }

        $orderExternalId = isset($invoice['order']['external_id']) && is_string($invoice['order']['external_id'])
            ? $invoice['order']['external_id']
            : '';
        $snapshot = $orderExternalId !== '' ? $this->snapshots->findByExternalOrderId($orderExternalId) : null;
        if ($snapshot === null) {
            $snapshot = $this->snapshots->findByPaymosInvoiceId($refund->invoiceId());
        }
        if ($snapshot === null) {
            return false;
        }

        $paymentKey = (string) ($snapshot['platform_ref'] ?? '');
        if ($paymentKey === '') {
            return false;
        }

        $this->store->withPaymentLock($paymentKey, function () use ($paymentKey, $snapshot, $refund, $environment): void {
            $refundConfig = $this->credentialStore->refundConfig($environment);
            if (
                (string) ($snapshot['paymos_invoice_id'] ?? '') !== $refund->invoiceId()
                || (string) ($snapshot['project_id'] ?? '') !== $refund->projectId()
                || strtolower((string) ($snapshot['environment'] ?? '')) !== $environment
                || ($refundConfig['project_id'] ?? '') !== $refund->projectId()
            ) {
                throw new \RuntimeException('refund_external_scope_conflict');
            }

            $stored = $this->store->observeExternal($paymentKey, $refund);

            if ($refund->status() !== 'completed' || !empty($stored['note_id'])) {
                return;
            }

            if ($refund->mode() === RefundStates::OVERPAYMENT) {
                $markerId = 'paymos_overpayment_ext_' . $refund->withdrawalId();
                $this->store->outsideTransaction(function () use ($paymentKey, $refund, $markerId): void {
                    $this->nativeCall('recordOverpaymentNote', [
                        'invoice_id' => $paymentKey,
                        'withdrawal_id' => $refund->withdrawalId(),
                        'operation_id' => $markerId,
                        'amount' => $refund->principalDecimal(),
                        'asset' => $refund->currency() . '/' . $refund->network(),
                        'marker_id' => $markerId,
                    ]);
                });
                $this->snapshots->recordRefundMarker((string) $snapshot['external_order_id'], $markerId, [
                    'mode' => RefundStates::OVERPAYMENT,
                    'withdrawal_id' => $refund->withdrawalId(),
                    'amount' => $refund->principalDecimal(),
                    'asset' => $refund->currency() . '/' . $refund->network(),
                    'native_id' => $markerId,
                    'external' => true,
                ]);
                $this->store->markExternalProjected($refund->withdrawalId(), $markerId, null);
                return;
            }

            // Completed external full refund: verify all 4 Contract 2b isolation conditions before projecting locally.
            $markerKey = 'paymos_refund_' . $refund->withdrawalId();
            $existingMarkers = $this->snapshots->readRefundMarkers($snapshot);
            if (isset($existingMarkers[$markerKey])) {
                $this->store->markExternalProjected($refund->withdrawalId(), $markerKey, null);
                return;
            }

            $normalizedEnv = EnvironmentGuard::normalize($environment);

            // Condition 1 (Active-env parity): active gateway mode must strictly match refund environment.
            if (!EnvironmentGuard::isSettlementAllowed($environment, $this->config->environment())) {
                $this->log('warning', 'Paymos blocked external full refund projection due to environment mismatch.', [
                    'invoice_id' => $paymentKey,
                    'paymos_invoice_id' => $refund->invoiceId(),
                    'withdrawal_id' => $refund->withdrawalId(),
                    'attempt_environment' => $normalizedEnv,
                    'active_environment' => $this->config->environment(),
                ]);
                return;
            }

            // Condition 3 (No opposite-env paid snapshot): no paid snapshot from the opposite environment may exist.
            foreach ($this->snapshots->findPaidByPlatformRef($paymentKey) as $paidRow) {
                $paidEnv = EnvironmentGuard::normalize($paidRow['environment'] ?? '');
                if ($paidEnv !== '' && $paidEnv !== $normalizedEnv) {
                    $this->log('warning', 'Paymos blocked external full refund projection because opposite-environment paid snapshot exists.', [
                        'invoice_id' => $paymentKey,
                        'paymos_invoice_id' => $refund->invoiceId(),
                        'withdrawal_id' => $refund->withdrawalId(),
                        'refund_environment' => $normalizedEnv,
                        'conflicting_environment' => $paidEnv,
                    ]);
                    return;
                }
            }

            // Condition 2 (Scoped native lookup): load native snapshot filtered by (platform_ref, paymos_invoice_id, environment).
            try {
                $nativeSnapshot = $this->nativeCall('snapshot', [
                    'invoice_id' => $paymentKey,
                    'paymos_invoice_id' => $refund->invoiceId(),
                    'environment' => $normalizedEnv,
                ]);
            } catch (\Throwable $e) {
                $this->log('warning', 'Paymos skipped external full refund projection: bound snapshot unavailable.', [
                    'invoice_id' => $paymentKey,
                    'paymos_invoice_id' => $refund->invoiceId(),
                    'withdrawal_id' => $refund->withdrawalId(),
                    'error' => $e->getMessage(),
                ]);
                return;
            }

            $nativeMapping = is_array($nativeSnapshot['mapping'] ?? null) ? $nativeSnapshot['mapping'] : [];
            if (
                (string) ($nativeMapping['platform_ref'] ?? $paymentKey) !== $paymentKey
                || (string) ($nativeMapping['paymos_invoice_id'] ?? '') !== $refund->invoiceId()
                || EnvironmentGuard::normalize($nativeMapping['environment'] ?? '') !== $normalizedEnv
            ) {
                $this->log('warning', 'Paymos blocked external full refund projection due to snapshot binding mismatch.', [
                    'invoice_id' => $paymentKey,
                    'paymos_invoice_id' => $refund->invoiceId(),
                    'withdrawal_id' => $refund->withdrawalId(),
                ]);
                return;
            }

            // Condition 4 (Native transaction parity): verify transaction_id, amount, and currency match snapshot.
            if (!$this->nativeTransactionMatchesSnapshot($nativeSnapshot, $nativeMapping, $refund, $paymentKey)) {
                $this->log('warning', 'Paymos blocked external full refund projection due to native transaction mismatch.', [
                    'invoice_id' => $paymentKey,
                    'paymos_invoice_id' => $refund->invoiceId(),
                    'withdrawal_id' => $refund->withdrawalId(),
                ]);
                return;
            }

            $this->assertOriginalPaid($nativeSnapshot);
            $draft = $this->buildFullDraft($nativeSnapshot);

            $unrecordedPaymosPayment = empty($nativeSnapshot['transaction'])
                && !empty($nativeSnapshot['unrecorded_paymos_payment']);

            if ($unrecordedPaymosPayment) {
                $this->store->outsideTransaction(function () use ($paymentKey, $draft, $refund, $markerKey): void {
                    $this->nativeCall('recordUnrecordedRefundNote', [
                        'invoice_id' => $paymentKey,
                        'withdrawal_id' => $refund->withdrawalId(),
                        'operation_id' => $markerKey,
                        'amount' => $draft['amount_decimal'],
                        'currency' => $draft['currency'],
                        'crypto_amount' => $refund->principalDecimal(),
                        'asset' => $refund->currency() . '/' . $refund->network(),
                        'marker_id' => $markerKey,
                    ]);
                });
            } else {
                $this->store->outsideTransaction(function () use ($paymentKey, $nativeSnapshot, $draft, $refund, $markerKey): void {
                    $this->nativeCall('refundLocally', [
                        'invoice_id' => $paymentKey,
                        'transaction' => $nativeSnapshot['transaction'] ?? null,
                        'amount' => $draft['amount_decimal'],
                        'currency' => $draft['currency'],
                        'withdrawal_id' => $refund->withdrawalId(),
                        'marker_id' => $markerKey,
                    ]);
                });
            }

            $this->snapshots->recordRefundMarker((string) $snapshot['external_order_id'], $markerKey, [
                'mode' => RefundStates::FULL,
                'withdrawal_id' => $refund->withdrawalId(),
                'amount_minor' => $draft['amount_minor'],
                'currency' => $draft['currency'],
                'native_id' => $markerKey,
                'external' => true,
                'unrecorded_payment' => $unrecordedPaymosPayment,
            ]);
            $this->store->markExternalProjected($refund->withdrawalId(), $markerKey, null);
        });

        return true;
    }

    /**
     * Build the read-only admin Refund panel view-model for a Clientexec invoice.
     *
     * @return array<string, mixed>
     */
    public function panel(int|string $invoiceId, ?string $locale = null): array
    {
        ($this->authorize)();

        $paymentKey = trim((string) $invoiceId);
        $resolvedLocale = Translation::resolveLocale($locale);
        $refundCopyLocale = RefundCopy::locale($resolvedLocale);

        return $this->store->withPaymentLock($paymentKey, function () use ($paymentKey, $resolvedLocale, $refundCopyLocale): array {
            $tokens = [
                RefundStates::FULL => RefundIntentStore::uuid(),
                RefundStates::OVERPAYMENT => RefundIntentStore::uuid(),
            ];
            $hasCompletedFull = false;
            $hasCompletedOver = false;
            $blocked = false;
            $intentRows = [];

            foreach ($this->store->forPayment($paymentKey) as $intent) {
                if ($this->store->blocksNewIntent($intent)) {
                    $tokens[$intent->mode()] = (string) $intent->toArray()['request_token'];
                    $blocked = true;
                }
                if ($intent->mode() === RefundStates::FULL && $intent->cashState() === RefundStates::COMPLETED) {
                    $hasCompletedFull = true;
                }
                if ($intent->mode() === RefundStates::OVERPAYMENT && $intent->cashState() === RefundStates::COMPLETED) {
                    $hasCompletedOver = true;
                }

                $obs = $intent->observation();
                $reason = $intent->toArray()['review_reason'];
                $intentRows[] = [
                    'operation_id' => $intent->operationId(),
                    'withdrawal_id' => $intent->withdrawalId(),
                    'mode' => $intent->mode(),
                    'mode_label' => RefundCopy::text($intent->mode() === RefundStates::FULL ? 'full_mode' : 'overpayment_mode', $refundCopyLocale),
                    'cash_state' => $intent->cashState(),
                    'projection_state' => $intent->projectionState(),
                    'review_reason' => $reason,
                    'review_copy' => is_string($reason) && $reason !== '' ? RefundCopy::reason($reason, $refundCopyLocale) : null,
                    'amount_display' => $obs !== null ? $obs->principalDecimal() . ' ' . $obs->currency() . '/' . $obs->network() : '',
                    'status_copy' => RefundCopy::state(
                        $intent->cashState(),
                        $intent->mode(),
                        $intent->projectionState(),
                        is_string($reason) ? $reason : null,
                        $refundCopyLocale
                    ),
                ];
            }

            $nativeSnapshot = null;
            $reconnectRequired = false;
            try {
                $nativeSnapshot = $this->nativeCall('snapshot', ['invoice_id' => $paymentKey]);
                $env = (string) ($nativeSnapshot['mapping']['environment'] ?? $this->config->environment());
                $refundConfig = $this->credentialStore->refundConfig($env);
                if (
                    !CredentialSet::hasCapability($refundConfig, 'invoice_refunds_v1')
                    || $refundConfig['refund_contract_version'] !== 1
                    || $refundConfig['refunds_enabled'] !== true
                ) {
                    $reconnectRequired = true;
                }
            } catch (\Throwable $e) {
                $nativeSnapshot = null;
            }

            $activePaymosInvoiceId = is_array($nativeSnapshot)
                ? trim((string) ($nativeSnapshot['mapping']['paymos_invoice_id'] ?? ''))
                : '';

            $externalRows = [];
            foreach ($this->store->externalObservations($paymentKey) as $ext) {
                $obs = $ext['observation'] ?? [];
                $extMode = (string) ($obs['mode'] ?? '');
                $extStatus = (string) ($obs['status'] ?? '');
                $obsInvoiceId = trim((string) ($obs['invoice_id'] ?? ''));
                $isForeignExternalInvoice = $activePaymosInvoiceId !== ''
                    && $obsInvoiceId !== ''
                    && $obsInvoiceId !== $activePaymosInvoiceId;
                if (!$isForeignExternalInvoice) {
                    if ($extMode === RefundStates::FULL && $extStatus === 'completed') {
                        $hasCompletedFull = true;
                    }
                    if ($extMode === RefundStates::OVERPAYMENT && $extStatus === 'completed') {
                        $hasCompletedOver = true;
                    }
                    if (!empty($ext['review_reason'])) {
                        $blocked = true;
                    }
                }
                $externalRows[] = [
                    'withdrawal_id' => (string) ($obs['withdrawal_id'] ?? ''),
                    'mode' => $extMode,
                    'status' => $extStatus,
                    'amount_display' => isset($obs['amount'], $obs['currency'], $obs['network'])
                        ? $obs['amount'] . ' ' . $obs['currency'] . '/' . $obs['network']
                        : '',
                    'projected' => !empty($ext['note_id']),
                    'review_reason' => $ext['review_reason'] ?? null,
                    'external_label' => RefundCopy::text('external_label', $refundCopyLocale),
                ];
            }

            $availableModes = [];
            if (is_array($nativeSnapshot) && !$reconnectRequired && !$blocked) {
                $invoicePaid = strtolower(trim((string) ($nativeSnapshot['invoice']['status'] ?? ''))) === 'paid';
                $invoiceEligible = $invoicePaid || !empty($nativeSnapshot['unrecorded_paymos_payment']);
                $mappingStatus = strtolower(trim((string) ($nativeSnapshot['mapping']['status'] ?? '')));
                $notRefunded = empty($nativeSnapshot['transaction_refunded']);

                if ($invoiceEligible && $notRefunded && !$hasCompletedFull) {
                    $availableModes[] = RefundStates::FULL;
                    if (!$hasCompletedOver && $mappingStatus === 'paid_over') {
                        $availableModes[] = RefundStates::OVERPAYMENT;
                    }
                }
            }

            return [
                'invoice_id' => $paymentKey,
                'connected' => $this->config->configuredEnvironments() !== [],
                'reconnect_required' => $reconnectRequired,
                'reconnect_copy' => $reconnectRequired ? RefundCopy::text('reconnect', $refundCopyLocale) : null,
                'intents' => $intentRows,
                'external' => $externalRows,
                'available_modes' => $availableModes,
                'tokens' => $tokens,
                'labels' => Translation::all($resolvedLocale),
                'refund_copy' => RefundCopy::labels($refundCopyLocale),
            ];
        });
    }

    /**
     * @param array<string, mixed>      $input
     * @param array<string, mixed>|null $draft
     */
    private function assertRequestInput(array $input, ?array $draft): void
    {
        if ($draft === null) {
            if (array_key_exists('amount', $input) || array_key_exists('currency', $input) || array_key_exists('transaction_id', $input)) {
                throw new \RuntimeException('refund_cash_only_input');
            }
            return;
        }

        if (array_key_exists('amount', $input)) {
            if (!is_scalar($input['amount']) || !AmountGuard::amountsEqual((string) $input['amount'], (string) $draft['amount_decimal'])) {
                throw new \RuntimeException('refund_partial_or_changed_payment');
            }
        }
        if (array_key_exists('currency', $input)) {
            if (!is_string($input['currency']) || strtoupper(trim($input['currency'])) !== strtoupper((string) $draft['currency'])) {
                throw new \RuntimeException('refund_partial_or_changed_payment');
            }
        }
        if (array_key_exists('transaction_id', $input)) {
            if (!is_string($input['transaction_id']) || trim($input['transaction_id']) !== (string) $draft['original_transaction_id']) {
                throw new \RuntimeException('refund_partial_or_changed_payment');
            }
        }
    }

    /**
     * @param array<string, mixed> $nativeSnapshot
     */
    private function assertMapping(array $nativeSnapshot, RefundIntent $intent): void
    {
        $mapping = $nativeSnapshot['mapping'] ?? [];
        $refundConfig = $this->credentialStore->refundConfig($intent->environment());

        if (
            (string) ($nativeSnapshot['invoice']['id'] ?? '') !== $intent->paymentKey()
            || (string) ($mapping['paymos_invoice_id'] ?? '') !== $intent->invoiceId()
            || (string) ($mapping['project_id'] ?? '') !== $intent->projectId()
            || ($refundConfig['project_id'] ?? '') !== $intent->projectId()
            || strtolower((string) ($mapping['environment'] ?? '')) !== $intent->environment()
            || trim((string) ($mapping['external_order_id'] ?? '')) === ''
        ) {
            throw new \RuntimeException('refund_payment_mapping_conflict');
        }
    }

    /**
     * @param array<string, mixed> $nativeSnapshot
     */
    private function assertOriginalPaid(array $nativeSnapshot): void
    {
        $invoice = $nativeSnapshot['invoice'] ?? [];
        $mapping = $nativeSnapshot['mapping'] ?? [];
        $invoiceStatus = strtolower(trim((string) ($invoice['status'] ?? '')));
        $mappingStatus = strtolower(trim((string) ($mapping['status'] ?? '')));

        if (!empty($nativeSnapshot['unrecorded_paymos_payment'])) {
            $mappingAmount = AmountGuard::normalizeDecimal(self::normalizeMoney($mapping['amount'] ?? ''));
            if (
                !in_array($invoiceStatus, ['paid', 'cancelled', 'draft'], true)
                || !empty($nativeSnapshot['transaction_refunded'])
                || !isset($invoice['currency'], $mapping['currency'])
                || !in_array($mappingStatus, ['paid', 'paid_over'], true)
                || trim((string) ($mapping['transaction_id'] ?? '')) === ''
                || $mappingAmount === null
                || $mappingAmount === '0'
                || $mappingAmount[0] === '-'
                || strtoupper((string) $invoice['currency']) !== strtoupper((string) $mapping['currency'])
            ) {
                throw new \RuntimeException('refund_original_full_paid_required');
            }
            return;
        }

        if (
            $invoiceStatus !== 'paid'
            || !empty($nativeSnapshot['transaction_refunded'])
            || !isset($invoice['amount'], $invoice['currency'], $mapping['amount'], $mapping['currency'])
            || !in_array($mappingStatus, ['paid', 'paid_over'], true)
            || !AmountGuard::amountsEqual(self::normalizeMoney($invoice['amount']), self::normalizeMoney($mapping['amount']))
            || strtoupper((string) $invoice['currency']) !== strtoupper((string) $mapping['currency'])
        ) {
            throw new \RuntimeException('refund_original_full_paid_required');
        }
    }

    /**
     * @param array<string, mixed> $nativeSnapshot
     * @return array<string, mixed>
     */
    private function buildFullDraft(array $nativeSnapshot): array
    {
        $amount = AmountGuard::normalizeDecimal(self::normalizeMoney($nativeSnapshot['mapping']['amount'] ?? ''));
        $currency = strtoupper(trim((string) ($nativeSnapshot['mapping']['currency'] ?? '')));
        $origTxId = trim((string) ($nativeSnapshot['mapping']['transaction_id'] ?? ''));

        if ($amount === null || $amount === '0' || !preg_match('/^[0-9]+(?:\.[0-9]{1,2})?$/D', $amount) || $currency === '' || $origTxId === '') {
            throw new \RuntimeException('refund_native_precision_invalid');
        }

        $parts = explode('.', $amount, 2);
        $minor = ltrim($parts[0] . str_pad($parts[1] ?? '', 2, '0'), '0');
        if ($minor === '') {
            throw new \RuntimeException('refund_native_precision_invalid');
        }

        return [
            'amount_decimal' => $amount,
            'amount_minor' => $minor,
            'currency' => $currency,
            'original_transaction_id' => $origTxId,
        ];
    }

    /**
     * @param array<string, mixed> $invoice
     * @param array<string, mixed> $nativeSnapshot
     */
    private function assertInvoiceScope(array $invoice, array $nativeSnapshot, RefundIntent $intent): void
    {
        $mapping = $nativeSnapshot['mapping'] ?? [];
        if (
            ($invoice['invoice_id'] ?? '') !== $intent->invoiceId()
            || ($invoice['project_id'] ?? '') !== $intent->projectId()
            || ($invoice['is_test'] ?? null) !== ($intent->environment() === Config::ENV_SANDBOX)
            || ($invoice['order']['external_id'] ?? '') !== (string) ($mapping['external_order_id'] ?? '')
            || !AmountGuard::amountsEqual($invoice['order']['amount'] ?? '', (string) ($mapping['amount'] ?? ''))
            || strtoupper((string) ($invoice['order']['currency'] ?? '')) !== strtoupper((string) ($mapping['currency'] ?? ''))
        ) {
            throw new \RuntimeException('refund_invoice_scope_conflict');
        }
    }

    /**
     * @param array<string, mixed> $invoice
     * @return array<string, mixed>
     */
    private function invoiceSummary(array $invoice, string $paymentKey, string $paymosInvoiceId): array
    {
        if (array_key_exists('refund_summary', $invoice)) {
            return is_array($invoice['refund_summary']) ? $invoice['refund_summary'] : [];
        }

        $status = isset($invoice['status']) && is_string($invoice['status']) ? strtolower(trim($invoice['status'])) : '';
        $payment = isset($invoice['payment']) && is_array($invoice['payment']) ? $invoice['payment'] : [];
        $completedOverpayment = false;

        foreach ($this->store->forPayment($paymentKey) as $prior) {
            if (
                $prior->invoiceId() === $paymosInvoiceId
                && $prior->mode() === RefundStates::OVERPAYMENT
                && $prior->cashState() === RefundStates::COMPLETED
            ) {
                $completedOverpayment = true;
                break;
            }
        }

        if (!$completedOverpayment) {
            foreach ($this->store->externalObservations($paymentKey) as $ext) {
                $obs = $ext['observation'] ?? [];
                if (
                    ($obs['invoice_id'] ?? '') === $paymosInvoiceId
                    && ($obs['mode'] ?? '') === RefundStates::OVERPAYMENT
                    && ($obs['status'] ?? '') === 'completed'
                ) {
                    $completedOverpayment = true;
                    break;
                }
            }
        }

        return [
            'can_refund_full' => in_array($status, ['paid', 'paid_over'], true),
            'can_refund_overpayment' => $status === 'paid_over' && !$completedOverpayment,
            'full_refund_amount' => null,
            'overpayment_refund_amount' => null,
            'refund_asset' => isset($payment['currency'], $payment['network'])
                ? ['currency' => $payment['currency'], 'network' => $payment['network']]
                : null,
        ];
    }

    private function ambiguous(RefundIntent $intent, string $reason): NativeProjectionResult
    {
        return new NativeProjectionResult(
            NativeProjectionResult::AMBIGUOUS,
            $intent->mode(),
            null,
            null,
            null,
            null,
            null,
            $reason
        );
    }

    private function coordinator(RefundIntent $intent): RefundCoordinator
    {
        return new RefundCoordinator(
            $this->client($intent->environment()),
            $this->store,
            $this,
            fn (): \DateTimeImmutable => new \DateTimeImmutable('@' . $this->now())
        );
    }

    private function client(string $environment): Client
    {
        if ($this->clientFactory !== null) {
            return ($this->clientFactory)($environment, $this->config);
        }

        return new Client($this->config->clientConfig($environment));
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private function nativeCall(string $command, array $input): array
    {
        $this->store->assertOwned();

        if ($this->native !== null) {
            return ($this->native)($command, $input);
        }

        if ($command === 'snapshot') {
            return $this->defaultLoadSnapshot(
                (string) ($input['invoice_id'] ?? ''),
                isset($input['paymos_invoice_id']) && is_string($input['paymos_invoice_id']) ? trim($input['paymos_invoice_id']) : null,
                isset($input['environment']) && is_string($input['environment']) ? trim($input['environment']) : null
            );
        }

        if ($command === 'refundLocally') {
            $invoiceId = trim((string) ($input['invoice_id'] ?? ''));
            $amount = (string) ($input['amount'] ?? '');
            $currency = (string) ($input['currency'] ?? '');
            $withdrawalId = (string) ($input['withdrawal_id'] ?? '');
            if ($invoiceId === '' || $amount === '' || $withdrawalId === '') {
                throw new \RuntimeException('refund_native_api_unavailable');
            }
            $gateway = $this->instantiateGateway($invoiceId);
            $note = Config::redactSecrets(
                "Paymos full refund completed: {$amount} {$currency} (withdrawal {$withdrawalId})."
            );
            if (method_exists($gateway, 'PaymentRefunded')) {
                $gateway->PaymentRefunded($amount, $note, $withdrawalId);
            } elseif (method_exists($gateway, 'addInvoiceNote')) {
                $gateway->addInvoiceNote($note);
            } else {
                throw new \RuntimeException('refund_native_api_unavailable');
            }

            return ['ok' => true];
        }

        if ($command === 'recordOverpaymentNote') {
            $invoiceId = trim((string) ($input['invoice_id'] ?? ''));
            $withdrawalId = (string) ($input['withdrawal_id'] ?? '');
            $amount = (string) ($input['amount'] ?? '');
            $asset = (string) ($input['asset'] ?? '');
            $note = Config::redactSecrets(
                "Paymos overpayment refund completed: {$amount} {$asset} (withdrawal {$withdrawalId}). Invoice remains paid."
            );
            if ($invoiceId !== '' && $this->canInstantiateGateway()) {
                $gateway = $this->instantiateGateway($invoiceId);
                if (method_exists($gateway, 'addInvoiceNote')) {
                    $gateway->addInvoiceNote($note);
                }
            }
            $this->log('info', $note, ['invoice_id' => $invoiceId, 'withdrawal_id' => $withdrawalId]);

            return ['ok' => true];
        }

        if ($command === 'recordUnrecordedRefundNote') {
            $invoiceId = trim((string) ($input['invoice_id'] ?? ''));
            $withdrawalId = (string) ($input['withdrawal_id'] ?? '');
            $amount = (string) ($input['amount'] ?? '');
            $currency = (string) ($input['currency'] ?? '');
            $note = Config::redactSecrets(
                "Paymos refund completed for unrecorded payment: {$amount} {$currency} (withdrawal {$withdrawalId})."
            );
            if ($invoiceId !== '' && $this->canInstantiateGateway()) {
                $gateway = $this->instantiateGateway($invoiceId);
                if (method_exists($gateway, 'addInvoiceNote')) {
                    $gateway->addInvoiceNote($note);
                }
            }
            $this->log('info', $note, ['invoice_id' => $invoiceId, 'withdrawal_id' => $withdrawalId]);

            return ['ok' => true];
        }

        throw new \RuntimeException('refund_native_command_unknown');
    }

    /**
     * Contract 2b Condition 4: verify native transaction matches snapshot (transaction_id, amount, currency).
     *
     * @param array<string, mixed> $nativeSnapshot
     * @param array<string, mixed> $mapping
     */
    private function nativeTransactionMatchesSnapshot(
        array $nativeSnapshot,
        array $mapping,
        VerifiedRefund $refund,
        string $paymentKey
    ): bool {
        $transaction = $nativeSnapshot['transaction'] ?? null;
        if (!is_object($transaction) && !is_array($transaction)) {
            return !empty($nativeSnapshot['unrecorded_paymos_payment']);
        }

        $txInvoiceId = self::readTxField($transaction, 'invoice_id');
        if ($txInvoiceId !== '' && $txInvoiceId !== $paymentKey) {
            return false;
        }

        $actualTxId = self::readTxField($transaction, 'transaction_id');
        if ($actualTxId === '') {
            return false;
        }

        $expected = [];
        foreach ([
            $mapping['transaction_id'] ?? '',
            $mapping['paymos_invoice_id'] ?? '',
            $refund->invoiceId(),
        ] as $candidate) {
            if (is_scalar($candidate) && trim((string) $candidate) !== '') {
                $expected[] = trim((string) $candidate);
            }
        }
        if (!in_array($actualTxId, array_values(array_unique($expected)), true)) {
            return false;
        }

        $txAmount = self::readTxField($transaction, 'amount');
        if ($txAmount !== '' && !AmountGuard::amountsEqual($txAmount, (string) ($mapping['amount'] ?? ''))) {
            return false;
        }

        $txCurrency = strtoupper(self::readTxField($transaction, 'currency'));
        if ($txCurrency !== '' && $txCurrency !== strtoupper(trim((string) ($mapping['currency'] ?? '')))) {
            return false;
        }

        return true;
    }

    private static function readTxField(object|array $tx, string $field): string
    {
        if (is_array($tx)) {
            return isset($tx[$field]) && is_scalar($tx[$field]) ? trim((string) $tx[$field]) : '';
        }

        return isset($tx->$field) && is_scalar($tx->$field) ? trim((string) $tx->$field) : '';
    }

    /**
     * @return array<string, mixed>
     */
    private function defaultLoadSnapshot(string $paymentKey, ?string $paymosInvoiceId = null, ?string $environment = null): array
    {
        $paidSnapshots = $this->snapshots->findPaidByPlatformRef($paymentKey);
        if ($paidSnapshots === []) {
            throw new \RuntimeException('refund_payment_mapping_missing');
        }

        $wantedInvoiceId = ($paymosInvoiceId !== null && trim($paymosInvoiceId) !== '') ? trim($paymosInvoiceId) : null;
        $wantedEnv = ($environment !== null && trim($environment) !== '') ? EnvironmentGuard::normalize($environment) : null;
        if ($wantedInvoiceId !== null || $wantedEnv !== null) {
            $mapping = null;
            foreach ($paidSnapshots as $candidate) {
                if ($wantedInvoiceId !== null && (string) ($candidate['paymos_invoice_id'] ?? '') !== $wantedInvoiceId) {
                    continue;
                }
                if ($wantedEnv !== null && EnvironmentGuard::normalize($candidate['environment'] ?? '') !== $wantedEnv) {
                    continue;
                }
                $mapping = $candidate;
                break;
            }
            if ($mapping === null) {
                throw new \RuntimeException('refund_payment_mapping_missing');
            }
        } else {
            $activeEnv = EnvironmentGuard::normalize($this->config->environment());
            $mapping = $paidSnapshots[0];
            if ($activeEnv !== '') {
                foreach ($paidSnapshots as $candidate) {
                    if (EnvironmentGuard::normalize($candidate['environment'] ?? '') === $activeEnv) {
                        $mapping = $candidate;
                        break;
                    }
                }
            }
        }

        $txId = trim((string) ($mapping['transaction_id'] ?? ''));
        $amount = self::normalizeMoney($mapping['amount'] ?? '');
        $currency = strtoupper(trim((string) ($mapping['currency'] ?? '')));

        $markers = $this->snapshots->readRefundMarkers($mapping);
        $transactionRefunded = false;
        foreach ($markers as $key => $marker) {
            if (str_starts_with((string) $key, 'paymos_refund_') && is_array($marker) && ($marker['mode'] ?? '') === RefundStates::FULL) {
                $transactionRefunded = true;
                break;
            }
        }

        return [
            'invoice' => [
                'id' => $paymentKey,
                'status' => 'paid',
                'amount' => $amount,
                'currency' => $currency,
            ],
            'mapping' => $mapping,
            'transaction' => [
                'invoice_id' => $paymentKey,
                'transaction_id' => $txId,
                'amount' => $amount,
                'currency' => $currency,
            ],
            'has_paymos_transaction' => $txId !== '',
            'unrecorded_paymos_payment' => false,
            'transaction_refunded' => $transactionRefunded,
        ];
    }

    private function canInstantiateGateway(): bool
    {
        return $this->gatewayFactory !== null || class_exists('PluginGateway');
    }

    private function instantiateGateway(string $ceInvoiceId): object
    {
        if ($this->gatewayFactory !== null) {
            return ($this->gatewayFactory)($ceInvoiceId);
        }
        if (class_exists('PluginGateway')) {
            return new \PluginGateway($ceInvoiceId, 'paymos');
        }

        throw new \RuntimeException('refund_native_api_unavailable');
    }

    private static function normalizeMoney(mixed $value): string
    {
        if (is_float($value)) {
            return is_finite($value) ? number_format($value, 2, '.', '') : '';
        }
        if (is_scalar($value)) {
            return trim((string) $value);
        }

        return '';
    }

    private static function isValidUuidV4(string $token): bool
    {
        return preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iD', $token) === 1;
    }

    /**
     * @param array<string, mixed> $context
     */
    private function log(string $level, string $message, array $context = []): void
    {
        ($this->logger)($level, $this->config->sanitizeMessage($message), $context);
    }

    private function now(): int
    {
        return (int) ($this->clock)();
    }
}
