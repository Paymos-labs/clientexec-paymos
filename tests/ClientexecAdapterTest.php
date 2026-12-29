<?php

/**
 * Paymos Payments for Clientexec — Native Adapter, Connect UI, Crash-Safe Checkout,
 * Async-Safe Refunds, Reconciler, RefundDiscovery (Contract 2b), and 6-Locale Test Suite.
 *
 * @package Paymos\Clientexec\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec\Tests;

use CE_Lib;
use ClientexecSettingsStub;
use ClientexecUserStub;
use Paymos\Clientexec\Internal\Config;
use Paymos\Clientexec\Internal\CredentialStore;
use Paymos\Clientexec\Internal\InMemoryDbDriver;
use Paymos\Clientexec\Internal\RefundAdapter;
use Paymos\Clientexec\Internal\RefundIntentStore;
use Paymos\Clientexec\Internal\SnapshotStore;
use Paymos\Clientexec\Internal\Translation;
use Paymos\Http\HttpResponse;
use Paymos\Http\MockTransport;
use Paymos\Plugin\InvoiceReplacementBlockedException;
use Paymos\Plugin\RefundCoordinator;
use Paymos\Plugin\RefundStates;
use PHPUnit\Framework\TestCase;
use PluginGateway;
use PluginPaymos;
use PluginPaymosCallback;

final class ClientexecAdapterTest extends TestCase
{
    private const NOW = 1700000000;
    private const ENC_KEY = 'ce-adapter-encryption-key-material-32bytes';
    private const LIVE_WHSEC = 'whsec_clientexec_live_secret_123';
    private const SANDBOX_WHSEC = 'whsec_clientexec_sandbox_secret_456';

    protected function setUp(): void
    {
        CE_Lib::resetLogs();
    }

    public function testGetVariablesHasZeroManualSecretFieldsAndExposesConnectAndMode(): void
    {
        $db = new InMemoryDbDriver();
        $plugin = new PluginPaymos(new ClientexecUserStub(true, 'en'), new ClientexecSettingsStub());
        $plugin->setDbDriver($db)->setKeyProvider(static fn (): string => self::ENC_KEY);

        $vars = $plugin->getVariables();

        self::assertArrayHasKey('Plugin Name', $vars);
        self::assertArrayHasKey('Signup Name', $vars);
        self::assertArrayHasKey('mode', $vars);
        self::assertArrayHasKey('One-Click Connect', $vars);
        self::assertArrayHasKey('Callback URL', $vars);

        self::assertSame('plugins/gateways/paymos/callback.php', $vars['Callback URL']['value']);
        self::assertSame('sandbox', $vars['mode']['value']);
        self::assertArrayHasKey('sandbox', $vars['mode']['options']);
        self::assertArrayHasKey('live', $vars['mode']['options']);

        // ZERO manual API Key / API Secret / Project ID / Webhook Secret / password fields
        foreach (['API Key', 'API Secret', 'Project ID', 'Webhook Secret', 'Previous Webhook Secret', 'State Storage Directory'] as $forbidden) {
            self::assertArrayNotHasKey($forbidden, $vars, "Manual secret field '{$forbidden}' MUST NOT exist");
        }
        foreach ($vars as $name => $field) {
            self::assertNotSame('password', $field['type'] ?? '', "Field '{$name}' must not be a manual password secret field");
        }
    }

    public function testAdminConnectAndRefundRoutesEnforceAdminAndCsrf(): void
    {
        $db = new InMemoryDbDriver();
        $transport = new MockTransport([
            self::jsonResponse(200, [
                'device_code' => 'dev_ce_admin_1',
                'user_code' => 'ADMN-1111',
                'verification_uri_complete' => 'https://app.paymos.io/connect/cms/verify?user_code=ADMN-1111',
                'expires_in' => 600,
                'interval' => 5,
            ]),
            self::jsonResponse(200, [
                'paymos_config' => [
                    'plugin' => 'clientexec',
                    'source_url' => 'https://ce.example.com',
                    'environments' => self::sampleCredentials(),
                ],
            ]),
        ]);

        $prevSession = $_SESSION ?? null;
        try {
            // Non-admin rejected with 403
            $_SESSION = ['sessionHash' => 'tok'];
            $nonAdmin = new PluginPaymos(new ClientexecUserStub(false, 'en'), new ClientexecSettingsStub());
            $nonAdmin->setDbDriver($db)->setTransport($transport)->setKeyProvider(static fn (): string => self::ENC_KEY);
            self::assertSame(403, $nonAdmin->connectStart(['source_url' => 'https://ce.example.com', 'csrf_token' => 'tok'])['status']);
            self::assertSame(403, $nonAdmin->refundPanel('1001')['status']);

            // Admin without valid CSRF rejected with 403 on mutating routes
            $admin = new PluginPaymos(new ClientexecUserStub(true, 'en'), new ClientexecSettingsStub());
            $admin
                ->setDbDriver($db)
                ->setTransport($transport)
                ->setKeyProvider(static fn (): string => self::ENC_KEY)
                ->setClock(static fn (): int => self::NOW);

            $_SESSION = ['sessionHash' => 'good'];
            self::assertSame(403, $admin->connectStart(['source_url' => 'https://ce.example.com', 'csrf_token' => 'wrong'])['status']);

            // Spoofed expected_csrf_token in request MUST NOT bypass session CSRF (R2)
            self::assertSame(403, $admin->connectStart([
                'source_url' => 'https://ce.example.com',
                'csrf_token' => 'attacker_spoof',
                'expected_csrf_token' => 'attacker_spoof',
            ])['status']);
            $_SESSION = [];
            self::assertSame(403, $admin->connectStart([
                'source_url' => 'https://ce.example.com',
                'csrf_token' => 'attacker_spoof',
                'expected_csrf_token' => 'attacker_spoof',
            ])['status']);

            // Admin with valid session CSRF connects, then disconnects cleanly
            $_SESSION = ['sessionHash' => 'csrf_ok'];
            $start = $admin->connectStart([
                'source_url' => 'https://ce.example.com',
                'csrf_token' => 'csrf_ok',
            ]);
            self::assertSame(200, $start['status']);
            self::assertSame('ADMN-1111', $start['body']['user_code']);

            $poll = $admin->connectPoll([
                'source_url' => 'https://ce.example.com',
                'csrf_token' => 'csrf_ok',
            ]);
            self::assertSame(200, $poll['status']);
            self::assertSame('connected', $poll['body']['status']);
            self::assertTrue($admin->getVariables()['One-Click Connect']['connected']);

            $disc = $admin->connectDisconnect(['csrf_token' => 'csrf_ok']);
            self::assertSame(200, $disc['status']);
            self::assertSame([], $admin->getCredentialStore()->loadCredentials());
        } finally {
            if ($prevSession === null) {
                unset($_SESSION);
            } else {
                $_SESSION = $prevSession;
            }
        }
    }

    public function testSinglepaymentCrashSafeCreatingReuseProductsAndInvoiceReplacement(): void
    {
        $db = new InMemoryDbDriver();
        $store = new CredentialStore($db, static fn (): string => self::ENC_KEY, static fn (): int => self::NOW);
        $store->saveCredentials(self::sampleCredentials());

        $transport = new MockTransport([
            // 1. Initial create fails transiently -> STATUS_CREATING remains saved for crash recovery
            self::jsonResponse(503, ['detail' => 'Temporary outage', 'code' => 'unavailable']),
            // 2. Crash recovery replays exact same payload (clientexec_1001_0 + products[])
            self::jsonResponse(201, [
                'invoice_id' => 'inv_ce_1001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'awaiting_client',
                'is_test' => false,
                'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_1001',
                'order' => ['external_id' => 'clientexec_1001_0', 'amount' => '79.50', 'currency' => 'USD'],
            ]),
            // 2b. Post-recovery keepsExistingInvoice() GET -> still open
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_1001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'awaiting_client',
                'is_test' => false,
            ]),
            // 3. Explicit reuse check GET -> still open, reused without creating a second invoice
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_1001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'awaiting_client',
                'is_test' => false,
            ]),
            // 4. Amount changed to 99.00 -> InvoiceReplacement::close() calls POST /cancel
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_1001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'cancelled',
                'is_test' => false,
            ]),
            // 5. Replacement invoice minted with renewal_attempt = 1 (clientexec_1001_1)
            self::jsonResponse(201, [
                'invoice_id' => 'inv_ce_1001_v2',
                'project_id' => 'prj_live_ce_1',
                'status' => 'awaiting_client',
                'is_test' => false,
                'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_1001_v2',
                'order' => ['external_id' => 'clientexec_1001_1', 'amount' => '99.00', 'currency' => 'USD'],
            ]),
            // 6. Replacement blocked when old invoice is already paid on Paymos
            self::jsonResponse(409, ['detail' => 'Already paid', 'code' => 'invoice_not_cancellable']),
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_1001_v2',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
            ]),
        ]);

        $settings = new ClientexecSettingsStub(['plugin_paymos_mode' => 'live']);
        $plugin = new PluginPaymos(new ClientexecUserStub(true, 'en'), $settings);
        $plugin
            ->setDbDriver($db)
            ->setTransport($transport)
            ->setKeyProvider(static fn (): string => self::ENC_KEY)
            ->setClock(static fn (): int => self::NOW);

        $params = [
            'invoiceNumber' => '1001',
            'invoiceTotal' => '79.50',
            'userCurrency' => 'USD',
            'userID' => 42,
            'products' => [
                ['title' => 'Cloud VPS Pro', 'description' => 'Monthly plan', 'quantity' => 1, 'unit_amount' => '79.50'],
            ],
        ];

        // 1. Simulated outage leaves STATUS_CREATING intent in SnapshotStore
        try {
            $plugin->singlepayment($params);
            self::fail('Expected ApiException on 503 outage');
        } catch (\Paymos\Exception\ApiException $e) {
            self::assertSame(503, $e->statusCode());
        }
        $pending = $plugin->getSnapshotStore()->findByExternalOrderId('clientexec_1001_0');
        self::assertNotNull($pending);
        self::assertSame(SnapshotStore::STATUS_CREATING, $pending['status']);

        // 2. Retry recovers STATUS_CREATING with identical external_order_id and products[]
        $html = $plugin->singlepayment($params);
        self::assertSame('https://checkout.paymos.io/invoice/inv_ce_1001', $plugin->getLastCheckoutUrl());
        self::assertStringContainsString('https://checkout.paymos.io/invoice/inv_ce_1001', $html);

        $requests = $transport->requests();
        $sent1 = json_decode($requests[0]['body'], true);
        $sent2 = json_decode($requests[1]['body'], true);
        self::assertSame($sent1, $sent2, 'Crash recovery MUST replay byte-identical payload');
        self::assertSame('clientexec_1001_0', $sent2['external_order_id']);
        self::assertSame('ce-user-42', $sent2['client_id']);
        self::assertSame('Cloud VPS Pro', $sent2['products'][0]['title']);

        // 3. Reuses open invoice on identical amount/currency
        $plugin->singlepayment($params);
        self::assertTrue($plugin->getLastInvoice()['reused'] ?? false);
        self::assertSame('inv_ce_1001', $plugin->getLastInvoice()['invoice_id'] ?? null);

        // 4. Amount changes -> closes old invoice via InvoiceReplacement and creates attempt _1
        $params['invoiceTotal'] = '99.00';
        $params['products'] = [['title' => 'Cloud VPS Pro + Backup', 'quantity' => 1, 'unit_amount' => '99.00']];
        $plugin->singlepayment($params);
        self::assertFalse($plugin->getLastInvoice()['reused'] ?? true);
        self::assertSame('inv_ce_1001_v2', $plugin->getLastInvoice()['invoice_id'] ?? null);
        self::assertSame('clientexec_1001_1', $plugin->getLastInvoice()['external_order_id'] ?? null);

        // 5. Attempting to replace an already-paid invoice blocks fail-closed
        $params['invoiceTotal'] = '120.00';
        try {
            $plugin->singlepayment($params);
            self::fail('Expected InvoiceReplacementBlockedException when previous invoice is paid');
        } catch (InvoiceReplacementBlockedException $e) {
            self::assertSame('inv_ce_1001_v2', $e->result()->invoiceId());
        }
    }

    public function testAsyncSafeCreditFullAndOverpaymentRefundsViaWebhookAndPanel(): void
    {
        $db = new InMemoryDbDriver();
        $store = new CredentialStore($db, static fn (): string => self::ENC_KEY, static fn (): int => self::NOW);
        $store->saveCredentials(self::sampleCredentials());

        $snapshots = new SnapshotStore($db, static fn (): int => self::NOW);
        $snapshots->save([
            'external_order_id' => 'clientexec_3001_0',
            'paymos_invoice_id' => 'inv_ce_3001',
            'platform_ref' => '3001',
            'amount' => '50.00',
            'currency' => 'USD',
            'environment' => 'live',
            'project_id' => 'prj_live_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_3001',
            'transaction_id' => '0xorig_tx_3001',
            'status' => 'paid_over',
        ]);

        /** @var array<string, PluginGateway> $gateways */
        $gateways = [];
        $gwFactory = static function (string $id) use (&$gateways): PluginGateway {
            if (!isset($gateways[$id])) {
                $gateways[$id] = new PluginGateway($id, 'paymos');
            }
            return $gateways[$id];
        };

        $invoicePayload = [
            'invoice_id' => 'inv_ce_3001',
            'project_id' => 'prj_live_ce_1',
            'status' => 'paid_over',
            'is_test' => false,
            'order' => ['external_id' => 'clientexec_3001_0', 'amount' => '50.00', 'currency' => 'USD'],
            'refund_summary' => [
                'can_refund_full' => true,
                'can_refund_overpayment' => true,
                'full_refund_amount' => '50.00',
                'overpayment_refund_amount' => '5.00',
            ],
        ];

        $capturedOverExtId = '';
        $capturedFullExtId = '';
        $step = 0;

        $transport = new class($invoicePayload, $capturedOverExtId, $capturedFullExtId, $step) implements \Paymos\Http\TransportInterface {
            /** @var array<string, mixed> */
            private array $invoice;
            private string $overExtId;
            private string $fullExtId;
            public int $step;
            public bool $fullCompleted = false;

            /** @param array<string, mixed> $invoice */
            public function __construct(array $invoice, string &$overExtId, string &$fullExtId, int &$step)
            {
                $this->invoice = $invoice;
                $this->overExtId = '';
                $this->fullExtId = '';
                $this->step = 0;
            }

            public function request($method, $url, array $headers, $body, $timeoutSeconds)
            {
                $this->step++;
                if ($method === 'GET' && str_ends_with($url, '/v1/invoices/inv_ce_3001')) {
                    return new HttpResponse(200, (string) json_encode($this->invoice), ['Content-Type' => 'application/json']);
                }
                if ($method === 'POST' && str_ends_with($url, '/v1/refunds')) {
                    $req = json_decode((string) $body, true);
                    if (($req['mode'] ?? '') === 'overpayment') {
                        $this->overExtId = (string) $req['external_order_id'];
                        return new HttpResponse(201, (string) json_encode([
                            'withdrawal_id' => 'wdr_over_3001',
                            'invoice_id' => 'inv_ce_3001',
                            'project_id' => 'prj_live_ce_1',
                            'mode' => 'overpayment',
                            'external_order_id' => $this->overExtId,
                            'status' => 'completed',
                            'amount' => '5.00',
                            'currency' => 'USDT',
                            'network' => 'TRC20',
                            'first_sender' => 'TSender3001',
                            'is_test' => false,
                        ]), ['Content-Type' => 'application/json']);
                    }
                    $this->fullExtId = (string) $req['external_order_id'];
                    return new HttpResponse(201, (string) json_encode([
                        'withdrawal_id' => 'wdr_full_3001',
                        'invoice_id' => 'inv_ce_3001',
                        'project_id' => 'prj_live_ce_1',
                        'mode' => 'full',
                        'external_order_id' => $this->fullExtId,
                        'status' => 'signed',
                        'amount' => '50.00',
                        'currency' => 'USDT',
                        'network' => 'TRC20',
                        'first_sender' => 'TSender3001',
                        'is_test' => false,
                    ]), ['Content-Type' => 'application/json']);
                }
                if ($method === 'GET' && str_ends_with($url, '/v1/refunds/wdr_over_3001')) {
                    return new HttpResponse(200, (string) json_encode([
                        'withdrawal_id' => 'wdr_over_3001',
                        'invoice_id' => 'inv_ce_3001',
                        'project_id' => 'prj_live_ce_1',
                        'mode' => 'overpayment',
                        'external_order_id' => $this->overExtId,
                        'status' => 'completed',
                        'amount' => '5.00',
                        'currency' => 'USDT',
                        'network' => 'TRC20',
                        'first_sender' => 'TSender3001',
                        'is_test' => false,
                    ]), ['Content-Type' => 'application/json']);
                }
                if ($method === 'GET' && str_ends_with($url, '/v1/refunds/wdr_full_3001')) {
                    return new HttpResponse(200, (string) json_encode([
                        'withdrawal_id' => 'wdr_full_3001',
                        'invoice_id' => 'inv_ce_3001',
                        'project_id' => 'prj_live_ce_1',
                        'mode' => 'full',
                        'external_order_id' => $this->fullExtId,
                        'status' => $this->fullCompleted ? 'completed' : 'signed',
                        'amount' => '50.00',
                        'currency' => 'USDT',
                        'network' => 'TRC20',
                        'first_sender' => 'TSender3001',
                        'is_test' => false,
                    ]), ['Content-Type' => 'application/json']);
                }

                return new HttpResponse(404, '{"error":"not_found"}', ['Content-Type' => 'application/json']);
            }
        };

        $settings = new ClientexecSettingsStub(['plugin_paymos_mode' => 'live']);
        $plugin = new PluginPaymos(new ClientexecUserStub(true, 'en'), $settings);
        $plugin
            ->setDbDriver($db)
            ->setTransport($transport)
            ->setKeyProvider(static fn (): string => self::ENC_KEY)
            ->setClock(static fn (): int => self::NOW)
            ->setGatewayFactory($gwFactory);

        // 1. Unmanaged fields rejected BEFORE any API call
        try {
            $plugin->credit([
                'invoiceNumber' => '3001',
                'refundMode' => 'full',
                'address' => 'TAttackerAddress',
            ]);
            self::fail('Expected unmanaged address field to be rejected');
        } catch (\RuntimeException $e) {
            self::assertSame('refund_managed_input_only', $e->getMessage());
            self::assertSame(0, $transport->step);
        }

        // 2. Partial refund rejected for full mode
        try {
            $plugin->credit([
                'invoiceNumber' => '3001',
                'refundMode' => 'full',
                'amount' => '10.00',
            ]);
            self::fail('Expected partial refund amount to be rejected');
        } catch (\RuntimeException $e) {
            self::assertSame('refund_partial_or_changed_payment', $e->getMessage());
        }

        // 3. Overpayment refund completes: adds note ONLY, does NOT call PaymentRefunded()
        $overRes = $plugin->credit([
            'invoiceNumber' => '3001',
            'refundMode' => 'overpayment',
        ]);
        self::assertSame('completed', $overRes['STATUS']);
        self::assertSame('wdr_over_3001', $overRes['TRANSACTIONID']);
        self::assertCount(0, $gateways['3001']->refundedPayments);
        self::assertCount(1, $gateways['3001']->notes);

        // 4. Full refund starts in processing: credit() MUST NOT return settled array or call PaymentRefunded()
        try {
            $plugin->credit([
                'invoiceNumber' => '3001',
                'refundMode' => 'full',
            ]);
            self::fail('Pending full refund MUST throw in-progress exception and never prematurely debit Clientexec');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('in progress', strtolower($e->getMessage()));
        }
        self::assertCount(0, $gateways['3001']->refundedPayments, 'Zero premature PaymentRefunded while processing');

        // 5. Read-only refundPanel uses RefundCopy and shows the in-progress intent
        $panel = $plugin->refundPanel('3001', ['locale' => 'ru']);
        self::assertSame(200, $panel['status']);
        self::assertCount(2, $panel['body']['intents']);
        self::assertArrayHasKey('full_action', $panel['body']['refund_copy']);
        self::assertSame('Возвраты Paymos', $panel['body']['labels']['refund_panel_title']);

        // 6. Signed withdrawal.completed webhook triggers RefundCoordinator fresh GET -> PaymentRefunded ONCE
        $transport->fullCompleted = true;
        $callback = new PluginPaymosCallback(null, $settings);
        $callback
            ->setDbDriver($db)
            ->setTransport($transport)
            ->setKeyProvider(static fn (): string => self::ENC_KEY)
            ->setClock(static fn (): int => self::NOW)
            ->setGatewayFactory($gwFactory);

        $wdrBody = (string) json_encode([
            'event_id' => 'evt_wdr_done_3001',
            'event_type' => 'withdrawal.completed',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'type' => 'refund',
                'withdrawal_id' => 'wdr_full_3001',
                'invoice_id' => 'inv_ce_3001',
                'project_id' => 'prj_live_ce_1',
                'mode' => 'full',
                'status' => 'completed',
                'is_test' => false,
            ],
        ]);
        $cbResp = $callback->processCallback(
            'POST',
            ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $wdrBody)],
            $wdrBody
        );
        self::assertSame(200, $cbResp['status']);
        self::assertCount(1, $gateways['3001']->refundedPayments);
        self::assertTrue(\Paymos\Plugin\AmountGuard::amountsEqual('50.00', $gateways['3001']->refundedPayments[0]['amount']));
        self::assertSame('wdr_full_3001', $gateways['3001']->refundedPayments[0]['transaction_id']);

        // 7. Re-running refundCheck is idempotent: still exactly 1 PaymentRefunded
        $intents = $plugin->getRefundIntentStore()->forPayment('3001');
        $fullIntentId = '';
        foreach ($intents as $it) {
            if ($it->mode() === RefundStates::FULL) {
                $fullIntentId = $it->operationId();
            }
        }
        $prevSession = $_SESSION ?? null;
        try {
            $_SESSION = ['sessionHash' => 'tok'];
            $checkResp = $plugin->refundCheck([
                'operation_id' => $fullIntentId,
                'csrf_token' => 'tok',
            ]);
            self::assertSame(200, $checkResp['status']);
            self::assertCount(1, $gateways['3001']->refundedPayments);

            // 7b. Direct admin refundSubmit() with mode='full' MUST NOT collide with gateway mode='live' (R3)
            $snapshots->save([
                'external_order_id' => 'clientexec_3002_0',
                'paymos_invoice_id' => 'inv_ce_3002',
                'platform_ref' => '3002',
                'amount' => '25.00',
                'currency' => 'USD',
                'environment' => 'live',
                'project_id' => 'prj_live_ce_1',
                'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_3002',
                'status' => 'paid',
                'transaction_id' => 'tx_ce_3002',
            ]);
            $submitTransport = new class () implements \Paymos\Http\TransportInterface {
                private string $extId = '';

                public function request($method, $url, array $headers, $body, $timeoutSeconds)
                {
                    if ($method === 'GET' && str_ends_with($url, '/v1/invoices/inv_ce_3002')) {
                        return new HttpResponse(200, (string) json_encode([
                            'invoice_id' => 'inv_ce_3002',
                            'project_id' => 'prj_live_ce_1',
                            'status' => 'paid',
                            'is_test' => false,
                            'order' => ['external_id' => 'clientexec_3002_0', 'amount' => '25.00', 'currency' => 'USD'],
                            'refund_summary' => [
                                'can_refund_full' => true,
                                'can_refund_overpayment' => false,
                                'full_refund_amount' => '25.00',
                            ],
                        ]), ['Content-Type' => 'application/json']);
                    }
                    if ($method === 'POST' && str_ends_with($url, '/v1/refunds')) {
                        $req = json_decode((string) $body, true);
                        $this->extId = (string) ($req['external_order_id'] ?? '');
                        return new HttpResponse(201, (string) json_encode([
                            'withdrawal_id' => 'wdr_submit_3002',
                            'invoice_id' => 'inv_ce_3002',
                            'project_id' => 'prj_live_ce_1',
                            'mode' => 'full',
                            'external_order_id' => $this->extId,
                            'status' => 'signed',
                            'amount' => '25.00',
                            'currency' => 'USDT',
                            'network' => 'TRC20',
                            'first_sender' => 'TSender3002',
                            'is_test' => false,
                        ]), ['Content-Type' => 'application/json']);
                    }
                    if ($method === 'GET' && str_ends_with($url, '/v1/refunds/wdr_submit_3002')) {
                        return new HttpResponse(200, (string) json_encode([
                            'withdrawal_id' => 'wdr_submit_3002',
                            'invoice_id' => 'inv_ce_3002',
                            'project_id' => 'prj_live_ce_1',
                            'mode' => 'full',
                            'external_order_id' => $this->extId,
                            'status' => 'signed',
                            'amount' => '25.00',
                            'currency' => 'USDT',
                            'network' => 'TRC20',
                            'first_sender' => 'TSender3002',
                            'is_test' => false,
                        ]), ['Content-Type' => 'application/json']);
                    }

                    return new HttpResponse(404, '{"error":"not_found"}', ['Content-Type' => 'application/json']);
                }
            };
            $plugin->setTransport($submitTransport);
            $submitResp = $plugin->refundSubmit([
                'invoice_id' => '3002',
                'mode' => RefundStates::FULL,
                'request_token' => RefundIntentStore::uuid(),
                'csrf_token' => 'tok',
            ]);
            self::assertSame(200, $submitResp['status'], 'refundSubmit must succeed with mode=full on live gateway (R3)');
            self::assertSame('wdr_submit_3002', $submitResp['body']['withdrawal_id']);
        } finally {
            if ($prevSession === null) {
                unset($_SESSION);
            } else {
                $_SESSION = $prevSession;
            }
        }

        // 8. credit() inside an active transaction refuses without calling Paymos
        $db->beginTransaction();
        try {
            $plugin->credit(['invoiceNumber' => '3001', 'refundMode' => 'full']);
            self::fail('Expected credit() inside transaction to refuse');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('Nothing was sent to Paymos', $e->getMessage());
        } finally {
            $db->rollBack();
        }
    }

    public function testReconcilerThrottleAndContract2bExternalRefundFourIsolationConditions(): void
    {
        $db = new InMemoryDbDriver();
        $now = self::NOW;
        $clock = static function () use (&$now): int {
            return $now;
        };

        $store = new CredentialStore($db, static fn (): string => self::ENC_KEY, $clock);
        $store->saveCredentials(self::sampleCredentials());

        $snapshots = new SnapshotStore($db, $clock);
        // Unpaid live invoice for Reconciler sweep
        $snapshots->save([
            'external_order_id' => 'clientexec_4001_0',
            'paymos_invoice_id' => 'inv_ce_4001',
            'platform_ref' => '4001',
            'amount' => '60.00',
            'currency' => 'USD',
            'environment' => 'live',
            'project_id' => 'prj_live_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_4001',
            'status' => 'confirming',
            'created_at' => $now - 120,
        ]);

        /** @var array<string, PluginGateway> $gateways */
        $gateways = [];
        $gwFactory = static function (string $id) use (&$gateways): PluginGateway {
            if (!isset($gateways[$id])) {
                $gateways[$id] = new PluginGateway($id, 'paymos');
            }
            return $gateways[$id];
        };

        $transport = new MockTransport([
            // Reconciler GET /v1/invoices/inv_ce_4001 -> paid
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_4001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_4001_0', 'amount' => '60.00', 'currency' => 'USD'],
                'payment' => ['transfers' => [['status' => 'confirmed', 'tx_hash' => '0xrec4001']]],
            ]),
            // RefundDiscovery sandbox empty
            self::jsonResponse(200, ['items' => [], 'next_cursor' => null]),
            // RefundDiscovery live empty
            self::jsonResponse(200, ['items' => [], 'next_cursor' => null]),
            // Second run (throttled for invoices, runs discovery)
            self::jsonResponse(200, ['items' => [], 'next_cursor' => null]),
            self::jsonResponse(200, ['items' => [], 'next_cursor' => null]),
        ]);

        $settings = new ClientexecSettingsStub(['plugin_paymos_mode' => 'live']);
        $plugin = new PluginPaymos(new ClientexecUserStub(true, 'en'), $settings);
        $plugin
            ->setDbDriver($db)
            ->setTransport($transport)
            ->setKeyProvider(static fn (): string => self::ENC_KEY)
            ->setClock($clock)
            ->setGatewayFactory($gwFactory);

        $res1 = $plugin->runScheduledReconciliation(false);
        self::assertSame(1, $res1['invoices']);
        self::assertCount(1, $gateways['4001']->acceptedPayments);
        self::assertSame('0xrec4001', $gateways['4001']->acceptedPayments[0]['transaction_id']);

        // Immediate second run is throttled (< 600s - 30s)
        $now += 100;
        $res2 = $plugin->runScheduledReconciliation(false);
        self::assertSame(0, $res2['invoices']);

        // --- Contract 2b: 4 Mandatory External Full Refund Cross-Environment Isolation Conditions ---
        $configLive = Config::forWebhook(['mode' => 'live'], self::sampleCredentials());

        // Seed invoice 5001 paid in SANDBOX (Condition 1 fail: active mode is LIVE)
        $snapshots->save([
            'external_order_id' => 'clientexec_5001_0',
            'paymos_invoice_id' => 'inv_ext_sbx_5001',
            'platform_ref' => '5001',
            'amount' => '25.00',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_test_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ext_sbx_5001',
            'transaction_id' => '0xsbx5001',
            'status' => 'paid',
        ]);
        $c1Transport = new MockTransport([
            self::jsonResponse(200, [
                'withdrawal_id' => 'wdr_ext_c1',
                'invoice_id' => 'inv_ext_sbx_5001',
                'project_id' => 'prj_test_ce_1',
                'mode' => 'full',
                'external_order_id' => 'dash_ref_c1',
                'status' => 'completed',
                'amount' => '25.00',
                'currency' => 'USDT',
                'network' => 'TRC20',
                'first_sender' => 'TSender5001',
                'is_test' => true,
            ]),
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ext_sbx_5001',
                'project_id' => 'prj_test_ce_1',
                'status' => 'paid',
                'is_test' => true,
                'order' => ['external_id' => 'clientexec_5001_0', 'amount' => '25.00', 'currency' => 'USD'],
            ]),
        ]);
        $adapterC1 = new RefundAdapter(
            $configLive,
            $store,
            $snapshots,
            new RefundIntentStore($db, $store, $clock),
            static fn (string $env, Config $cfg): \Paymos\Client => new \Paymos\Client($cfg->clientConfig($env), $c1Transport, $clock),
            null,
            static function (): void {},
            $clock,
            null,
            $gwFactory
        );
        self::assertTrue($adapterC1->observeExternal([
            'withdrawal_id' => 'wdr_ext_c1',
            'invoice_id' => 'inv_ext_sbx_5001',
            'project_id' => 'prj_test_ce_1',
            'mode' => 'full',
            'external_order_id' => 'dash_ref_c1',
            'is_test' => true,
        ], 'sandbox'));
        self::assertFalse(isset($gateways['5001']), 'Condition 1: sandbox external refund MUST NOT project when active mode is live');

        // Condition 3 fail: invoice 5002 has BOTH a live paid snapshot AND a sandbox paid snapshot
        $snapshots->save([
            'external_order_id' => 'clientexec_5002_0',
            'paymos_invoice_id' => 'inv_ext_live_5002',
            'platform_ref' => '5002',
            'amount' => '30.00',
            'currency' => 'USD',
            'environment' => 'live',
            'project_id' => 'prj_live_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ext_live_5002',
            'transaction_id' => '0xlive5002',
            'status' => 'paid',
        ]);
        $snapshots->save([
            'external_order_id' => 'clientexec_5002_1',
            'paymos_invoice_id' => 'inv_ext_sbx_5002',
            'platform_ref' => '5002',
            'amount' => '30.00',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_test_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ext_sbx_5002',
            'transaction_id' => '0xsbx5002',
            'status' => 'paid',
        ]);
        $c3Transport = new MockTransport([
            self::jsonResponse(200, [
                'withdrawal_id' => 'wdr_ext_c3',
                'invoice_id' => 'inv_ext_live_5002',
                'project_id' => 'prj_live_ce_1',
                'mode' => 'full',
                'external_order_id' => 'dash_ref_c3',
                'status' => 'completed',
                'amount' => '30.00',
                'currency' => 'USDT',
                'network' => 'TRC20',
                'first_sender' => 'TSender5002',
                'is_test' => false,
            ]),
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ext_live_5002',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_5002_0', 'amount' => '30.00', 'currency' => 'USD'],
            ]),
        ]);
        $adapterC3 = new RefundAdapter(
            $configLive,
            $store,
            $snapshots,
            new RefundIntentStore($db, $store, $clock),
            static fn (string $env, Config $cfg): \Paymos\Client => new \Paymos\Client($cfg->clientConfig($env), $c3Transport, $clock),
            null,
            static function (): void {},
            $clock,
            null,
            $gwFactory
        );
        self::assertTrue($adapterC3->observeExternal([
            'withdrawal_id' => 'wdr_ext_c3',
            'invoice_id' => 'inv_ext_live_5002',
            'project_id' => 'prj_live_ce_1',
            'mode' => 'full',
            'external_order_id' => 'dash_ref_c3',
            'is_test' => false,
        ], 'live'));
        self::assertFalse(isset($gateways['5002']), 'Condition 3: opposite-env paid snapshot MUST block external full refund projection');

        // Condition 4 fail: native transaction mismatch (different transaction_id)
        $snapshots->save([
            'external_order_id' => 'clientexec_5003_0',
            'paymos_invoice_id' => 'inv_ext_live_5003',
            'platform_ref' => '5003',
            'amount' => '45.00',
            'currency' => 'USD',
            'environment' => 'live',
            'project_id' => 'prj_live_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ext_live_5003',
            'transaction_id' => '0xlive5003',
            'status' => 'paid',
        ]);
        $c4Transport = new MockTransport([
            self::jsonResponse(200, [
                'withdrawal_id' => 'wdr_ext_c4',
                'invoice_id' => 'inv_ext_live_5003',
                'project_id' => 'prj_live_ce_1',
                'mode' => 'full',
                'external_order_id' => 'dash_ref_c4',
                'status' => 'completed',
                'amount' => '45.00',
                'currency' => 'USDT',
                'network' => 'TRC20',
                'first_sender' => 'TSender5003',
                'is_test' => false,
            ]),
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ext_live_5003',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_5003_0', 'amount' => '45.00', 'currency' => 'USD'],
            ]),
        ]);
        $c4Refunds = 0;
        $adapterC4 = new RefundAdapter(
            $configLive,
            $store,
            $snapshots,
            new RefundIntentStore($db, $store, $clock),
            static fn (string $env, Config $cfg): \Paymos\Client => new \Paymos\Client($cfg->clientConfig($env), $c4Transport, $clock),
            static function (string $cmd, array $input) use ($snapshots, &$c4Refunds): array {
                if ($cmd === 'snapshot') {
                    return [
                        'invoice' => ['id' => '5003', 'status' => 'paid', 'amount' => '45.00', 'currency' => 'USD'],
                        'mapping' => $snapshots->findByExternalOrderId('clientexec_5003_0'),
                        'transaction' => ['invoice_id' => '5003', 'transaction_id' => '0xDIFFERENT_TX', 'amount' => '45.00', 'currency' => 'USD'],
                        'transaction_refunded' => false,
                    ];
                }
                if ($cmd === 'refundLocally') {
                    $c4Refunds++;
                }
                return ['ok' => true];
            },
            static function (): void {},
            $clock
        );
        self::assertTrue($adapterC4->observeExternal([
            'withdrawal_id' => 'wdr_ext_c4',
            'invoice_id' => 'inv_ext_live_5003',
            'project_id' => 'prj_live_ce_1',
            'mode' => 'full',
            'external_order_id' => 'dash_ref_c4',
            'is_test' => false,
        ], 'live'));
        self::assertSame(0, $c4Refunds, 'Condition 4: mismatched native transaction MUST block projection');

        // All 4 conditions pass via RefundDiscovery::page() -> projects PaymentRefunded ONCE
        $discoveryTransport = new MockTransport([
            self::jsonResponse(200, [
                'items' => [[
                    'withdrawal_id' => 'wdr_ext_ok_5003',
                    'invoice_id' => 'inv_ext_live_5003',
                    'project_id' => 'prj_live_ce_1',
                    'mode' => 'full',
                    'external_order_id' => 'dash_ref_ok_5003',
                    'is_test' => false,
                ]],
                'next_cursor' => null,
            ]),
            self::jsonResponse(200, [
                'withdrawal_id' => 'wdr_ext_ok_5003',
                'invoice_id' => 'inv_ext_live_5003',
                'project_id' => 'prj_live_ce_1',
                'mode' => 'full',
                'external_order_id' => 'dash_ref_ok_5003',
                'status' => 'completed',
                'amount' => '45.00',
                'currency' => 'USDT',
                'network' => 'TRC20',
                'first_sender' => 'TSender5003',
                'is_test' => false,
            ]),
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ext_live_5003',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_5003_0', 'amount' => '45.00', 'currency' => 'USD'],
            ]),
        ]);
        $adapterOk = new RefundAdapter(
            $configLive,
            $store,
            $snapshots,
            new RefundIntentStore($db, $store, $clock),
            static fn (string $env, Config $cfg): \Paymos\Client => new \Paymos\Client($cfg->clientConfig($env), $discoveryTransport, $clock),
            null,
            static function (): void {},
            $clock,
            null,
            $gwFactory
        );
        self::assertSame(1, $adapterOk->discoverExternal('live'));
        self::assertCount(1, $gateways['5003']->refundedPayments);
        self::assertSame('wdr_ext_ok_5003', $gateways['5003']->refundedPayments[0]['transaction_id']);

        // RefundIntentStore::defer() respects MAX_READ_RETRIES and escalates >24h
        $refundStore = new RefundIntentStore($db, $store, $clock);
        $opId = RefundIntentStore::uuid();
        $refundStore->withPaymentLock('6001', function () use ($refundStore, $opId, $now): void {
            $intent = new \Paymos\Plugin\RefundIntent([
                'operation_id' => $opId,
                'request_token' => RefundIntentStore::uuid(),
                'installation_id' => $refundStore->installationId(),
                'platform' => 'clientexec',
                'native_payment_key' => '6001',
                'invoice_id' => 'inv_6001',
                'project_id' => 'prj_live_ce_1',
                'environment' => 'live',
                'mode' => RefundStates::OVERPAYMENT,
                'full_draft' => null,
            ]);
            $refundStore->createIntent($intent);
            $refundStore->recordReadCandidate($opId, 'wdr_cand_6001', RefundCoordinator::MAX_READ_RETRIES - 1);
            $refundStore->recordState($opId, RefundStates::REVIEW, RefundStates::PROJECTION_NONE, 'refund_read_unavailable');
            $refundStore->defer($opId, $now + 10);
            self::assertSame(RefundStates::PROJECTION_NONE, $refundStore->getIntent($opId)->projectionState());

            // >24h escalates to NATIVE_REVIEW / refund_unresolved_over_24h
            $refundStore->defer($opId, $now + 90000);
            $escalated = $refundStore->getIntent($opId);
            self::assertSame(RefundStates::NATIVE_REVIEW, $escalated->projectionState());
            self::assertSame('refund_unresolved_over_24h', $escalated->toArray()['review_reason']);
        });
    }

    public function testSixLocalesCatalogsAndLocalizedReadmesParity(): void
    {
        self::assertSame(['en', 'ru', 'de', 'es', 'tr', 'zh-Hans'], Translation::supportedLocales());
        self::assertSame('zh-Hans', Translation::resolveLocale('zh-CN'));
        self::assertSame('en', Translation::resolveLocale('zh-TW'));
        self::assertSame('ru', Translation::resolveLocale('russian'));
        self::assertSame('de', Translation::resolveLocale('deutsch'));
        self::assertSame('es', Translation::resolveLocale('espanol'));
        self::assertSame('tr', Translation::resolveLocale('turkish'));

        $en = Translation::catalog('en');
        self::assertGreaterThan(25, count($en));
        foreach (['ru', 'de', 'es', 'tr', 'zh-Hans'] as $locale) {
            $loc = Translation::catalog($locale);
            self::assertSame(array_keys($en), array_keys($loc), "Locale {$locale} keys must match en.php");
            $identical = 0;
            foreach ($en as $k => $v) {
                self::assertNotSame('', trim($loc[$k]), "Locale {$locale}:{$k} must not be blank");
                if ($loc[$k] === $v) {
                    $identical++;
                }
            }
            self::assertLessThan(count($en), $identical, "Locale {$locale} must not be copied verbatim from English");
        }

        $root = dirname(__DIR__);
        $enReadme = (string) file_get_contents($root . '/README.md');
        self::assertGreaterThan(500, strlen($enReadme));
        foreach (['README.ru.md', 'README.tr.md', 'README.zh-CN.md', 'README.de.md', 'README.es.md'] as $file) {
            $path = $root . '/' . $file;
            self::assertTrue(is_file($path), 'Missing localized README: ' . $file);
            $content = (string) file_get_contents($path);
            self::assertGreaterThan(500, strlen($content), $file . ' must be > 500 bytes');
            self::assertNotSame(trim($enReadme), trim($content), $file . ' must be translated');
            self::assertStringContainsString('(' . $file . ')', $enReadme, 'README.md must link to ' . $file);
            self::assertStringContainsString('(README.md)', $content, $file . ' must link back to README.md');
        }
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function sampleCredentials(): array
    {
        return [
            'sandbox' => [
                'base_url' => 'https://api.paymos.io',
                'api_key' => 'pk_test_ce_key_1',
                'api_secret' => 'sk_test_ce_secret_1',
                'project_id' => 'prj_test_ce_1',
                'webhook_secret' => self::SANDBOX_WHSEC,
                'capabilities' => ['invoice_refunds_v1'],
                'refund_contract_version' => 1,
                'refunds_enabled' => true,
            ],
            'live' => [
                'base_url' => 'https://api.paymos.io',
                'api_key' => 'pk_live_ce_key_1',
                'api_secret' => 'sk_live_ce_secret_1',
                'project_id' => 'prj_live_ce_1',
                'webhook_secret' => self::LIVE_WHSEC,
                'capabilities' => ['invoice_refunds_v1'],
                'refund_contract_version' => 1,
                'refunds_enabled' => true,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function jsonResponse(int $status, array $payload): HttpResponse
    {
        return new HttpResponse($status, (string) json_encode($payload, JSON_UNESCAPED_SLASHES), ['Content-Type' => 'application/json']);
    }

    private static function sign(string $secret, int $timestamp, string $rawBody): string
    {
        return 't=' . $timestamp . ',v1=' . hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);
    }
}
