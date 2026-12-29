<?php

/**
 * Paymos Payments for Clientexec — SDK-Only Guard, AES-GCM Credential Store,
 * ConnectHandler, EventStore, and Webhook Security Matrix Test Suite.
 *
 * @package Paymos\Clientexec\Tests
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec\Tests;

use CE_Lib;
use ClientexecSettingsStub;
use Paymos\Clientexec\Internal\Config;
use Paymos\Clientexec\Internal\ConnectHandler;
use Paymos\Clientexec\Internal\CredentialStore;
use Paymos\Clientexec\Internal\InMemoryDbDriver;
use Paymos\Clientexec\Internal\PdoDbDriver;
use Paymos\Clientexec\Internal\PdoEventStore;
use Paymos\Clientexec\Internal\SnapshotStore;
use Paymos\Http\HttpResponse;
use Paymos\Http\MockTransport;
use PHPUnit\Framework\TestCase;
use PluginGateway;
use PluginPaymosCallback;

final class SecurityAndWebhookTest extends TestCase
{
    private const NOW = 1700000000;
    private const ENC_KEY = 'ce-test-encryption-key-material-32bytes!!';
    private const LIVE_WHSEC = 'whsec_clientexec_live_secret_123';
    private const SANDBOX_WHSEC = 'whsec_clientexec_sandbox_secret_456';

    private string $tempDir = '';

    protected function setUp(): void
    {
        CE_Lib::resetLogs();
        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos-ce-sec-' . bin2hex(random_bytes(6));
        mkdir($this->tempDir, 0700, true);
    }

    protected function tearDown(): void
    {
        if ($this->tempDir !== '' && is_dir($this->tempDir)) {
            foreach (glob($this->tempDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($this->tempDir);
        }
    }

    public function testZeroCustomProtocolFilesRemainAndVersionIsValidSemver(): void
    {
        $pluginRoot = dirname(__DIR__);
        $srcDir = $pluginRoot . '/plugins/gateways/paymos/src';

        $forbidden = [
            $srcDir . '/Constants.php',
            $srcDir . '/PaymosException.php',
            $srcDir . '/Redactor.php',
            $srcDir . '/Signer.php',
            $srcDir . '/Client.php',
            $srcDir . '/ProblemDetails.php',
            $srcDir . '/WebhookVerifier.php',
            $srcDir . '/StateStoreInterface.php',
            $srcDir . '/FileStateStore.php',
            $srcDir . '/WebhookProcessor.php',
            $pluginRoot . '/tests/fixtures/contract.json',
            $pluginRoot . '/tests/ConformanceVectorsTest.php',
            $pluginRoot . '/scripts/build-zip.php',
        ];
        foreach ($forbidden as $path) {
            self::assertFalse(file_exists($path), 'Legacy custom protocol file must not exist: ' . $path);
        }

        self::assertMatchesRegularExpression('/^\d+\.\d+\.\d+$/', Config::PLUGIN_VERSION);
    }

    public function testCredentialStoreSealsAesGcmRotatesKeysReadsConfigPhpAndMasksDebugInfo(): void
    {
        $db = new InMemoryDbDriver();
        $now = self::NOW;
        $clock = static function () use (&$now): int {
            return $now;
        };

        $keyV1 = 'clientexec-key-v1-secret-material';
        $keyV2 = 'clientexec-key-v2-rotated-material';

        $storeV1 = new CredentialStore($db, static fn (): string => $keyV1, $clock);
        $creds = self::sampleCredentials();
        $storeV1->saveCredentials($creds);

        // Raw DB value is an A256GCM JSON envelope, never plaintext secret
        $raw = $storeV1->getSetting('credentials_v1');
        self::assertIsString($raw);
        self::assertStringNotContainsString(self::LIVE_WHSEC, $raw);
        self::assertStringNotContainsString('sk_live_ce_secret_1', $raw);
        $envelope = json_decode($raw, true);
        self::assertSame('A256GCM', $envelope['algorithm'] ?? null);

        // Wrong key fails closed
        $wrongKeyStore = new CredentialStore($db, static fn (): string => 'wrong-key-material', $clock);
        try {
            $wrongKeyStore->loadCredentials();
            self::fail('Expected AES-GCM decryption failure with wrong key');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('decrypted', strtolower($e->getMessage()));
        }

        // Key rotation opens with previous key and transparently re-seals under new key
        $rotatedStore = new CredentialStore(
            $db,
            static fn (): string => $keyV2,
            $clock,
            static fn (): array => [$keyV1]
        );
        $loaded = $rotatedStore->loadCredentials();
        self::assertSame('prj_live_ce_1', $loaded['live']['project_id']);
        self::assertSame('prj_test_ce_1', $loaded['sandbox']['project_id']);

        // Subsequent read with ONLY new key succeeds because envelope was re-sealed
        $v2OnlyStore = new CredentialStore($db, static fn (): string => $keyV2, $clock);
        self::assertSame('prj_live_ce_1', $v2OnlyStore->loadCredentials()['live']['project_id']);

        // Empty key fails closed
        $emptyKeyStore = new CredentialStore($db, static fn (): string => '', $clock);
        try {
            $emptyKeyStore->saveCredentials($creds);
            self::fail('Expected empty key to fail closed');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('encryption key', strtolower($e->getMessage()));
        }

        // Clientexec NE_Settings / config.php fallback resolution
        $configPhp = $this->tempDir . '/config.php';
        file_put_contents($configPhp, "<?php\ndefine('INSTALLED_ENCRYPTION_KEY', 'ce-config-php-key-999');\n");
        $db2 = new InMemoryDbDriver();
        $cfgStore = new CredentialStore($db2, null, $clock, null, null, $configPhp);
        $cfgStore->saveCredentials($creds);
        self::assertSame('prj_live_ce_1', $cfgStore->loadCredentials()['live']['project_id']);

        $settingsObj = new ClientexecSettingsStub(['INSTALLED_ENCRYPTION_KEY' => 'ce-settings-key-777']);
        $db3 = new InMemoryDbDriver();
        $neStore = new CredentialStore($db3, null, $clock, null, $settingsObj, $this->tempDir . '/missing.php');
        $neStore->saveCredentials($creds);
        self::assertSame('prj_test_ce_1', $neStore->loadCredentials()['sandbox']['project_id']);

        // Config::__debugInfo and Config::redactSecrets mask all secrets
        $config = Config::fromSettings(['mode' => 'live'], $loaded);
        $debug = $config->__debugInfo();
        self::assertSame('[REDACTED]', $debug['environments']['live']['api_secret']);
        self::assertSame('[REDACTED]', $debug['environments']['live']['webhook_secret']);
        $redacted = $config->sanitizeMessage(
            'Error with Authorization: HMAC-SHA256 pk_live_abc:sig sk_live_ce_secret_1 ' . self::LIVE_WHSEC
        );
        self::assertStringNotContainsString('sk_live_ce_secret_1', $redacted);
        self::assertStringNotContainsString(self::LIVE_WHSEC, $redacted);
        self::assertStringContainsString('[REDACTED]', $redacted);
    }

    public function testConnectHandlerStartPollValidatesSlugSourceUrlAndSavesDualEnvironments(): void
    {
        $db = new InMemoryDbDriver();
        $store = new CredentialStore($db, static fn (): string => self::ENC_KEY, static fn (): int => self::NOW);

        $transport = new MockTransport([
            self::jsonResponse(200, [
                'device_code' => 'dev_code_ce_1',
                'user_code' => 'CE12-3456',
                'verification_uri_complete' => 'https://app.paymos.io/connect/cms/verify?user_code=CE12-3456',
                'expires_in' => 600,
                'interval' => 5,
            ]),
            self::jsonResponse(400, ['error' => 'authorization_pending']),
            self::jsonResponse(200, [
                'paymos_config' => [
                    'plugin' => 'clientexec',
                    'source_url' => 'https://billing.example.com',
                    'environments' => self::sampleCredentials(),
                ],
            ]),
        ]);

        $handler = new ConnectHandler($store, $transport, static function (): void {});

        // Plain HTTP source_url rejected
        try {
            $handler->start('http://billing.example.com');
            self::fail('Expected HTTP source_url to be rejected');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('HTTPS', $e->getMessage());
        }

        // URL with query rejected
        try {
            $handler->start('https://billing.example.com/?foo=bar');
            self::fail('Expected query in source_url to be rejected');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('clean HTTPS', $e->getMessage());
        }

        $started = $handler->start('https://billing.example.com/', 'https://billing.example.com/admin');
        self::assertSame('CE12-3456', $started['user_code']);
        self::assertStringContainsString('cms=clientexec', $started['verification_url']);
        self::assertStringContainsString('source_url=https%3A%2F%2Fbilling.example.com', $started['verification_url']);

        // Pending poll
        self::assertSame(['status' => 'authorization_pending'], $handler->poll('https://billing.example.com'));

        // Approved poll stores Sandbox + Live and clears ephemeral state
        self::assertSame(['status' => 'connected'], $handler->poll('https://billing.example.com'));
        $saved = $store->loadCredentials();
        self::assertArrayHasKey('sandbox', $saved);
        self::assertArrayHasKey('live', $saved);
        self::assertSame([], $store->loadState());

        // Mismatched plugin slug rejected and state cleared
        $badTransport = new MockTransport([
            self::jsonResponse(200, [
                'device_code' => 'dev_code_bad',
                'user_code' => 'BAD1-0000',
                'verification_uri_complete' => 'https://app.paymos.io/connect/cms/verify?user_code=BAD1-0000',
                'expires_in' => 600,
                'interval' => 5,
            ]),
            self::jsonResponse(200, [
                'paymos_config' => [
                    'plugin' => 'hostbill',
                    'source_url' => 'https://billing.example.com',
                    'environments' => self::sampleCredentials(),
                ],
            ]),
        ]);
        $badHandler = new ConnectHandler($store, $badTransport, static function (): void {});
        $badHandler->start('https://billing.example.com');
        try {
            $badHandler->poll('https://billing.example.com');
            self::fail('Expected mismatched plugin slug to be rejected');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('does not match', $e->getMessage());
            self::assertSame([], $store->loadState());
        }
    }

    public function testPdoEventStoreOwnerFencingAndCasTakeover(): void
    {
        $db = new InMemoryDbDriver();
        $now = self::NOW;
        $clock = static function () use (&$now): int {
            return $now;
        };

        $workerA = new PdoEventStore($db, $clock);
        $workerB = new PdoEventStore($db, $clock);

        self::assertTrue($workerA->remember('evt_fence_1', 3600));
        self::assertFalse($workerB->remember('evt_fence_1', 3600));
        self::assertFalse($workerA->isCommitted('evt_fence_1'));

        // Worker B cannot release or commit Worker A's reservation
        $workerB->release('evt_fence_1');
        self::assertFalse($workerB->commit('evt_fence_1'));

        // After reservation TTL expires, Worker B takes over via CAS; Worker A's stale commit fails
        $now += PdoEventStore::RESERVATION_SECONDS + 1;
        self::assertTrue($workerB->remember('evt_fence_1', 3600));
        self::assertFalse($workerA->commit('evt_fence_1'));
        self::assertTrue($workerB->commit('evt_fence_1'));
        self::assertTrue($workerB->isCommitted('evt_fence_1'));
    }

    public function testWebhookMatrixReverseVerifyCrossEnvPaidLateConcurrencyAndHttpEmission(): void
    {
        $db = new InMemoryDbDriver();
        $store = new CredentialStore($db, static fn (): string => self::ENC_KEY, static fn (): int => self::NOW);
        $store->saveCredentials(self::sampleCredentials());

        $snapshots = new SnapshotStore($db, static fn (): int => self::NOW);
        $snapshots->save([
            'external_order_id' => 'clientexec_2001_0',
            'paymos_invoice_id' => 'inv_ce_2001',
            'platform_ref' => '2001',
            'amount' => '125.00',
            'currency' => 'EUR',
            'environment' => 'live',
            'project_id' => 'prj_live_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_2001',
            'status' => 'awaiting_client',
        ]);

        /** @var array<string, PluginGateway> $gateways */
        $gateways = [];
        $gwFactory = static function (string $id) use (&$gateways): PluginGateway {
            if (!isset($gateways[$id])) {
                $gateways[$id] = new PluginGateway($id, 'paymos');
            }
            return $gateways[$id];
        };

        $invoicePaidState = false;
        $billingLoader = static function (string $id) use (&$invoicePaidState): array {
            return [
                'id' => $id,
                'amount' => '125.00',
                'currency' => 'EUR',
                'status' => $invoicePaidState ? 'paid' : 'pending',
                'is_paid' => $invoicePaidState,
                'transaction_ids' => $invoicePaidState ? ['0xtxhash2001'] : [],
            ];
        };

        $transport = new MockTransport([
            // 1. Reverse-verify GET for invoice.paid
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_2001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_2001_0', 'amount' => '125.00', 'currency' => 'EUR'],
                'payment' => [
                    'transfers' => [
                        ['status' => 'confirmed', 'tx_hash' => '0xtxhash2001'],
                    ],
                ],
            ]),
            // 2. Reverse-verify GET for invoice.paid_late
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_2002',
                'project_id' => 'prj_live_ce_1',
                'status' => 'expired',
                'is_test' => false,
                'paid_late_at' => '2026-12-29T12:00:00Z',
                'order' => ['external_id' => 'clientexec_2002_0', 'amount' => '40.00', 'currency' => 'USD'],
            ]),
            // 3. Reverse-verify GET for amount mismatch test
            self::jsonResponse(200, [
                'invoice_id' => 'inv_ce_2003',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_2003_0', 'amount' => '50.00', 'currency' => 'USD'],
            ]),
            // 4. Transient 503 during reverse-verify
            self::jsonResponse(503, ['detail' => 'Upstream down', 'code' => 'unavailable']),
            // 5. Non-transient 404 during reverse-verify -> 502 upstream_api_error
            self::jsonResponse(404, ['detail' => 'Not found', 'code' => 'not_found']),
        ]);

        $settings = new ClientexecSettingsStub(['plugin_paymos_mode' => 'live']);
        $callback = new PluginPaymosCallback(null, $settings);
        $callback
            ->setDbDriver($db)
            ->setTransport($transport)
            ->setKeyProvider(static fn (): string => self::ENC_KEY)
            ->setClock(static fn (): int => self::NOW)
            ->setGatewayFactory($gwFactory)
            ->setBillingInvoiceLoader($billingLoader);

        // 405 Method Not Allowed
        $r405 = $callback->processCallback('GET', [], '');
        self::assertSame(405, $r405['status']);
        self::assertSame('POST', $r405['headers']['Allow']);

        // 413 Payload Too Large
        $r413 = $callback->processCallback('POST', [], str_repeat('x', PluginPaymosCallback::MAX_WEBHOOK_BODY_BYTES + 1));
        self::assertSame(413, $r413['status']);

        // 401 Invalid signature & timestamp skew
        $paidBody = (string) json_encode([
            'event_id' => 'evt_ce_paid_2001',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'invoice_id' => 'inv_ce_2001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_2001_0', 'amount' => '125.00', 'currency' => 'EUR'],
            ],
        ]);
        $r401Bad = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign('whsec_wrong', self::NOW, $paidBody)], $paidBody);
        self::assertSame(401, $r401Bad['status']);

        $r401Skew = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW - 600, $paidBody)], $paidBody);
        self::assertSame(401, $r401Skew['status']);

        // 200 Valid invoice.paid -> paymentAccepted called ONCE with confirmed tx_hash
        $paidSig = self::sign(self::LIVE_WHSEC, self::NOW, $paidBody);
        $r200 = $callback->processCallback('POST', ['X-Webhook-Signature' => $paidSig], $paidBody);
        self::assertSame(200, $r200['status']);
        self::assertTrue($r200['data']['applied'] ?? false);
        self::assertCount(1, $gateways['2001']->acceptedPayments);
        self::assertTrue(\Paymos\Plugin\AmountGuard::amountsEqual('125.00', $gateways['2001']->acceptedPayments[0]['amount']));
        self::assertSame('0xtxhash2001', $gateways['2001']->acceptedPayments[0]['transaction_id']);
        $invoicePaidState = true;

        // 200 Committed duplicate -> NO second GET, NO second paymentAccepted
        $rDup = $callback->processCallback('POST', ['X-Webhook-Signature' => $paidSig], $paidBody);
        self::assertSame(200, $rDup['status']);
        self::assertTrue($rDup['duplicate']);
        self::assertCount(1, $gateways['2001']->acceptedPayments);

        // 200 Stale-after-final (invoice.expired after paid) -> ignored BEFORE GET, never downgrades
        $staleBody = (string) json_encode([
            'event_id' => 'evt_ce_stale_2001',
            'event_type' => 'invoice.expired',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'invoice_id' => 'inv_ce_2001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'expired',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_2001_0', 'amount' => '125.00', 'currency' => 'EUR'],
            ],
        ]);
        $rStale = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $staleBody)], $staleBody);
        self::assertSame(200, $rStale['status']);
        self::assertSame('stale_after_final', $rStale['data']['reason'] ?? null);
        self::assertSame('paid', $snapshots->findByExternalOrderId('clientexec_2001_0')['status'] ?? null);

        // 409 In-flight duplicate event
        $eventStore = new PdoEventStore($db, static fn (): int => self::NOW);
        self::assertTrue($eventStore->remember('evt_ce_inflight_1', 3600));
        $inflightBody = (string) json_encode([
            'event_id' => 'evt_ce_inflight_1',
            'event_type' => 'invoice.confirming',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => ['invoice_id' => 'inv_ce_2001', 'project_id' => 'prj_live_ce_1', 'status' => 'confirming', 'is_test' => false],
        ]);
        $r409 = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $inflightBody)], $inflightBody);
        self::assertSame(409, $r409['status']);

        // 200 Cross-environment isolation: Sandbox webhook arriving while active mode is LIVE -> manual_review note, NO paymentAccepted
        $snapshots->save([
            'external_order_id' => 'clientexec_2099_0',
            'paymos_invoice_id' => 'inv_ce_sbx_2099',
            'platform_ref' => '2099',
            'amount' => '30.00',
            'currency' => 'USD',
            'environment' => 'sandbox',
            'project_id' => 'prj_test_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_sbx_2099',
            'status' => 'awaiting_client',
        ]);
        $crossBody = (string) json_encode([
            'event_id' => 'evt_ce_cross_2099',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'invoice_id' => 'inv_ce_sbx_2099',
                'project_id' => 'prj_test_ce_1',
                'status' => 'paid',
                'is_test' => true,
                'order' => ['external_id' => 'clientexec_2099_0', 'amount' => '30.00', 'currency' => 'USD'],
            ],
        ]);
        $rCross = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::SANDBOX_WHSEC, self::NOW, $crossBody)], $crossBody);
        self::assertSame(200, $rCross['status']);
        self::assertSame('environment_mismatch', $rCross['data']['reason'] ?? null);
        self::assertTrue($rCross['data']['manual_review'] ?? false);
        self::assertCount(0, $gateways['2099']->acceptedPayments);
        self::assertCount(1, $gateways['2099']->notes);
        self::assertStringContainsString('sandbox', strtolower($gateways['2099']->notes[0]));

        // 400 is_test mismatch (live secret with is_test = true)
        $badIsTestBody = (string) json_encode([
            'event_id' => 'evt_ce_bad_istest',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'invoice_id' => 'inv_ce_2001',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => true,
                'order' => ['external_id' => 'clientexec_2001_0', 'amount' => '125.00', 'currency' => 'EUR'],
            ],
        ]);
        $r400IsTest = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $badIsTestBody)], $badIsTestBody);
        self::assertSame(400, $r400IsTest['status']);
        self::assertSame('environment_mismatch', $r400IsTest['data']['reason'] ?? null);

        // 200 invoice.paid_late -> note-only, idempotent, NEVER calls paymentAccepted
        $snapshots->save([
            'external_order_id' => 'clientexec_2002_0',
            'paymos_invoice_id' => 'inv_ce_2002',
            'platform_ref' => '2002',
            'amount' => '40.00',
            'currency' => 'USD',
            'environment' => 'live',
            'project_id' => 'prj_live_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_2002',
            'status' => 'expired',
        ]);
        $lateBody = (string) json_encode([
            'event_id' => 'evt_ce_paid_late_2002',
            'event_type' => 'invoice.paid_late',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'invoice_id' => 'inv_ce_2002',
                'project_id' => 'prj_live_ce_1',
                'status' => 'expired',
                'is_test' => false,
                'paid_late_at' => '2026-12-29T12:00:00Z',
                'order' => ['external_id' => 'clientexec_2002_0', 'amount' => '40.00', 'currency' => 'USD'],
            ],
        ]);
        $rLate = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $lateBody)], $lateBody);
        self::assertSame(200, $rLate['status']);
        self::assertTrue($rLate['data']['paid_late_noted'] ?? false);
        self::assertCount(0, $gateways['2002']->acceptedPayments);
        self::assertCount(1, $gateways['2002']->notes);

        // 400 AmountGuard mismatch (billing invoice is 99.00 vs snapshot/webhook 50.00) -> manual review note, NO paymentAccepted
        $snapshots->save([
            'external_order_id' => 'clientexec_2003_0',
            'paymos_invoice_id' => 'inv_ce_2003',
            'platform_ref' => '2003',
            'amount' => '50.00',
            'currency' => 'USD',
            'environment' => 'live',
            'project_id' => 'prj_live_ce_1',
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_2003',
            'status' => 'awaiting_client',
        ]);
        $callback->setBillingInvoiceLoader(static fn (string $id): array => [
            'id' => $id,
            'amount' => '99.00',
            'currency' => 'USD',
            'status' => 'pending',
            'is_paid' => false,
        ]);
        $amtBody = (string) json_encode([
            'event_id' => 'evt_ce_amt_mismatch',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'invoice_id' => 'inv_ce_2003',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_2003_0', 'amount' => '50.00', 'currency' => 'USD'],
            ],
        ]);
        $rAmt = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $amtBody)], $amtBody);
        self::assertSame(400, $rAmt['status']);
        self::assertSame('amount_or_currency_mismatch', $rAmt['data']['reason'] ?? null);
        self::assertCount(0, $gateways['2003']->acceptedPayments);
        self::assertGreaterThan(0, count($gateways['2003']->notes));

        // 503 transient upstream failure releases reservation
        $transientBody = (string) json_encode([
            'event_id' => 'evt_ce_transient_503',
            'event_type' => 'invoice.paid',
            'version' => 1,
            'occurred_at' => self::NOW,
            'data' => [
                'invoice_id' => 'inv_ce_2003',
                'project_id' => 'prj_live_ce_1',
                'status' => 'paid',
                'is_test' => false,
                'order' => ['external_id' => 'clientexec_2003_0', 'amount' => '50.00', 'currency' => 'USD'],
            ],
        ]);
        $r503 = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $transientBody)], $transientBody);
        self::assertSame(503, $r503['status']);
        self::assertFalse($eventStore->isCommitted('evt_ce_transient_503'));

        // 502 upstream 4xx rejection releases reservation
        $r502 = $callback->processCallback('POST', ['X-Webhook-Signature' => self::sign(self::LIVE_WHSEC, self::NOW, $transientBody)], $transientBody);
        self::assertSame(502, $r502['status']);

        // 500 unconfigured installation
        $unconfigured = new PluginPaymosCallback(null, new ClientexecSettingsStub());
        $unconfigured->setDbDriver(new InMemoryDbDriver())->setKeyProvider(static fn (): string => self::ENC_KEY);
        $r500 = $unconfigured->processCallback('POST', [], $paidBody);
        self::assertSame(500, $r500['status']);

        // Explicit HTTP status emission & callback.php mutually exclusive dispatch
        $emitted = [];
        $callback->setResponseEmitter(static function (array $resp) use (&$emitted): void {
            $emitted[] = $resp;
        });
        $callback->processCallback('GET', [], '');
        self::assertCount(1, $emitted);
        self::assertSame(405, $emitted[0]['status']);

        $wrapped = paymos_clientexec_handle_callback($callback, 'GET', [], '', false);
        self::assertSame(405, $wrapped['status']);
        $callbackSource = (string) file_get_contents(dirname(__DIR__) . '/plugins/gateways/paymos/callback.php');
        self::assertStringContainsString('http_response_code(', $callbackSource);

        $fakeFront = $this->tempDir . '/front.php';
        file_put_contents($fakeFront, "<?php\n");
        $frontCalls = 0;
        $standaloneCalls = 0;
        $savedGet = $_GET;
        try {
            self::assertSame('front', paymos_clientexec_dispatch_entrypoint(
                $fakeFront,
                static function () use (&$frontCalls): void {
                    $frontCalls++;
                },
                static function () use (&$standaloneCalls): void {
                    $standaloneCalls++;
                }
            ));
            self::assertSame(1, $frontCalls);
            self::assertSame(0, $standaloneCalls);

            self::assertSame('standalone', paymos_clientexec_dispatch_entrypoint(
                $this->tempDir . '/absent-front.php',
                static function () use (&$frontCalls): void {
                    $frontCalls++;
                },
                static function () use (&$standaloneCalls): void {
                    $standaloneCalls++;
                }
            ));
            self::assertSame(1, $standaloneCalls);
        } finally {
            $_GET = $savedGet;
        }
    }

    public function testPdoDbDriverSqliteWhenAvailable(): void
    {
        if (!in_array('sqlite', \PDO::getAvailableDrivers(), true)) {
            return;
        }

        $pdo = new \PDO('sqlite::memory:');
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $driver = new PdoDbDriver($pdo, 'ce_', $this->tempDir);

        self::assertFalse($driver->tablesExist());
        $driver->ensureSchema();
        self::assertTrue($driver->tablesExist());

        $store = new CredentialStore($driver, static fn (): string => self::ENC_KEY, static fn (): int => self::NOW);
        $store->saveCredentials(self::sampleCredentials());
        self::assertSame('prj_live_ce_1', $store->loadCredentials()['live']['project_id']);

        // Savepoint rollback works cleanly inside nested transaction
        $driver->beginTransaction();
        $store->setSetting('outer_key', 'outer_val');
        $driver->beginTransaction();
        $store->setSetting('inner_key', 'inner_val');
        $driver->rollBack();
        $driver->commit();

        self::assertSame('outer_val', $store->getSetting('outer_key'));
        self::assertNull($store->getSetting('inner_key'));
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
