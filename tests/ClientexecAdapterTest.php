<?php

/**
 * Paymos Payments for Clientexec — Native Adapter End-to-End & Deterministic ZIP Test Suite.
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
use Paymos\Clientexec\Constants;
use Paymos\Clientexec\FileStateStore;
use Paymos\Clientexec\PaymosException;
use Paymos\Clientexec\WebhookVerifier;
use PHPUnit\Framework\TestCase;
use PluginGateway;
use PluginPaymos;
use PluginPaymosCallback;

final class ClientexecAdapterTest extends TestCase
{
    private const NOW = 1700000000;
    private const API_KEY = 'pk_live_ce_key_1';
    private const API_SECRET = 'sk_live_ce_secret_1';
    private const PROJECT_ID = 'prj_ce_1';
    private const WEBHOOK_SECRET = 'whsec_ce_webhook_secret_1';

    private string $tempDir = '';

    protected function setUp(): void
    {
        CE_Lib::resetLogs();
        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'paymos-ce-e2e-' . bin2hex(random_bytes(6));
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

    public function testGetVariablesExposesWriteOnlySecretsAndCallbackMetadata(): void
    {
        $plugin = new PluginPaymos(null, new ClientexecSettingsStub());
        $vars = $plugin->getVariables();

        self::assertArrayHasKey('Plugin Name', $vars);
        self::assertArrayHasKey('API Key', $vars);
        self::assertArrayHasKey('API Secret', $vars);
        self::assertArrayHasKey('Project ID', $vars);
        self::assertArrayHasKey('Webhook Secret', $vars);
        self::assertArrayHasKey('Previous Webhook Secret', $vars);
        self::assertArrayHasKey('Callback URL', $vars);

        self::assertSame('password', $vars['API Secret']['type']);
        self::assertSame('password', $vars['Webhook Secret']['type']);
        self::assertSame('password', $vars['Previous Webhook Secret']['type']);
        self::assertSame('plugins/gateways/paymos/callback.php', $vars['Callback URL']['value']);
    }

    public function testSinglepaymentCreatesSignedInvoiceSavesSnapshotAndReturnsVerifiedRedirect(): void
    {
        $requests = [];
        $transport = static function (string $method, string $url, array $headers, string $body) use (&$requests): array {
            $requests[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];

            return [
                'status' => 201,
                'body'   => json_encode([
                    'invoice_id'  => 'inv_ce_1001',
                    'project_id'  => self::PROJECT_ID,
                    'status'      => 'awaiting_client',
                    'is_test'     => false,
                    'payment_url' => 'https://checkout.paymos.io/invoice/inv_ce_1001',
                    'order'       => [
                        'external_id' => 'ce-inv-1001',
                        'amount'      => '79.50',
                        'currency'    => 'USD',
                    ],
                ], JSON_THROW_ON_ERROR),
            ];
        };

        $store = new FileStateStore($this->tempDir);
        $plugin = new PluginPaymos(null, new ClientexecSettingsStub());
        $plugin->setTransport($transport);
        $plugin->setStateStore($store);
        $plugin->setClock(static fn(): int => self::NOW);

        $html = $plugin->singlepayment([
            'plugin_paymos_API Key'       => self::API_KEY,
            'plugin_paymos_API Secret'    => self::API_SECRET,
            'plugin_paymos_Project ID'    => self::PROJECT_ID,
            'invoiceNumber'               => '1001',
            'invoiceTotal'                => '79.50',
            'userCurrency'                => 'USD',
            'userID'                      => 42,
            'invoiceviewURLSuccess'       => 'https://billing.example.com/index.php?fuse=billing&view=invoice&id=1001',
        ]);

        self::assertCount(1, $requests);
        self::assertSame('POST', $requests[0]['method']);
        self::assertSame('https://api.paymos.io/v1/invoices', $requests[0]['url']);
        self::assertStringContainsString('HMAC-SHA256 ' . self::API_KEY . ':', $requests[0]['headers']['Authorization'] ?? '');
        self::assertSame((string) self::NOW, $requests[0]['headers']['X-Request-Timestamp'] ?? '');

        $sentBody = json_decode($requests[0]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame(self::PROJECT_ID, $sentBody['project_id']);
        self::assertSame('79.50', $sentBody['amount']);
        self::assertSame('USD', $sentBody['currency']);
        self::assertSame('ce-inv-1001', $sentBody['external_order_id']);
        self::assertSame('ce-user-42', $sentBody['client_id']);

        $checkoutUrl = $plugin->getLastCheckoutUrl();
        self::assertNotNull($checkoutUrl);
        self::assertStringContainsString('https://checkout.paymos.io/invoice/inv_ce_1001?returnUrl=', $checkoutUrl);
        self::assertStringContainsString(htmlspecialchars($checkoutUrl, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'), $html);

        $saved = $store->findOrderAttempt('ce-inv-1001');
        self::assertNotNull($saved);
        self::assertSame('1001', $saved['order_id']);
        self::assertSame('inv_ce_1001', $saved['invoice_id']);
        self::assertFalse($saved['is_test']);
        self::assertSame(self::PROJECT_ID, $saved['project_id']);
        self::assertSame('79.50', $saved['amount']);
        self::assertSame('USD', $saved['currency']);

        // Rejects untrusted payment_url returned by upstream API
        $evilPlugin = new PluginPaymos(null, new ClientexecSettingsStub());
        $evilPlugin->setTransport(static fn(): array => [
            'status' => 201,
            'body'   => json_encode([
                'invoice_id'  => 'inv_ce_evil',
                'project_id'  => self::PROJECT_ID,
                'status'      => 'awaiting_client',
                'is_test'     => false,
                'payment_url' => 'https://phishing.example.com/invoice/inv_ce_evil',
            ], JSON_THROW_ON_ERROR),
        ]);
        $evilPlugin->setStateStore($store);
        try {
            $evilPlugin->singlepayment([
                'plugin_paymos_API Key'    => self::API_KEY,
                'plugin_paymos_API Secret' => self::API_SECRET,
                'plugin_paymos_Project ID' => self::PROJECT_ID,
                'invoiceNumber'            => '1002',
                'invoiceTotal'             => '10.00',
                'userCurrency'             => 'USD',
            ]);
            self::fail('Expected untrusted payment_url to throw PaymosException');
        } catch (PaymosException $e) {
            self::assertSame('untrusted_checkout_url', $e->getErrorCode());
        }
    }

    public function testCallbackReverseVerifiesSettlesOnceBlocksRollbackAndNotesPaidLateWithoutGet(): void
    {
        $store = new FileStateStore($this->tempDir);
        $store->saveOrderAttempt('ce-inv-2001', [
            'order_id'   => '2001',
            'invoice_id' => 'inv_ce_2001',
            'is_test'    => false,
            'project_id' => self::PROJECT_ID,
            'amount'     => '125.00',
            'currency'   => 'EUR',
            'status'     => 'awaiting_client',
        ]);

        $getCalls = [];
        $currentRemoteStatus = 'paid';
        $transport = static function (string $method, string $url) use (&$getCalls, &$currentRemoteStatus): array {
            $getCalls[] = $method . ' ' . $url;

            return [
                'status' => 200,
                'body'   => json_encode([
                    'invoice_id' => 'inv_ce_2001',
                    'project_id' => self::PROJECT_ID,
                    'status'     => $currentRemoteStatus,
                    'is_test'    => false,
                    'order'      => [
                        'external_id' => 'ce-inv-2001',
                        'amount'      => '125.00',
                        'currency'    => 'EUR',
                    ],
                ], JSON_THROW_ON_ERROR),
            ];
        };

        /** @var array<string, PluginGateway> $gateways */
        $gateways = [];
        $factory = static function (string $ceInvoiceId) use (&$gateways): PluginGateway {
            if (!isset($gateways[$ceInvoiceId])) {
                $gateways[$ceInvoiceId] = new PluginGateway($ceInvoiceId, 'paymos');
            }

            return $gateways[$ceInvoiceId];
        };

        $settings = new ClientexecSettingsStub([
            'plugin_paymos_API Key'                   => self::API_KEY,
            'plugin_paymos_API Secret'                => self::API_SECRET,
            'plugin_paymos_Project ID'                => self::PROJECT_ID,
            'plugin_paymos_Webhook Secret'            => self::WEBHOOK_SECRET,
            'plugin_paymos_Webhook Tolerance Seconds' => '300',
            'plugin_paymos_State Storage Directory'   => $this->tempDir,
        ]);

        $callback = new PluginPaymosCallback(null, $settings);
        $callback->setTransport($transport);
        $callback->setStateStore($store);
        $callback->setClock(static fn(): int => self::NOW);
        $callback->setGatewayFactory($factory);

        // 1. invoice.paid -> GET reverse-verification -> paymentAccepted ONCE
        $paidBody = json_encode([
            'event_id'    => 'evt_ce_paid_1',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_ce_2001',
                'project_id' => self::PROJECT_ID,
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-2001', 'amount' => '125.00', 'currency' => 'EUR'],
            ],
        ], JSON_THROW_ON_ERROR);
        $paidHeaders = [
            'Content-Type'        => 'application/json; charset=utf-8',
            'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $paidBody),
        ];

        $res1 = $callback->processCallback('POST', $paidHeaders, $paidBody);
        self::assertSame(200, $res1['status']);
        self::assertSame('processed', $res1['outcome']);
        self::assertCount(1, $getCalls);
        self::assertSame('GET https://api.paymos.io/v1/invoices/inv_ce_2001', $getCalls[0]);
        self::assertCount(1, $gateways['2001']->acceptedPayments);
        self::assertSame('125.00', $gateways['2001']->acceptedPayments[0]['amount']);
        self::assertSame('inv_ce_2001', $gateways['2001']->acceptedPayments[0]['transaction_id']);

        // 2. Duplicate event_id -> 200 duplicate_ignored, NO second GET, NO second paymentAccepted
        $resDup = $callback->processCallback('POST', $paidHeaders, $paidBody);
        self::assertSame(200, $resDup['status']);
        self::assertSame('duplicate_ignored', $resDup['outcome']);
        self::assertCount(1, $getCalls);
        self::assertCount(1, $gateways['2001']->acceptedPayments);

        // 3. Terminal rollback attempt (invoice.expired after paid) -> status remains 'paid'
        $currentRemoteStatus = 'expired';
        $expBody = json_encode([
            'event_id'    => 'evt_ce_exp_after_paid',
            'event_type'  => 'invoice.expired',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_ce_2001',
                'project_id' => self::PROJECT_ID,
                'status'     => 'expired',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-2001', 'amount' => '125.00', 'currency' => 'EUR'],
            ],
        ], JSON_THROW_ON_ERROR);
        $resRollback = $callback->processCallback(
            'POST',
            [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $expBody),
            ],
            $expBody
        );
        self::assertSame(200, $resRollback['status']);
        self::assertSame('terminal_status_preserved', $resRollback['outcome']);
        self::assertSame('paid', $store->findOrderAttempt('ce-inv-2001')['status'] ?? null);
        self::assertCount(0, $gateways['2001']->rejectedPayments);

        // 4. invoice.paid_late -> MUST NOT call GET, MUST NOT call paymentAccepted, adds note only
        $getCountBeforeLate = count($getCalls);
        $lateBody = json_encode([
            'event_id'    => 'evt_ce_paid_late_1',
            'event_type'  => 'invoice.paid_late',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_ce_2001',
                'project_id' => self::PROJECT_ID,
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-2001', 'amount' => '125.00', 'currency' => 'EUR'],
            ],
        ], JSON_THROW_ON_ERROR);
        $resLate = $callback->processCallback(
            'POST',
            [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $lateBody),
            ],
            $lateBody
        );
        self::assertSame(200, $resLate['status']);
        self::assertSame('paid_late_noted', $resLate['outcome']);
        self::assertSame($getCountBeforeLate, count($getCalls), 'invoice.paid_late must NEVER invoke GET reverse-verification');
        self::assertCount(1, $gateways['2001']->acceptedPayments);
        self::assertGreaterThan(0, count($gateways['2001']->notes));

        // 5. Sandbox webhook against LIVE Clientexec callback -> 200 manual_review, NO paymentAccepted
        $store->saveOrderAttempt('ce-inv-2002', [
            'order_id'   => '2002',
            'invoice_id' => 'inv_ce_2002',
            'is_test'    => false,
            'project_id' => self::PROJECT_ID,
            'amount'     => '40.00',
            'currency'   => 'USD',
            'status'     => 'awaiting_client',
        ]);
        $sandboxBody = json_encode([
            'event_id'    => 'evt_ce_sandbox_on_live',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_ce_2002',
                'project_id' => self::PROJECT_ID,
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'ce-inv-2002', 'amount' => '40.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $resCross = $callback->processCallback(
            'POST',
            [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::NOW, $sandboxBody),
            ],
            $sandboxBody
        );
        self::assertSame(200, $resCross['status']);
        self::assertSame('manual_review', $resCross['outcome']);
        self::assertCount(0, $gateways['2002']->acceptedPayments);
        self::assertGreaterThan(0, count($gateways['2002']->notes));

        // 6. callback.php entrypoint wrapper + explicit http_response_code presence
        $wrapped = paymos_clientexec_handle_callback($callback, 'GET', [], '', false);
        self::assertSame(405, $wrapped['status']);
        $callbackSource = file_get_contents(dirname(__DIR__) . '/plugins/gateways/paymos/callback.php');
        self::assertIsString($callbackSource);
        self::assertStringContainsString('http_response_code(', $callbackSource);
    }

    public function testProcessCallbackEmitsExactHttpStatusAndCallbackPhpDispatchesMutuallyExclusively(): void
    {
        $store = new FileStateStore($this->tempDir);
        $settings = new ClientexecSettingsStub([
            'plugin_paymos_API Key'                   => self::API_KEY,
            'plugin_paymos_API Secret'                => self::API_SECRET,
            'plugin_paymos_Project ID'                => self::PROJECT_ID,
            'plugin_paymos_Webhook Secret'            => self::WEBHOOK_SECRET,
            'plugin_paymos_Webhook Tolerance Seconds' => '300',
            'plugin_paymos_State Storage Directory'   => $this->tempDir,
        ]);

        // 1. PluginPaymosCallback::processCallback() emits exact status/headers/body via emitter (e.g. 401, 405, 415)
        $emitted = [];
        $callback = new PluginPaymosCallback(null, $settings);
        $callback->setStateStore($store);
        $callback->setClock(static fn(): int => self::NOW);
        $callback->setResponseEmitter(static function (array $resp) use (&$emitted): void {
            $emitted[] = $resp;
        });

        $r401 = $callback->processCallback('POST', ['Content-Type' => 'application/json'], '{}');
        $r405 = $callback->processCallback('GET', ['Content-Type' => 'application/json'], '');
        $r415 = $callback->processCallback('POST', ['Content-Type' => 'text/plain'], '{}');

        self::assertSame(401, $r401['status']);
        self::assertSame(405, $r405['status']);
        self::assertSame(415, $r415['status']);
        self::assertCount(3, $emitted);
        self::assertSame(401, $emitted[0]['status']);
        self::assertSame(Constants::PROBLEM_CONTENT_TYPE, $emitted[0]['headers']['Content-Type']);
        self::assertSame(405, $emitted[1]['status']);
        self::assertSame('POST', $emitted[1]['headers']['Allow']);
        self::assertSame(415, $emitted[2]['status']);

        // 2. Direct PHP emission path (explicit $emitResponse = true without custom emitter) sets http_response_code & echoes body
        $directCb = new PluginPaymosCallback(null, $settings);
        $directCb->setStateStore($store);
        $directCb->setClock(static fn(): int => self::NOW);
        ob_start();
        try {
            $directResp = $directCb->processCallback('POST', ['Content-Type' => 'application/json'], '{}', true);
            $echoed = (string) ob_get_clean();
        } catch (\Throwable $e) {
            ob_end_clean();
            throw $e;
        }
        self::assertSame(401, $directResp['status']);
        self::assertSame(401, http_response_code());
        self::assertSame($directResp['body'], $echoed);

        // 3. callback.php entrypoint is strictly mutually exclusive: front.php present -> NEVER invokes standalone fallback
        $fakeFront = $this->tempDir . DIRECTORY_SEPARATOR . 'front.php';
        file_put_contents($fakeFront, "<?php\n");
        $frontCalls = 0;
        $standaloneCalls = 0;

        $savedGet = $_GET;
        try {
            $branchWhenPresent = paymos_clientexec_dispatch_entrypoint(
                $fakeFront,
                static function (string $path) use (&$frontCalls): void {
                    $frontCalls++;
                },
                static function () use (&$standaloneCalls): void {
                    $standaloneCalls++;
                }
            );
            self::assertSame('front', $branchWhenPresent);
            self::assertSame(1, $frontCalls);
            self::assertSame(0, $standaloneCalls, 'When library/front.php exists, standalone fallback MUST NOT execute');
            self::assertSame('billing', $_GET['fuse'] ?? null);
            self::assertSame('gatewaycallback', $_GET['action'] ?? null);
            self::assertSame('paymos', $_GET['plugin'] ?? null);

            // 4. When library/front.php does not exist -> invokes standalone fallback exactly once
            $frontCalls = 0;
            $standaloneCalls = 0;
            $branchWhenAbsent = paymos_clientexec_dispatch_entrypoint(
                $this->tempDir . DIRECTORY_SEPARATOR . 'missing-front.php',
                static function () use (&$frontCalls): void {
                    $frontCalls++;
                },
                static function () use (&$standaloneCalls): void {
                    $standaloneCalls++;
                }
            );
            self::assertSame('standalone', $branchWhenAbsent);
            self::assertSame(0, $frontCalls);
            self::assertSame(1, $standaloneCalls);
        } finally {
            $_GET = $savedGet;
        }
    }

    public function testCreditPostsFullAndOverpaymentRefunds(): void
    {
        $store = new FileStateStore($this->tempDir);
        $store->saveOrderAttempt('ce-inv-3001', [
            'order_id'   => '3001',
            'invoice_id' => 'inv_ce_3001',
            'is_test'    => false,
            'project_id' => self::PROJECT_ID,
            'amount'     => '50.00',
            'currency'   => 'USD',
            'status'     => 'paid_over',
        ]);

        $sentRefunds = [];
        $transport = static function (string $method, string $url, array $headers, string $body) use (&$sentRefunds): array {
            $decoded = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
            $sentRefunds[] = ['method' => $method, 'url' => $url, 'payload' => $decoded];

            return [
                'status' => 201,
                'body'   => json_encode([
                    'withdrawal_id' => 'wdr_ref_' . $decoded['mode'],
                    'invoice_id'    => $decoded['invoice_id'],
                    'mode'          => $decoded['mode'],
                    'amount'        => $decoded['mode'] === 'full' ? '50.00' : '5.00',
                    'currency'      => 'USDT',
                    'network'       => 'TRC20',
                    'status'        => 'created',
                    'type'          => 'refund',
                    'project_id'    => self::PROJECT_ID,
                ], JSON_THROW_ON_ERROR),
            ];
        };

        $plugin = new PluginPaymos(null, new ClientexecSettingsStub());
        $plugin->setTransport($transport);
        $plugin->setStateStore($store);
        $plugin->setClock(static fn(): int => self::NOW);

        // Full refund resolved automatically from FileStateStore
        $fullResult = $plugin->credit([
            'plugin_paymos_API Key'    => self::API_KEY,
            'plugin_paymos_API Secret' => self::API_SECRET,
            'plugin_paymos_Project ID' => self::PROJECT_ID,
            'invoiceNumber'            => '3001',
            'refundMode'               => 'full',
        ]);
        self::assertSame('wdr_ref_full', $fullResult['TRANSACTIONID']);
        self::assertSame('full', $fullResult['MODE']);
        self::assertSame('50.00', $fullResult['AMOUNT']);

        // Overpayment refund
        $overResult = $plugin->credit([
            'plugin_paymos_API Key'    => self::API_KEY,
            'plugin_paymos_API Secret' => self::API_SECRET,
            'plugin_paymos_Project ID' => self::PROJECT_ID,
            'invoiceNumber'            => '3001',
            'refundMode'               => 'overpayment',
        ]);
        self::assertSame('wdr_ref_overpayment', $overResult['TRANSACTIONID']);
        self::assertSame('overpayment', $overResult['MODE']);

        self::assertCount(2, $sentRefunds);
        foreach ($sentRefunds as $req) {
            self::assertSame('POST', $req['method']);
            self::assertSame('https://api.paymos.io/v1/refunds', $req['url']);
            self::assertSame(['invoice_id', 'mode', 'external_order_id'], array_keys($req['payload']));
        }
    }

    public function testBuildZipIsDeterministicVersionAgnosticAndExcludesNonRuntimeFiles(): void
    {
        $pluginRoot = dirname(__DIR__);
        require_once $pluginRoot . DIRECTORY_SEPARATOR . 'scripts' . DIRECTORY_SEPARATOR . 'build-zip.php';

        $zip1 = $this->tempDir . DIRECTORY_SEPARATOR . 'build-a.zip';
        $zip2 = $this->tempDir . DIRECTORY_SEPARATOR . 'build-b.zip';

        $res1 = \Paymos\Clientexec\Build\buildReleaseArchive($pluginRoot, $zip1);
        $res2 = \Paymos\Clientexec\Build\buildReleaseArchive($pluginRoot, $zip2);

        self::assertSame(Constants::PLUGIN_VERSION, $res1['version']);
        self::assertSame($res1['sha256'], $res2['sha256'], 'Deterministic PKZIP build must produce identical SHA-256');
        self::assertTrue(is_file($zip1));

        // Verify pure-PHP PKZIP central directory entries without requiring ext-zip
        $entries = self::readZipEntryNames($zip1);
        self::assertContains('plugins/gateways/paymos/PluginPaymos.php', $entries);
        self::assertContains('plugins/gateways/paymos/PluginPaymosCallback.php', $entries);
        self::assertContains('plugins/gateways/paymos/callback.php', $entries);
        self::assertContains('plugins/gateways/paymos/src/Constants.php', $entries);
        self::assertContains('plugins/gateways/paymos/src/WebhookProcessor.php', $entries);
        self::assertContains('plugins/gateways/paymos/LICENSE', $entries);

        foreach ($entries as $entry) {
            self::assertFalse(
                preg_match('#(^|/)(tests|vendor|\.github|scripts|dist)(/|$)|(^|/)(composer\.json|phpunit\.xml\.dist|\.gitignore)$#', $entry) === 1,
                "Non-runtime path leaked into ZIP: {$entry}"
            );
        }
    }

    /**
     * Pure-PHP PKZIP 2.0 central directory entry reader (works with or without ext-zip).
     *
     * @return list<string>
     */
    private static function readZipEntryNames(string $zipPath): array
    {
        $bytes = file_get_contents($zipPath);
        self::assertIsString($bytes);
        $len = strlen($bytes);
        self::assertGreaterThan(22, $len);

        // Locate EOCD signature 0x06054b50 from end
        $eocdPos = strrpos($bytes, "PK\x05\x06");
        self::assertNotFalse($eocdPos, 'ZIP archive missing EOCD record');

        $eocd = unpack('Vsig/vdisk/vcdDisk/ventriesDisk/ventriesTotal/VcdSize/VcdOffset/vcommentLen', substr($bytes, $eocdPos, 22));
        self::assertIsArray($eocd);

        $offset = $eocd['cdOffset'];
        $end = $offset + $eocd['cdSize'];
        $names = [];

        while ($offset < $end) {
            $header = unpack(
                'Vsig/vmade/vneed/vflags/vmethod/vmtime/vmdate/Vcrc/Vcomp/Vuncomp/vnameLen/vextraLen/vcommentLen/vdiskStart/vintern/Vextern/VlocalOff',
                substr($bytes, $offset, 46)
            );
            self::assertIsArray($header);
            self::assertSame(0x02014b50, $header['sig']);
            $name = substr($bytes, $offset + 46, $header['nameLen']);
            $names[] = $name;
            $offset += 46 + $header['nameLen'] + $header['extraLen'] + $header['commentLen'];
        }

        return $names;
    }
}
