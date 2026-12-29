<?php

/**
 * Paymos Payments for Clientexec — Security, HTTP Matrix, Reverse Verification,
 * Cross-Environment Isolation & O(N) Redactor Test Suite.
 *
 * @package Paymos\Clientexec\Tests
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec\Tests;

use Paymos\Clientexec\Client;
use Paymos\Clientexec\Constants;
use Paymos\Clientexec\FileStateStore;
use Paymos\Clientexec\PaymosException;
use Paymos\Clientexec\ProblemDetails;
use Paymos\Clientexec\Redactor;
use Paymos\Clientexec\WebhookProcessor;
use Paymos\Clientexec\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class SecurityAndWebhookTest extends TestCase
{
    private const NOW = 1700000000;
    private const SECRET = 'whsec_clientexec_primary_secret_123';
    private const PREV_SECRET = 'whsec_clientexec_previous_secret_456';

    private string $tempDir = '';

    protected function setUp(): void
    {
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

    public function testHttpStatusMatrixAndCharsetContentTypeSupport(): void
    {
        $store = new FileStateStore($this->tempDir);
        $client = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', $this->authoritativeResponder([]));
        $processor = $this->makeProcessor($client, $store);

        // 405 Method Not Allowed
        $r405 = $processor->processHttpRequest('GET', ['Content-Type' => 'application/json'], '{}', static function (): void {});
        self::assertSame(405, $r405['status']);
        self::assertSame('POST', $r405['headers']['Allow'] ?? null);
        self::assertSame(Constants::PROBLEM_CONTENT_TYPE, $r405['headers']['Content-Type']);
        self::assertSame('nosniff', $r405['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $r405['headers']['Cache-Control']);

        // 415 Unsupported Media Type (plain text & gzip content-encoding)
        $r415Plain = $processor->processHttpRequest('POST', ['Content-Type' => 'text/plain'], '{}', static function (): void {});
        self::assertSame(415, $r415Plain['status']);

        $r415Gzip = $processor->processHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'Content-Encoding' => 'gzip'],
            '{}',
            static function (): void {}
        );
        self::assertSame(415, $r415Gzip['status']);

        // application/json; charset=utf-8 MUST BE ALLOWED
        self::assertTrue(WebhookVerifier::hasValidJsonContentType(['Content-Type' => 'application/json; charset=utf-8']));
        self::assertTrue(WebhookVerifier::hasValidJsonContentType(['Content-Type' => 'Application/JSON; charset="UTF-8"']));

        // 413 Payload Too Large (> 1 MiB)
        $oversized = str_repeat('a', Constants::MAX_WEBHOOK_BODY_BYTES + 1);
        $r413 = $processor->processHttpRequest(
            'POST',
            ['Content-Type' => 'application/json; charset=utf-8'],
            $oversized,
            static function (): void {}
        );
        self::assertSame(413, $r413['status']);

        // 400 Invalid UTF-8
        $r400Utf8 = $processor->processHttpRequest(
            'POST',
            ['Content-Type' => 'application/json'],
            "\xFF\xFE",
            static function (): void {}
        );
        self::assertSame(400, $r400Utf8['status']);

        // 400 Missing is_test & non-bool is_test ("false", 0)
        $badPayloads = [
            json_encode([
                'event_id'    => 'evt_no_is_test',
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => ['invoice_id' => 'inv_1'],
            ], JSON_THROW_ON_ERROR),
            json_encode([
                'event_id'    => 'evt_str_is_test',
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => ['invoice_id' => 'inv_1', 'is_test' => 'false'],
            ], JSON_THROW_ON_ERROR),
            json_encode([
                'event_id'    => 'evt_int_is_test',
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => ['invoice_id' => 'inv_1', 'is_test' => 0],
            ], JSON_THROW_ON_ERROR),
            // Duplicate JSON keys rejected with 400
            '{"event_id":"evt_dup","event_id":"evt_dup2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":false}}',
            // Deeply nested JSON (> 32) rejected with 400
            str_repeat('{"a":', 35) . '1' . str_repeat('}', 35),
        ];

        foreach ($badPayloads as $idx => $body) {
            $sig = WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $body);
            $resp = $processor->processHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json; charset=utf-8',
                    'X-Webhook-Signature' => $sig,
                ],
                $body,
                static function (): void {}
            );
            self::assertSame(400, $resp['status'], "Expected 400 for malformed payload index {$idx}");
        }
    }

    public function testUniformZeroOracle401ToleranceZeroAndSecretRotation(): void
    {
        $store = new FileStateStore($this->tempDir);
        $body = json_encode([
            'event_id'    => 'evt_auth_1',
            'event_type'  => 'invoice.confirming',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => ['invoice_id' => 'inv_auth1', 'is_test' => false],
        ], JSON_THROW_ON_ERROR);
        $validSig = WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $body);
        $badSig = WebhookVerifier::buildSignatureHeader('whsec_wrong_secret_999', self::NOW, $body);
        $oldSig = WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW - 600, $body);

        $client = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', $this->authoritativeResponder([]));
        $configured = $this->makeProcessor($client, $store);
        $unconfigured = new WebhookProcessor($client, $store, '', null, 300, static fn(): int => self::NOW, 'prj_live_1', false);

        $cases = [
            $configured->processHttpRequest('POST', ['Content-Type' => 'application/json'], $body, static function (): void {}),
            $configured->processHttpRequest('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => 'bad'], $body, static function (): void {}),
            $configured->processHttpRequest('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $validSig, 'X-Paymos-Signature' => $validSig], $body, static function (): void {}),
            $configured->processHttpRequest('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => [$validSig, $validSig]], $body, static function (): void {}),
            $configured->processHttpRequest('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $badSig], $body, static function (): void {}),
            $configured->processHttpRequest('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $oldSig], $body, static function (): void {}),
            // Unconfigured webhook secret MUST produce byte-for-byte identical 401 (zero oracle)
            $unconfigured->processHttpRequest('POST', ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $validSig], $body, static function (): void {}),
        ];

        $baselineBody = $cases[0]['body'];
        $baselineHeaders = $cases[0]['headers'];
        foreach ($cases as $idx => $res) {
            self::assertSame(401, $res['status'], "Case {$idx} must be 401");
            self::assertSame($baselineBody, $res['body'], "Case {$idx} must have identical zero-oracle body");
            self::assertSame($baselineHeaders, $res['headers'], "Case {$idx} must have identical zero-oracle headers");
        }

        // Tolerance = 0 explicitly allowed (exact timestamp passes, 1s skew fails)
        $zeroTol = new WebhookProcessor($client, $store, self::SECRET, self::PREV_SECRET, 0, static fn(): int => self::NOW, 'prj_live_1', false);
        $skewedSig = WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW - 1, $body);
        $skewedRes = $zeroTol->processHttpRequest(
            'POST',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $skewedSig],
            $body,
            static function (): void {}
        );
        self::assertSame(401, $skewedRes['status']);

        // Previous rotated secret accepted at exact timestamp with tolerance = 0
        $prevSig = WebhookVerifier::buildSignatureHeader(self::PREV_SECRET, self::NOW, $body);
        $okRes = $zeroTol->processHttpRequest(
            'POST',
            ['Content-Type' => 'application/json; charset=utf-8', 'X-Webhook-Signature' => $prevSig],
            $body,
            static function (): void {}
        );
        self::assertSame(200, $okRes['status']);
        self::assertSame('processed', $okRes['outcome']);
    }

    public function testConcurrentClaimReturns409AndFailureReleasesClaim(): void
    {
        $store = new FileStateStore($this->tempDir);
        $body = json_encode([
            'event_id'    => 'evt_concurrency_1',
            'event_type'  => 'invoice.confirming',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => ['invoice_id' => 'inv_c1', 'is_test' => false],
        ], JSON_THROW_ON_ERROR);
        $sig = WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $body);
        $headers = ['Content-Type' => 'application/json; charset=utf-8', 'X-Webhook-Signature' => $sig];

        $client = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', $this->authoritativeResponder([]));
        $processor = $this->makeProcessor($client, $store);

        // Pre-claim event as in_progress -> concurrent delivery receives 409 Conflict
        self::assertSame('claimed', $store->tryClaimEvent('evt_concurrency_1', self::NOW));
        $r409 = $processor->processHttpRequest('POST', $headers, $body, static function (): void {});
        self::assertSame(409, $r409['status']);

        // Release claim -> next run throws inside callback -> returns 500 AND releases claim
        $store->releaseEventClaim('evt_concurrency_1');
        $r500 = $processor->processHttpRequest('POST', $headers, $body, static function (): void {
            throw new \RuntimeException('Transient database failure');
        });
        self::assertSame(500, $r500['status']);
        self::assertNull($store->getEventRecord('evt_concurrency_1'), 'Failed processing MUST release event claim');

        // Retry now succeeds cleanly and commits processed status
        $r200 = $processor->processHttpRequest('POST', $headers, $body, static function (): void {});
        self::assertSame(200, $r200['status']);
        self::assertSame('processed', $store->getEventRecord('evt_concurrency_1')['status'] ?? null);
    }

    public function testCrossEnvironmentAndReverseVerificationMismatchReturn200ManualReviewAndCommitDedup(): void
    {
        $store = new FileStateStore($this->tempDir);
        $store->saveOrderAttempt('ce-inv-500', [
            'order_id'   => '500',
            'invoice_id' => 'inv_500',
            'is_test'    => false,
            'project_id' => 'prj_live_1',
            'amount'     => '49.99',
            'currency'   => 'USD',
            'status'     => 'awaiting_client',
        ]);

        $getCalls = 0;
        $transport = static function (string $method, string $url) use (&$getCalls): array {
            $getCalls++;

            return [
                'status' => 200,
                'body'   => json_encode([
                    'invoice_id' => 'inv_500',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => [
                        'external_id' => 'ce-inv-500',
                        'amount'      => '10.00', // Tampered/mismatched amount!
                        'currency'    => 'USD',
                    ],
                ], JSON_THROW_ON_ERROR),
            ];
        };

        $liveClient = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', $transport);
        $processor = $this->makeProcessor($liveClient, $store);

        // 1. Sandbox webhook (is_test = true) arriving at LIVE gateway -> 200 + manual_review + dedup, NO settlement
        $sandboxBody = json_encode([
            'event_id'    => 'evt_cross_env_1',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_500',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $actions = [];
        $resCross = $processor->processHttpRequest(
            'POST',
            [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $sandboxBody),
            ],
            $sandboxBody,
            static function (array $ctx) use (&$actions): void {
                $actions[] = $ctx['action'];
            }
        );

        self::assertSame(200, $resCross['status']);
        self::assertSame('manual_review', $resCross['outcome']);
        self::assertSame(['manual_review'], $actions);
        self::assertSame('processed', $store->getEventRecord('evt_cross_env_1')['status'] ?? null);
        $orderAfter = $store->findOrderAttempt('ce-inv-500');
        self::assertTrue($orderAfter['manual_review'] ?? false);
        self::assertSame('awaiting_client', $orderAfter['status'] ?? null);

        // 2. Live webhook where reverse-verification GET returns mismatched amount -> GET called, 200 + manual_review + dedup
        $liveBody = json_encode([
            'event_id'    => 'evt_rev_mismatch_1',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_500',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $actions2 = [];
        $resMismatch = $processor->processHttpRequest(
            'POST',
            [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $liveBody),
            ],
            $liveBody,
            static function (array $ctx) use (&$actions2): void {
                $actions2[] = $ctx['action'];
            }
        );

        self::assertSame(1, $getCalls, 'Reverse-verification GET /v1/invoices/{id} must execute');
        self::assertSame(200, $resMismatch['status']);
        self::assertSame('manual_review', $resMismatch['outcome']);
        self::assertSame(['manual_review'], $actions2);
        self::assertSame('processed', $store->getEventRecord('evt_rev_mismatch_1')['status'] ?? null);
        self::assertSame('awaiting_client', $store->findOrderAttempt('ce-inv-500')['status'] ?? null);

        // 3. Reverse-verification status mismatch (GET returns awaiting_payment while webhook says paid)
        $statusMismatchClient = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', static fn(): array => [
            'status' => 200,
            'body'   => json_encode([
                'invoice_id' => 'inv_500',
                'project_id' => 'prj_live_1',
                'status'     => 'awaiting_payment',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'USD'],
            ], JSON_THROW_ON_ERROR),
        ]);
        $statusProcessor = $this->makeProcessor($statusMismatchClient, $store);
        $statusBody = json_encode([
            'event_id'    => 'evt_rev_status_mismatch',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_500',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $resStatus = $statusProcessor->processHttpRequest(
            'POST',
            [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $statusBody),
            ],
            $statusBody,
            static function (): void {}
        );
        self::assertSame(200, $resStatus['status']);
        self::assertSame('manual_review', $resStatus['outcome']);
        self::assertSame('awaiting_client', $store->findOrderAttempt('ce-inv-500')['status'] ?? null);

        // 4. Stored order was created in sandbox (is_test=true), gateway is now live, webhook has is_test=false -> blocked via order.is_test mismatch
        $store->saveOrderAttempt('ce-inv-501', [
            'order_id'   => '501',
            'invoice_id' => 'inv_501',
            'is_test'    => true,
            'project_id' => 'prj_live_1',
            'amount'     => '15.00',
            'currency'   => 'USD',
            'status'     => 'awaiting_client',
        ]);
        $orderMismatchBody = json_encode([
            'event_id'    => 'evt_order_env_mismatch',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id' => 'inv_501',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-501', 'amount' => '15.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $resOrderEnv = $processor->processHttpRequest(
            'POST',
            [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $orderMismatchBody),
            ],
            $orderMismatchBody,
            static function (): void {}
        );
        self::assertSame(200, $resOrderEnv['status']);
        self::assertSame('manual_review', $resOrderEnv['outcome']);
        self::assertTrue($store->findOrderAttempt('ce-inv-501')['manual_review'] ?? false);
        self::assertSame('awaiting_client', $store->findOrderAttempt('ce-inv-501')['status'] ?? null);

        // 5. Reverse-verification mismatches for project_id, currency, and non-bool is_test
        $mismatchVariants = [
            'project_id' => [
                'invoice_id' => 'inv_500',
                'project_id' => 'prj_foreign_999',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'USD'],
            ],
            'currency' => [
                'invoice_id' => 'inv_500',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
                'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'EUR'],
            ],
            'non_bool_is_test' => [
                'invoice_id' => 'inv_500',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => 'false',
                'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'USD'],
            ],
        ];
        foreach ($mismatchVariants as $label => $remoteInvoice) {
            $c = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', static fn(): array => [
                'status' => 200,
                'body'   => json_encode($remoteInvoice, JSON_THROW_ON_ERROR),
            ]);
            $p = $this->makeProcessor($c, $store);
            $b = json_encode([
                'event_id'    => 'evt_rev_var_' . $label,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => 'inv_500',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'ce-inv-500', 'amount' => '49.99', 'currency' => 'USD'],
                ],
            ], JSON_THROW_ON_ERROR);
            $r = $p->processHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $b),
                ],
                $b,
                static function (): void {}
            );
            self::assertSame(200, $r['status'], "Variant {$label} must return 200");
            self::assertSame('manual_review', $r['outcome'], "Variant {$label} must enter manual_review");
        }
    }

    public function testAllFiveTerminalInvoiceEventsTriggerReverseVerificationAndRefundWebhookParsesWirePaths(): void
    {
        $store = new FileStateStore($this->tempDir);

        foreach (Constants::TERMINAL_INVOICE_WEBHOOK_EVENTS as $idx => $eventType) {
            $status = substr($eventType, strlen('invoice.'));
            $invId = 'inv_term_' . $idx;
            $extId = 'ce-inv-term-' . $idx;
            $store->saveOrderAttempt($extId, [
                'order_id'   => 'term-' . $idx,
                'invoice_id' => $invId,
                'is_test'    => true,
                'project_id' => 'prj_test_1',
                'amount'     => '25.00',
                'currency'   => 'USD',
                'status'     => 'awaiting_client',
            ]);

            $getCalled = 0;
            $sandboxClient = $this->makeClient('pk_test_k1', 'sk_test_s1', 'prj_test_1', static function (string $method, string $url) use (&$getCalled, $invId, $status, $extId): array {
                if ($method === 'GET' && str_ends_with($url, '/v1/invoices/' . $invId)) {
                    $getCalled++;
                }

                return [
                    'status' => 200,
                    'body'   => json_encode([
                        'invoice_id' => $invId,
                        'project_id' => 'prj_test_1',
                        'status'     => $status,
                        'is_test'    => true,
                        'order'      => ['external_id' => $extId, 'amount' => '25.00', 'currency' => 'USD'],
                    ], JSON_THROW_ON_ERROR),
                ];
            });

            $processor = $this->makeProcessor($sandboxClient, $store);
            $body = json_encode([
                'event_id'    => 'evt_term_' . $idx,
                'event_type'  => $eventType,
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => $invId,
                    'project_id' => 'prj_test_1',
                    'status'     => $status,
                    'is_test'    => true,
                    'order'      => ['external_id' => $extId, 'amount' => '25.00', 'currency' => 'USD'],
                ],
            ], JSON_THROW_ON_ERROR);
            $res = $processor->processHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json; charset=utf-8',
                    'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $body),
                ],
                $body,
                static function (): void {}
            );

            self::assertSame(200, $res['status'], $eventType);
            self::assertSame('processed', $res['outcome'], $eventType);
            self::assertSame(1, $getCalled, "Terminal event {$eventType} must execute GET reverse-verification");
            self::assertSame($status, $store->findOrderAttempt($extId)['status'] ?? null, $eventType);
        }

        // Withdrawal refund wire paths (data.external_order_id, data.amount, data.currency, data.type === 'refund')
        $refundCaptured = null;
        $liveClient = $this->makeClient('pk_live_k1', 'sk_live_s1', 'prj_live_1', $this->authoritativeResponder([]));
        $liveProcessor = $this->makeProcessor($liveClient, $store);
        $refundBody = json_encode([
            'event_id'    => 'evt_wdr_refund_1',
            'event_type'  => 'withdrawal.completed',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'withdrawal_id'     => 'wdr_99',
                'invoice_id'        => 'inv_ref_99',
                'external_order_id' => 'ce-refund-99-full',
                'amount'            => '19.50',
                'currency'          => 'USDT',
                'type'              => 'refund',
                'status'            => 'completed',
                'project_id'        => 'prj_live_1',
                'is_test'           => false,
            ],
        ], JSON_THROW_ON_ERROR);
        $resRef = $liveProcessor->processHttpRequest(
            'POST',
            [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $refundBody),
            ],
            $refundBody,
            static function (array $ctx) use (&$refundCaptured): void {
                $refundCaptured = $ctx;
            }
        );
        self::assertSame(200, $resRef['status']);
        self::assertNotNull($refundCaptured);
        self::assertSame('refund_update', $refundCaptured['action']);
        self::assertSame('ce-refund-99-full', $refundCaptured['external_order_id']);
        self::assertSame('19.50', $refundCaptured['amount']);
        self::assertSame('USDT', $refundCaptured['currency']);
        self::assertTrue($refundCaptured['is_refund']);
    }

    public function testReverseVerifyNonTransient4xxCommitsManualReview200WhileTransient5xxAnd429ReleaseClaim500(): void
    {
        $store = new FileStateStore($this->tempDir);
        $store->saveOrderAttempt('ce-inv-600', [
            'order_id'   => '600',
            'invoice_id' => 'inv_600',
            'is_test'    => false,
            'project_id' => 'prj_live_1',
            'amount'     => '35.00',
            'currency'   => 'USD',
            'status'     => 'awaiting_client',
        ]);

        // Non-transient 4xx (400, 403, 404, 410) -> 200 + manual_review + committed dedup (no 16h retry storm)
        foreach ([400, 403, 404, 410] as $httpStatus) {
            $eventId = 'evt_rev_4xx_' . $httpStatus;
            $client4xx = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', static fn(): array => [
                'status' => $httpStatus,
                'body'   => json_encode([
                    'type'   => 'about:blank',
                    'title'  => 'Client Error',
                    'status' => $httpStatus,
                    'code'   => 'not_found',
                    'detail' => 'Invoice not found.',
                ], JSON_THROW_ON_ERROR),
            ]);
            $processor = $this->makeProcessor($client4xx, $store);
            $body = json_encode([
                'event_id'    => $eventId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => 'inv_600',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'ce-inv-600', 'amount' => '35.00', 'currency' => 'USD'],
                ],
            ], JSON_THROW_ON_ERROR);

            $actions = [];
            $res = $processor->processHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json; charset=utf-8',
                    'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $body),
                ],
                $body,
                static function (array $ctx) use (&$actions): void {
                    $actions[] = $ctx['action'];
                }
            );

            self::assertSame(200, $res['status'], "Reverse-verify HTTP {$httpStatus} must return 200 OK");
            self::assertSame('manual_review', $res['outcome'], "Reverse-verify HTTP {$httpStatus} must enter manual_review");
            self::assertSame(['manual_review'], $actions);
            self::assertSame('processed', $store->getEventRecord($eventId)['status'] ?? null, "Event {$eventId} must be committed");
            self::assertSame('awaiting_client', $store->findOrderAttempt('ce-inv-600')['status'] ?? null);
        }

        // Transient 503 and 429 -> 500 + claim released so delivery can retry cleanly
        foreach ([503, 429] as $transientStatus) {
            $eventId = 'evt_rev_transient_' . $transientStatus;
            $clientTransient = new Client(
                'pk_live_key1',
                'sk_live_sec1',
                'prj_live_1',
                Constants::API_BASE_URL,
                15,
                static fn(): array => [
                    'status' => $transientStatus,
                    'body'   => json_encode([
                        'type'   => 'about:blank',
                        'title'  => 'Transient Error',
                        'status' => $transientStatus,
                        'code'   => $transientStatus === 429 ? 'rate_limit' : 'unavailable',
                        'detail' => 'Temporarily unavailable.',
                    ], JSON_THROW_ON_ERROR),
                ],
                static fn(): int => self::NOW,
                false,
                0
            );
            $processor = $this->makeProcessor($clientTransient, $store);
            $body = json_encode([
                'event_id'    => $eventId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => 'inv_600',
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => ['external_id' => 'ce-inv-600', 'amount' => '35.00', 'currency' => 'USD'],
                ],
            ], JSON_THROW_ON_ERROR);

            $res = $processor->processHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json; charset=utf-8',
                    'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $body),
                ],
                $body,
                static function (): void {}
            );

            self::assertSame(500, $res['status'], "Transient reverse-verify HTTP {$transientStatus} must return 500");
            self::assertNull($store->getEventRecord($eventId), "Transient reverse-verify HTTP {$transientStatus} must release claim");
        }
    }

    public function testReverseVerifyRejectsUnsupportedCurrencyAndNonPositiveOrScientificAmountsWhenOrderNotStored(): void
    {
        $store = new FileStateStore($this->tempDir);

        // Case F: $order === null and GET /v1/invoices/inv_f1 returns unsupported currency "XYZ" or bad amounts
        $invalidCases = [
            'unsupported_currency_xyz' => ['inv_f1', 'ce-inv-f1', '10.00', 'XYZ'],
            'scientific_amount_1e2'    => ['inv_f2', 'ce-inv-f2', '1e2', 'USD'],
            'zero_amount'              => ['inv_f3', 'ce-inv-f3', '0', 'USD'],
            'zero_decimal_amount'      => ['inv_f4', 'ce-inv-f4', '0.00', 'USD'],
            'negative_amount'          => ['inv_f5', 'ce-inv-f5', '-10.00', 'USD'],
            'empty_amount'             => ['inv_f6', 'ce-inv-f6', '', 'USD'],
        ];

        foreach ($invalidCases as $label => [$invId, $extId, $amount, $currency]) {
            self::assertNull($store->findOrderAttempt($extId), 'Precondition: order must not exist in store');

            $client = $this->makeClient('pk_live_key1', 'sk_live_sec1', 'prj_live_1', static fn(): array => [
                'status' => 200,
                'body'   => json_encode([
                    'invoice_id' => $invId,
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => [
                        'external_id' => $extId,
                        'amount'      => $amount,
                        'currency'    => $currency,
                    ],
                ], JSON_THROW_ON_ERROR),
            ]);
            $processor = $this->makeProcessor($client, $store);

            $eventId = 'evt_v6_' . $label;
            $body = json_encode([
                'event_id'    => $eventId,
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::NOW,
                'data'        => [
                    'invoice_id' => $invId,
                    'project_id' => 'prj_live_1',
                    'status'     => 'paid',
                    'is_test'    => false,
                    'order'      => [
                        'external_id' => $extId,
                        'amount'      => $amount,
                        'currency'    => $currency,
                    ],
                ],
            ], JSON_THROW_ON_ERROR);

            $actions = [];
            $res = $processor->processHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json; charset=utf-8',
                    'X-Webhook-Signature' => WebhookVerifier::buildSignatureHeader(self::SECRET, self::NOW, $body),
                ],
                $body,
                static function (array $ctx) use (&$actions): void {
                    $actions[] = $ctx['action'];
                }
            );

            self::assertSame(200, $res['status'], "Case {$label} must return 200 OK");
            self::assertSame('manual_review', $res['outcome'], "Case {$label} must enter manual_review");
            self::assertSame(['manual_review'], $actions, "Case {$label} must never settle");
            self::assertSame('processed', $store->getEventRecord($eventId)['status'] ?? null, "Case {$label} must commit dedup");
            self::assertTrue($store->findOrderAttempt($extId)['manual_review'] ?? false, "Case {$label} must flag manual_review");
        }
    }

    public function testFileStateStoreRejectsSymlinksAndAvoidsPredictableTmpDefault(): void
    {
        // Default storage path must NOT be predictable world-writable sys_get_temp_dir()/paymos-clientexec
        $defaultStore = new FileStateStore();
        $defaultPath = $defaultStore->getFilePath();
        $predictableTmp = rtrim(sys_get_temp_dir(), "\\/") . DIRECTORY_SEPARATOR . 'paymos-clientexec';
        self::assertStringNotContainsString($predictableTmp, $defaultPath);
        self::assertMatchesRegularExpression('/\.paymos-state-[0-9a-f]{16}/', $defaultPath);

        // Deterministic symlink rejection for state file
        $fileStore = new FileStateStore(
            $this->tempDir,
            300,
            fn(string $path): bool => $path === ($this->tempDir . DIRECTORY_SEPARATOR . FileStateStore::DEFAULT_FILENAME)
        );
        try {
            $fileStore->tryClaimEvent('evt_sym_file', self::NOW);
            self::fail('Expected RuntimeException when state file is a symlink');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('symbolic link', $e->getMessage());
        }

        // Deterministic symlink rejection for state directory
        $dirStore = new FileStateStore(
            $this->tempDir,
            300,
            fn(string $path): bool => $path === $this->tempDir
        );
        try {
            $dirStore->tryClaimEvent('evt_sym_dir', self::NOW);
            self::fail('Expected RuntimeException when state directory is a symlink');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('symbolic link', $e->getMessage());
        }

        // When OS allows creating symlinks (Linux CI / elevated Windows), verify real OS symlink rejection too
        $realTarget = $this->tempDir . DIRECTORY_SEPARATOR . 'real-target.json';
        $realLink = $this->tempDir . DIRECTORY_SEPARATOR . 'linked-state.json';
        file_put_contents($realTarget, '{}');
        if (@symlink($realTarget, $realLink)) {
            try {
                $realStore = FileStateStore::fromFilePath($realLink);
                try {
                    $realStore->tryClaimEvent('evt_real_sym', self::NOW);
                    self::fail('Expected RuntimeException for real OS symlink state file');
                } catch (\RuntimeException $e) {
                    self::assertStringContainsString('symbolic link', $e->getMessage());
                }
            } finally {
                @unlink($realLink);
            }
        }
    }

    public function testLinearRedactorMasksAllPaymosSecretsWithoutLeakingOrBacktracking(): void
    {
        $raw = implode(' ', [
            'pk_live_123456',
            'pk_test_abcdef',
            'rk_live_789012',
            'rk_test_fedcba',
            'sk_live_secretA',
            'sk_test_secretB',
            'rs_live_payoutC',
            'rs_test_payoutD',
            'whsec_webhookE',
            'wgt_widgetF',
            'Authorization: HMAC-SHA256 pk_live_abc:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
            'v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
            'encoded=sk%5Flive%5Fhidden999',
        ]);

        $redacted = Redactor::redactSecrets($raw);
        foreach (['123456', 'abcdef', '789012', 'fedcba', 'secretA', 'secretB', 'payoutC', 'payoutD', 'webhookE', 'widgetF', 'AS+pbf8', '8f62822925', 'hidden999'] as $needle) {
            self::assertStringNotContainsString($needle, $redacted, "Secret fragment {$needle} leaked");
        }

        // Preserves normal prose and already-masked keys
        self::assertSame('Basic authentication failed for pk_test_****', Redactor::redactSecrets('Basic authentication failed for pk_test_****'));

        // Adversarial O(N) performance check
        $adversarial = str_repeat('Basic+foo!+', 2000) . '="';
        $start = microtime(true);
        Redactor::redactSecrets($adversarial);
        $elapsed = microtime(true) - $start;
        self::assertLessThan(1.0, $elapsed, 'Redactor must run in linear O(N) time');

        // PaymosException and ProblemDetails never leak secrets
        $upstreamBody = json_encode([
            'title'  => 'Unauthorized',
            'status' => 401,
            'code'   => 'authentication',
            'detail' => 'Rejected sk_live_topsecret999 and whsec_hooksecret888',
        ], JSON_THROW_ON_ERROR);
        $problem = ProblemDetails::fromUpstream(401, $upstreamBody, ['sk_live_topsecret999', 'whsec_hooksecret888']);
        $ex = new PaymosException($problem);
        self::assertStringNotContainsString('topsecret999', $ex->getMessage());
        self::assertStringNotContainsString('hooksecret888', $ex->getMessage());
        self::assertStringNotContainsString('topsecret999', $problem->toJson());
    }

    /**
     * @param array<string, mixed> $invoiceResponse
     */
    private function authoritativeResponder(array $invoiceResponse): callable
    {
        return static fn(string $method, string $url): array => [
            'status' => 200,
            'body'   => json_encode($invoiceResponse ?: ['status' => 'paid'], JSON_THROW_ON_ERROR),
        ];
    }

    private function makeClient(string $key, string $secret, string $projectId, callable $transport): Client
    {
        return new Client($key, $secret, $projectId, Constants::API_BASE_URL, 15, $transport, static fn(): int => self::NOW);
    }

    private function makeProcessor(Client $client, FileStateStore $store): WebhookProcessor
    {
        return new WebhookProcessor(
            $client,
            $store,
            self::SECRET,
            self::PREV_SECRET,
            300,
            static fn(): int => self::NOW,
            $client->getProjectId(),
            $client->isSandbox()
        );
    }
}
