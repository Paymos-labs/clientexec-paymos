<?php

/**
 * Paymos Payments for Clientexec — 20/20 Conformance Vectors, Catalog & Protocol Invariants Test Suite.
 *
 * @package Paymos\Clientexec\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec\Tests;

use InvalidArgumentException;
use Paymos\Clientexec\Client;
use Paymos\Clientexec\Constants;
use Paymos\Clientexec\ProblemDetails;
use Paymos\Clientexec\Redactor;
use Paymos\Clientexec\Signer;
use Paymos\Clientexec\WebhookVerifier;
use PHPUnit\Framework\TestCase;

final class ConformanceVectorsTest extends TestCase
{
    private const EXPECTED_CONTRACT_LF_SHA256 = 'd1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975';

    /** @var array<string, mixed> */
    private static array $contract = [];

    public static function setUpBeforeClass(): void
    {
        $path = __DIR__ . DIRECTORY_SEPARATOR . 'fixtures' . DIRECTORY_SEPARATOR . 'contract.json';
        $raw = file_get_contents($path);
        self::assertIsString($raw, 'contract.json fixture must be readable');
        $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::$contract = $decoded;
    }

    public function testContractFixtureLfSha256MatchesPinnedDigest(): void
    {
        $path = __DIR__ . DIRECTORY_SEPARATOR . 'fixtures' . DIRECTORY_SEPARATOR . 'contract.json';
        $raw = file_get_contents($path);
        self::assertIsString($raw);
        $normalized = str_replace("\r\n", "\n", $raw);
        self::assertSame(
            self::EXPECTED_CONTRACT_LF_SHA256,
            hash('sha256', $normalized),
            'tests/fixtures/contract.json LF SHA-256 must match pinned SDK conformance digest'
        );
    }

    public function testAllTwentyConformanceCryptoVectorsPass(): void
    {
        $vectors = self::$contract['vectors'];
        $verifiedCount = 0;

        // Vector 1: POST with JSON body signing
        $post = $vectors['post_signing'];
        $signedPost = Signer::signRequest(
            $post['api_key'],
            $post['api_secret'],
            $post['timestamp'],
            $post['method'],
            $post['path'],
            $post['query'],
            $post['body']
        );
        self::assertSame($post['body_sha256'], $signedPost['body_hash']);
        self::assertSame($post['signature'], $signedPost['signature']);
        self::assertSame($post['authorization'], $signedPost['authorization']);
        $verifiedCount++;

        // Vector 2: POST with empty body (body hash MUST be "", never sha256(""))
        $emptyPost = $vectors['post_empty_body_signing'];
        $signedEmpty = Signer::signRequest(
            $emptyPost['api_key'],
            $emptyPost['api_secret'],
            $emptyPost['timestamp'],
            $emptyPost['method'],
            $emptyPost['path'],
            $emptyPost['query'],
            $emptyPost['body']
        );
        self::assertSame('', $signedEmpty['body_hash']);
        self::assertNotSame(hash('sha256', ''), $signedEmpty['body_hash']);
        self::assertSame($emptyPost['signature'], $signedEmpty['signature']);
        self::assertSame($emptyPost['authorization'], $signedEmpty['authorization']);
        $verifiedCount++;

        // Vector 3: GET with RFC 3986 encode-before-sort repeated query parameters
        $getQuery = $vectors['get_query_signing'];
        $canonicalQuery = Signer::canonicalizeQuery([
            'status'     => ['paid_over', 'paid'],
            'project_id' => 'prj/a',
            'limit'      => 50,
        ]);
        self::assertSame($getQuery['query'], $canonicalQuery);
        $signedGet = Signer::signRequest(
            $getQuery['api_key'],
            $getQuery['api_secret'],
            $getQuery['timestamp'],
            $getQuery['method'],
            $getQuery['path'],
            $canonicalQuery,
            $getQuery['body']
        );
        self::assertSame('', $signedGet['body_hash']);
        self::assertSame($getQuery['signature'], $signedGet['signature']);
        $verifiedCount++;

        // Vector 4: Dual-v1 webhook signature verification
        $wh = $vectors['webhook'];
        self::assertSame(
            $wh['signature'],
            WebhookVerifier::signPayload($wh['secret'], $wh['timestamp'], $wh['raw_body'])
        );
        $whResult = WebhookVerifier::verifyDetailed(
            $wh['raw_body'],
            $wh['header'],
            $wh['secret'],
            null,
            $wh['tolerance_seconds'],
            $wh['now']
        );
        self::assertTrue($whResult['valid']);
        self::assertSame(1, $whResult['matched_index']);
        self::assertSame(2, $whResult['signature_count']);
        $verifiedCount++;

        // Vectors 5..20: All 16 TON webhook vectors (raw, friendly, v1, v2)
        $tonSuite = $vectors['ton_webhooks'];
        self::assertCount(16, $tonSuite['vectors']);
        foreach ($tonSuite['vectors'] as $tonVec) {
            $decoded = WebhookVerifier::verifyAndDecode(
                $tonVec['raw_body'],
                $tonVec['header'],
                $tonSuite['secret'],
                null,
                300,
                $tonSuite['now'],
                [1, 2]
            );
            self::assertSame($tonVec['event_id'], $decoded['event_id'], $tonVec['name']);
            self::assertSame($tonVec['event_type'], $decoded['event_type'], $tonVec['name']);
            self::assertSame($tonVec['version'], $decoded['version'], $tonVec['name']);

            foreach ($tonVec['expect'] as $assertion) {
                $cursor = $decoded['data'];
                foreach ($assertion['path'] as $segment) {
                    self::assertIsArray($cursor, $tonVec['name']);
                    self::assertArrayHasKey($segment, $cursor, $tonVec['name'] . '.' . $segment);
                    $cursor = $cursor[$segment];
                }
                self::assertSame($assertion['value'], $cursor, $tonVec['name'] . ':' . implode('.', $assertion['path']));
            }
            $verifiedCount++;
        }

        self::assertSame(20, $verifiedCount, 'All 20/20 conformance vectors must pass');
    }

    public function testProblemDetailsAndWirePayloadVectorsMatchContract(): void
    {
        $problems = self::$contract['vectors']['problem_details'];

        $flat = ProblemDetails::fromUpstream(409, json_encode($problems['flat'], JSON_THROW_ON_ERROR));
        self::assertSame(409, $flat->getStatus());
        self::assertSame('conflict', $flat->getCode());
        self::assertSame('client_request_id', $flat->getField());
        self::assertSame('about:blank', $flat->getType());

        $multi = ProblemDetails::fromUpstream(400, json_encode($problems['multi'], JSON_THROW_ON_ERROR));
        self::assertSame(400, $multi->getStatus());
        self::assertSame('validation_failed', $multi->getCode());
        self::assertCount(1, $multi->getFieldErrors());
        self::assertSame('address', $multi->getFieldErrors()[0]['field']);

        $fee = ProblemDetails::fromUpstream(409, json_encode($problems['withdrawal_fee_exceeded'], JSON_THROW_ON_ERROR));
        self::assertSame('withdrawal_fee_exceeded', $fee->getCode());
        self::assertSame('1.7', $fee->getExtensions()['actual_fee']);
        self::assertSame('1.0', $fee->getExtensions()['max_fee']);

        $idem = ProblemDetails::fromUpstream(409, json_encode($problems['withdrawal_idempotency_conflict'], JSON_THROW_ON_ERROR));
        self::assertSame('withdrawal_idempotency_conflict', $idem->getCode());
        self::assertSame('wdr_74BPZFhr9qy9Uz2fbRkdJX', $idem->getExtensions()['existing_withdrawal_id']);
        self::assertSame(['amount', 'network'], $idem->getExtensions()['conflicting_fields']);

        // Invoices products[] wire payloads
        $client = new Client('pk_test_demo', 'sk_test_demo', 'prj_1');
        $invVectors = self::$contract['vectors']['invoices'];

        $singleBuilt = $client->buildInvoicePayload($invVectors['create_single_product']['body']);
        self::assertSame('47.00', $singleBuilt['amount']);
        self::assertCount(1, $singleBuilt['products']);
        self::assertSame('Studio Pro', $singleBuilt['products'][0]['title']);

        $multiBuilt = $client->buildInvoicePayload($invVectors['create_multi_product']['body']);
        self::assertCount(2, $multiBuilt['products']);
        self::assertArrayNotHasKey('description', $multiBuilt['products'][1]);

        $legacyBuilt = $client->buildInvoicePayload($invVectors['legacy_without_products']['body']);
        self::assertArrayNotHasKey('products', $legacyBuilt);

        $nullBuilt = $client->buildInvoicePayload($invVectors['null_products']['body']);
        self::assertArrayNotHasKey('products', $nullBuilt);

        // Refund forbidden fields rejected
        foreach (self::$contract['vectors']['refunds']['create']['rejected_fields'] as $forbiddenField) {
            try {
                $client->createRefund('inv_74BPZFhr9qy9Uz2fbRkdJX', 'full', 'refund-1', [$forbiddenField => '1']);
                self::fail("Expected rejection of forbidden refund field {$forbiddenField}");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }
    }

    public function testCanonicalCatalogMatchesPaymosSpecification(): void
    {
        // Version-agnostic semver assertion (works cleanly across stamped releases)
        self::assertMatchesRegularExpression('/\A\d+\.\d+\.\d+\z/', Constants::PLUGIN_VERSION);
        self::assertSame('paymos-clientexec/' . Constants::PLUGIN_VERSION, Constants::userAgent());
        self::assertSame('https://api.paymos.io', Constants::API_BASE_URL);
        self::assertSame(1048576, Constants::MAX_WEBHOOK_BODY_BYTES);
        self::assertSame(1048576, Constants::MAX_API_RESPONSE_BYTES);
        self::assertSame(32, Constants::MAX_JSON_DEPTH);

        // 4 stablecoins strictly separated from gold-backed XAUT
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Constants::STABLECOIN_ASSETS);
        self::assertSame(['XAUT'], Constants::GOLD_BACKED_ASSETS);
        self::assertTrue(Constants::isStablecoin('USDT'));
        self::assertFalse(Constants::isStablecoin('XAUT'));
        self::assertTrue(Constants::isGoldBackedAsset('XAUT'));
        self::assertSame(2, Constants::currencyDecimals('USDT'));
        self::assertSame(6, Constants::currencyDecimals('XAUT'));
        self::assertSame('gold_backed', Constants::assetKind('XAUT'));

        // 13 deposit networks vs 11 withdrawal networks (NEAR and SUI are deposit-only)
        self::assertCount(13, Constants::DEPOSIT_NETWORKS);
        self::assertCount(11, Constants::WITHDRAWAL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Constants::DEPOSIT_ONLY_NETWORKS);
        self::assertTrue(Constants::isDepositNetwork('NEAR'));
        self::assertTrue(Constants::isDepositNetwork('SUI'));
        self::assertFalse(Constants::isWithdrawalNetwork('NEAR'));
        self::assertFalse(Constants::isWithdrawalNetwork('SUI'));
        self::assertTrue(Constants::isDepositOnlyNetwork('NEAR'));
        self::assertTrue(Constants::isDepositOnlyNetwork('SUI'));

        // Exact 45 ISO 4217 fiats: 4x0dp, 2x3dp, 39x2dp
        self::assertCount(45, Constants::FIAT_DECIMALS);
        $zeroDp = array_keys(array_filter(Constants::FIAT_DECIMALS, static fn(int $dp): bool => $dp === 0));
        $threeDp = array_keys(array_filter(Constants::FIAT_DECIMALS, static fn(int $dp): bool => $dp === 3));
        $twoDp = array_keys(array_filter(Constants::FIAT_DECIMALS, static fn(int $dp): bool => $dp === 2));
        self::assertSame(['JPY', 'KRW', 'VND', 'CLP'], $zeroDp);
        self::assertSame(['BHD', 'KWD'], $threeDp);
        self::assertCount(39, $twoDp);
        self::assertFalse(Constants::isSupportedCurrency('BTC'));
        self::assertFalse(Constants::isSupportedCurrency('ETH'));
        self::assertFalse(Constants::isSupportedCurrency('XYZ'));

        // Amount formatting respects 0dp, 2dp, 3dp, 6dp
        self::assertSame('1500', Client::formatAmountForCurrency(1500, 'JPY'));
        self::assertSame('12.500', Client::formatAmountForCurrency('12.5', 'KWD'));
        self::assertSame('10.00', Client::formatAmountForCurrency(10, 'USD'));
        self::assertSame('0.125000', Client::formatAmountForCurrency('0.125', 'XAUT'));

        // Exact 9 InvoiceStatuses (NO paid_late), cancellable ['awaiting_client'], 5 terminals, 18 webhook events
        self::assertCount(9, Constants::INVOICE_STATUSES);
        self::assertNotContains('paid_late', Constants::INVOICE_STATUSES);
        self::assertSame(['awaiting_client'], Constants::CANCELLABLE_INVOICE_STATUSES);
        self::assertCount(5, Constants::TERMINAL_INVOICE_STATUSES);
        self::assertCount(18, Constants::WEBHOOK_EVENT_TYPES);
        self::assertContains('invoice.paid_late', Constants::WEBHOOK_EVENT_TYPES);
    }

    public function testRoutePolicyKeyValidationAndPaymentUrlAllowlistRejectUnsafeInputs(): void
    {
        // Widget keys rejected
        try {
            Redactor::classifyApiKey('wgt_public_abc123');
            self::fail('Expected wgt_* key rejection');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // Cross-environment key/secret pair rejected
        try {
            Redactor::validateCredentialPair('pk_live_abc', 'sk_test_xyz');
            self::fail('Expected live/test credential mismatch rejection');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // Payout key rk_* rejected on invoice routes
        try {
            Signer::signRequest('rk_live_payout', 'sk_live_secret', 1700000000, 'POST', '/v1/invoices', '', '{"amount":"10.00"}');
            self::fail('Expected rk_* rejection on /v1/invoices');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // Unsigned /v1/time (raw and encoded) must never be signed
        self::assertTrue(Signer::isUnsignedRoute('/v1/time'));
        self::assertTrue(Signer::isUnsignedRoute('/v1/%74ime'));
        try {
            Signer::signRequest('pk_test_key', 'sk_test_secret', 1700000000, 'GET', '/v1/time');
            self::fail('Expected refusal to sign /v1/time');
        } catch (InvalidArgumentException) {
            self::assertTrue(true);
        }

        // Path traversal & matrix parameters rejected across 6 decode passes
        foreach (['/v1/invoices/../balances', '/v1/invoices/%2e%2e/balances', '/v1/invoices;jsessionid=1', '/v1/invoices%3Bfoo', '/v1/invoices%253Bfoo'] as $badPath) {
            try {
                Signer::validateApiPath($badPath);
                self::fail("Expected rejection of path {$badPath}");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        // Valid Hosted Checkout URLs (including optional safe ?returnUrl=...)
        self::assertSame(
            'https://checkout.paymos.io/invoice/inv_123',
            Client::validatePaymentUrl('https://checkout.paymos.io/invoice/inv_123', 'inv_123')
        );
        self::assertSame(
            'https://pay.paymos.io/i/inv_123',
            Client::validatePaymentUrl('https://pay.paymos.io/i/inv_123', 'inv_123')
        );
        $withReturn = Client::appendReturnUrl(
            'https://checkout.paymos.io/invoice/inv_123',
            'inv_123',
            'https://billing.example.com/index.php?fuse=billing&view=invoice'
        );
        self::assertStringContainsString('?returnUrl=https%3A%2F%2Fbilling.example.com', $withReturn);

        // Untrusted checkout URLs rejected (including R-7 HTML injection, multi-pass query encoding, unsafe returnUrl/cancelUrl)
        $badUrls = [
            ['http://checkout.paymos.io/invoice/inv_123', 'inv_123'],
            ['https://evil.example.com/invoice/inv_123', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_OTHER', 'inv_123'],
            ['https://checkout.paymos.io:443/invoice/inv_123', 'inv_123'],
            ['https://user:pass@checkout.paymos.io/invoice/inv_123', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123#frag', 'inv_123'],
            ['https://pay.paymos.io/invoice/inv_123', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?k=sk_live_leak', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?k=sk%255Flive%255Fdouble_encoded', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?x=a%0d%0ab', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?x=a%250d%250ab', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?returnUrl=javascript:alert(1)', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?returnUrl=javascript%3Aalert(1)', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?return_url=data:text/html,hi', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?cancelUrl=https://user:pass@evil.example/cb', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?cancel_url=vbscript:msgbox(1)', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?q="onload=1', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?q=\'onload=1', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?q=<script>', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?q=%3Cscript%3E', 'inv_123'],
            ['https://checkout.paymos.io/invoice/inv_123?q=`alert`', 'inv_123'],
        ];
        foreach ($badUrls as [$badUrl, $invId]) {
            try {
                Client::validatePaymentUrl($badUrl, $invId);
                self::fail("Expected rejection of untrusted payment_url: {$badUrl}");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        // appendReturnUrl rejects javascript: and HTML injection characters too
        foreach (['javascript:alert(1)', 'data:text/html,x', 'https://user:pass@example.com/ok', 'https://example.com/?a=<script>'] as $badReturn) {
            try {
                Client::appendReturnUrl('https://checkout.paymos.io/invoice/inv_123', 'inv_123', $badReturn);
                self::fail("Expected appendReturnUrl rejection for: {$badReturn}");
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }
    }
}
