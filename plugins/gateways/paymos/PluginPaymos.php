<?php

/**
 * Paymos Payments for Clientexec — Native GatewayPlugin Adapter.
 *
 * @package Paymos\Clientexec
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

use Paymos\Clientexec\Client;
use Paymos\Clientexec\Constants;
use Paymos\Clientexec\FileStateStore;
use Paymos\Clientexec\PaymosException;
use Paymos\Clientexec\Redactor;
use Paymos\Clientexec\StateStoreInterface;

(static function (): void {
    $srcDir = __DIR__ . DIRECTORY_SEPARATOR . 'src';
    $coreFiles = [
        'Constants.php',
        'Redactor.php',
        'Signer.php',
        'ProblemDetails.php',
        'PaymosException.php',
        'Client.php',
        'WebhookVerifier.php',
        'StateStoreInterface.php',
        'FileStateStore.php',
        'WebhookProcessor.php',
    ];
    foreach ($coreFiles as $file) {
        $path = $srcDir . DIRECTORY_SEPARATOR . $file;
        if (is_file($path)) {
            require_once $path;
        }
    }
})();

if (!class_exists('GatewayPlugin', false)) {
    $ceGatewayPlugin = dirname(__DIR__, 3) . '/modules/admin/models/GatewayPlugin.php';
    if (is_file($ceGatewayPlugin)) {
        require_once $ceGatewayPlugin;
    }
}

/**
 * Clientexec payment gateway plugin for Paymos custodial crypto checkout.
 *
 * Supports 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across
 * 13 mainnet deposit networks, 45 ISO 4217 fiat invoicing currencies, Hosted Checkout
 * redirect with strict URL verification, persistent environment snapshots, and
 * full/overpayment refunds via POST /v1/refunds.
 */
class PluginPaymos extends GatewayPlugin
{
    public $interfaceName = 'Paymos';

    /** @var callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null */
    private $transport = null;

    private ?StateStoreInterface $stateStore = null;

    /** @var callable(): int|null */
    private $clock = null;

    private ?string $lastCheckoutUrl = null;

    /** @var array<string, mixed>|null */
    private ?array $lastInvoice = null;

    /**
     * @param callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null $transport
     */
    public function setTransport(?callable $transport): void
    {
        $this->transport = $transport;
    }

    public function setStateStore(?StateStoreInterface $store): void
    {
        $this->stateStore = $store;
    }

    /**
     * @param callable(): int|null $clock
     */
    public function setClock(?callable $clock): void
    {
        $this->clock = $clock;
    }

    public function getLastCheckoutUrl(): ?string
    {
        return $this->lastCheckoutUrl;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getLastInvoice(): ?array
    {
        return $this->lastInvoice;
    }

    /**
     * Clientexec gateway configuration schema.
     *
     * Secret fields use type "password" (write-only in Clientexec admin).
     * Live vs Sandbox mode is selected automatically from API key prefix (pk_live_* vs pk_test_*).
     *
     * @return array<string, array<string, mixed>>
     */
    public function getVariables(): array
    {
        return [
            'Plugin Name' => [
                'type'        => 'hidden',
                'description' => 'How CE sees this plugin (not to be confused with the Signup Name).',
                'value'       => 'Paymos',
            ],
            'Signup Name' => [
                'type'        => 'text',
                'description' => 'Select the name to display on the signup and invoice checkout screens.',
                'value'       => 'Paymos Crypto (USDT, USDC, USD1, DAI, XAUT)',
            ],
            'API Key' => [
                'type'        => 'text',
                'description' => 'Paymos Payment API Key (pk_live_* for Production or pk_test_* for Sandbox; single host https://api.paymos.io).',
                'value'       => '',
            ],
            'API Secret' => [
                'type'        => 'password',
                'description' => 'Write-only Paymos API Signing Secret (sk_live_* for Production or sk_test_* for Sandbox).',
                'value'       => '',
            ],
            'Project ID' => [
                'type'        => 'text',
                'description' => 'Paymos Project ID (prj_*) receiving invoice settlements.',
                'value'       => '',
            ],
            'Webhook Secret' => [
                'type'        => 'password',
                'description' => 'Write-only Paymos Webhook Signing Secret (whsec_*). Configure callback URL: https://<your-domain>/plugins/gateways/paymos/callback.php',
                'value'       => '',
            ],
            'Previous Webhook Secret' => [
                'type'        => 'password',
                'description' => 'Optional write-only rotated previous whsec_* secret for zero-downtime secret rotation.',
                'value'       => '',
            ],
            'Webhook Tolerance Seconds' => [
                'type'        => 'text',
                'description' => 'Replay protection window in seconds (0..86400; default 300).',
                'value'       => (string) Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            ],
            'Customer Fee Percent' => [
                'type'        => 'text',
                'description' => 'Optional integer 0..100 percent of processing fee passed to the customer (0 = merchant pays).',
                'value'       => '0',
            ],
            'State Storage Directory' => [
                'type'        => 'text',
                'description' => 'Optional private writable directory outside webroot for atomic flock() state and webhook deduplication.',
                'value'       => '',
            ],
            'In Signup' => [
                'type'        => 'yesno',
                'description' => 'Allow customers to choose Paymos during signup.',
                'value'       => '1',
            ],
            'Auto Payment' => [
                'type'        => 'hidden',
                'description' => 'Hosted crypto invoices do not support automated pull charges.',
                'value'       => '0',
            ],
            'Dummy Plugin' => [
                'type'        => 'hidden',
                'description' => 'Only used during Clientexec testing.',
                'value'       => '0',
            ],
            'Auto Update' => [
                'type'        => 'hidden',
                'description' => 'Disable legacy automatic plugin overwrite.',
                'value'       => '0',
            ],
            'Callback URL' => [
                'type'        => 'hidden',
                'description' => 'Paymos webhook endpoint relative path.',
                'value'       => 'plugins/gateways/paymos/callback.php',
            ],
        ];
    }

    /**
     * Initiate a Hosted Checkout payment for a Clientexec invoice.
     *
     * Creates a Paymos invoice via signed POST /v1/invoices, validates the returned
     * Hosted Checkout URL against the strict Paymos allowlist, persists the environment
     * snapshot in StateStoreInterface, and returns a safe HTML auto-redirect snippet.
     *
     * @param array<string, mixed> $params
     * @throws \InvalidArgumentException|PaymosException
     */
    public function singlepayment($params): string
    {
        if (!is_array($params)) {
            throw new \InvalidArgumentException('Clientexec singlepayment expects a parameter array.');
        }

        $client = $this->buildClient($params);
        $store = $this->resolveStateStore($params);

        $invoiceNumber = $this->extractInvoiceNumber($params);
        $externalOrderId = isset($params['external_order_id']) && is_string($params['external_order_id']) && trim($params['external_order_id']) !== ''
            ? trim($params['external_order_id'])
            : self::buildExternalOrderId($invoiceNumber);

        $currency = strtoupper(trim((string) ($params['userCurrency'] ?? $params['currency'] ?? $params['currencytype'] ?? 'USD')));
        $rawAmount = $params['invoiceTotal'] ?? $params['amount'] ?? null;
        $formattedAmount = Client::formatAmountForCurrency($rawAmount, $currency);

        $projectId = $client->getProjectId();
        $payload = [
            'project_id'        => $projectId,
            'amount'            => $formattedAmount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        $rawFeePercent = $this->resolveConfigValue($params, 'Customer Fee Percent', '0');
        if ($rawFeePercent !== '' && $rawFeePercent !== '0') {
            $payload['customer_fee_percent'] = (int) $rawFeePercent;
        }

        if (isset($params['userID']) && (is_int($params['userID']) || (is_string($params['userID']) && trim($params['userID']) !== ''))) {
            $payload['client_id'] = 'ce-user-' . trim((string) $params['userID']);
        }

        if (isset($params['products']) && is_array($params['products']) && $params['products'] !== []) {
            $payload['products'] = $params['products'];
        }

        $invoice = $client->createInvoice($payload);
        $paymosInvoiceId = isset($invoice['invoice_id']) && is_string($invoice['invoice_id'])
            ? trim($invoice['invoice_id'])
            : '';
        $paymentUrl = isset($invoice['payment_url']) && is_string($invoice['payment_url'])
            ? trim($invoice['payment_url'])
            : '';

        if ($paymosInvoiceId === '' || $paymentUrl === '') {
            throw PaymosException::create(
                502,
                'invalid_upstream_payload',
                'Paymos invoice response is missing invoice_id or payment_url.'
            );
        }

        $returnUrl = null;
        foreach (['invoiceviewURLSuccess', 'returnURL', 'return_url'] as $urlKey) {
            if (isset($params[$urlKey]) && is_string($params[$urlKey]) && trim($params[$urlKey]) !== '') {
                $returnUrl = trim($params[$urlKey]);
                break;
            }
        }

        $checkoutUrl = Client::appendReturnUrl($paymentUrl, $paymosInvoiceId, $returnUrl);
        $isTest = is_bool($invoice['is_test'] ?? null) ? $invoice['is_test'] : $client->isSandbox();

        // Fail closed if upstream invoice environment disagrees with configured API key environment.
        if ($isTest !== $client->isSandbox()) {
            throw PaymosException::create(
                502,
                'environment_mismatch',
                'Paymos API returned an invoice whose environment does not match the configured API key.'
            );
        }

        $now = $this->clock !== null ? ($this->clock)() : time();
        $store->saveOrderAttempt($externalOrderId, [
            'external_order_id' => $externalOrderId,
            'order_id'          => $invoiceNumber,
            'invoice_id'        => $paymosInvoiceId,
            'is_test'           => $isTest,
            'project_id'        => $projectId,
            'amount'            => $formattedAmount,
            'currency'          => $currency,
            'status'            => is_string($invoice['status'] ?? null) ? (string) $invoice['status'] : 'awaiting_client',
            'payment_url'       => $checkoutUrl,
            'manual_review'     => false,
            'notes'             => [],
            'updated_at'        => $now,
        ]);

        $this->lastCheckoutUrl = $checkoutUrl;
        $this->lastInvoice = $invoice;

        return $this->renderRedirectHtml($checkoutUrl);
    }

    /**
     * Issue a server-calculated full or overpayment refund for a settled Paymos invoice via POST /v1/refunds.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws \InvalidArgumentException|PaymosException
     */
    public function credit($params): array
    {
        if (!is_array($params)) {
            throw new \InvalidArgumentException('Clientexec credit expects a parameter array.');
        }

        $client = $this->buildClient($params);
        $store = $this->resolveStateStore($params);

        $invoiceNumber = $this->extractInvoiceNumber($params);
        $externalOrderId = self::buildExternalOrderId($invoiceNumber);
        $order = $store->findOrderAttempt($externalOrderId);

        $paymosInvoiceId = '';
        foreach (['invoiceRefundTransactionId', 'paymosInvoiceId', 'transactionId', 'invoice_id'] as $idKey) {
            if (isset($params[$idKey]) && is_string($params[$idKey]) && trim($params[$idKey]) !== '') {
                $paymosInvoiceId = trim($params[$idKey]);
                break;
            }
        }
        if ($paymosInvoiceId === '' && is_array($order) && is_string($order['invoice_id'] ?? null)) {
            $paymosInvoiceId = trim($order['invoice_id']);
        }
        if ($paymosInvoiceId === '') {
            throw new \InvalidArgumentException('Unable to resolve Paymos invoice_id for Clientexec refund.');
        }

        $mode = strtolower(trim((string) ($params['refundMode'] ?? $params['mode'] ?? 'full')));
        $refundExternalId = isset($params['refundExternalOrderId']) && is_string($params['refundExternalOrderId']) && trim($params['refundExternalOrderId']) !== ''
            ? trim($params['refundExternalOrderId'])
            : ('ce-refund-' . $invoiceNumber . '-' . $mode);

        $extraParams = isset($params['refundExtra']) && is_array($params['refundExtra'])
            ? $params['refundExtra']
            : [];

        $refund = $client->createRefund($paymosInvoiceId, $mode, $refundExternalId, $extraParams);

        if ($order !== null) {
            $notes = is_array($order['notes'] ?? null) ? $order['notes'] : [];
            $withdrawalId = is_string($refund['withdrawal_id'] ?? null) ? $refund['withdrawal_id'] : '';
            $note = Redactor::sanitizeForDisplay(
                "Paymos {$mode} refund requested (withdrawal {$withdrawalId}) for invoice {$paymosInvoiceId}."
            );
            if (!in_array($note, $notes, true)) {
                $notes[] = $note;
            }
            $store->saveOrderAttempt($externalOrderId, [
                'notes'      => $notes,
                'updated_at' => $this->clock !== null ? ($this->clock)() : time(),
            ]);
        }

        return [
            'AMOUNT'            => is_string($refund['amount'] ?? null) ? $refund['amount'] : '',
            'TRANSACTIONID'     => is_string($refund['withdrawal_id'] ?? null) ? $refund['withdrawal_id'] : '',
            'STATUS'            => is_string($refund['status'] ?? null) ? $refund['status'] : 'created',
            'MODE'              => is_string($refund['mode'] ?? null) ? $refund['mode'] : $mode,
            'INVOICE_ID'        => $paymosInvoiceId,
            'EXTERNAL_ORDER_ID' => $refundExternalId,
        ];
    }

    public static function buildExternalOrderId(string $invoiceNumber): string
    {
        return 'ce-inv-' . $invoiceNumber;
    }

    /**
     * @param array<string, mixed> $params
     */
    private function buildClient(array $params): Client
    {
        $apiKey = $this->resolveConfigValue($params, 'API Key');
        $apiSecret = $this->resolveConfigValue($params, 'API Secret');
        $projectId = $this->resolveConfigValue($params, 'Project ID');

        // Validate credential pair strictly before making any network call.
        Redactor::validateCredentialPair($apiKey, $apiSecret);
        Client::validateProjectId($projectId);

        return new Client(
            $apiKey,
            $apiSecret,
            $projectId,
            Constants::API_BASE_URL,
            Constants::DEFAULT_TIMEOUT_SECONDS,
            $this->transport,
            $this->clock
        );
    }

    /**
     * @param array<string, mixed> $params
     */
    private function resolveStateStore(array $params): StateStoreInterface
    {
        if ($this->stateStore !== null) {
            return $this->stateStore;
        }
        $storageDir = $this->resolveConfigValue($params, 'State Storage Directory');

        return new FileStateStore($storageDir !== '' ? $storageDir : null);
    }

    /**
     * @param array<string, mixed> $params
     */
    private function resolveConfigValue(array $params, string $name, string $default = ''): string
    {
        $prefixedKey = 'plugin_paymos_' . $name;
        if (array_key_exists($prefixedKey, $params) && is_scalar($params[$prefixedKey])) {
            return trim((string) $params[$prefixedKey]);
        }
        if (array_key_exists($name, $params) && is_scalar($params[$name])) {
            return trim((string) $params[$name]);
        }
        if (isset($this->settings) && is_object($this->settings) && method_exists($this->settings, 'get')) {
            $val = $this->settings->get($prefixedKey);
            if (is_scalar($val) && trim((string) $val) !== '') {
                return trim((string) $val);
            }
        }

        return $default;
    }

    /**
     * @param array<string, mixed> $params
     */
    private function extractInvoiceNumber(array $params): string
    {
        foreach (['invoiceNumber', 'invoiceId', 'invoice_id'] as $key) {
            if (isset($params[$key]) && is_scalar($params[$key])) {
                $val = trim((string) $params[$key]);
                if ($val !== '' && preg_match('/\A[A-Za-z0-9_-]{1,64}\z/', $val) === 1) {
                    return $val;
                }
            }
        }

        throw new \InvalidArgumentException('Clientexec invoiceNumber is required and must be alphanumeric.');
    }

    private function renderRedirectHtml(string $checkoutUrl): string
    {
        $escapedUrl = htmlspecialchars($checkoutUrl, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $jsonUrl = json_encode($checkoutUrl, JSON_THROW_ON_ERROR | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);

        return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta http-equiv="refresh" content="0;url=' . $escapedUrl . '">'
            . '<title>Redirecting to Paymos Checkout</title></head><body>'
            . '<p>Redirecting to Paymos Hosted Checkout...</p>'
            . '<p><a id="paymos-checkout-link" href="' . $escapedUrl . '">Continue to Paymos Checkout</a></p>'
            . '<script>window.location.assign(' . $jsonUrl . ');</script>'
            . '</body></html>';
    }
}
