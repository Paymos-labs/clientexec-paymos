<?php

/**
 * Paymos Payments for Clientexec — Native PluginCallback Webhook Handler.
 *
 * @package Paymos\Clientexec
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

require_once __DIR__ . '/src/Autoloader.php';
\Paymos\Clientexec\Internal\Autoloader::register();

use Paymos\Client;
use Paymos\Clientexec\Internal\CallbackProcessor;
use Paymos\Clientexec\Internal\Config;
use Paymos\Clientexec\Internal\CredentialStore;
use Paymos\Clientexec\Internal\DbDriverInterface;
use Paymos\Clientexec\Internal\PdoDbDriver;
use Paymos\Clientexec\Internal\PdoEventStore;
use Paymos\Clientexec\Internal\RefundAdapter;
use Paymos\Clientexec\Internal\RefundIntentStore;
use Paymos\Clientexec\Internal\SnapshotStore;
use Paymos\Http\TransportInterface;
use Paymos\Webhook\WebhookEvent;

if (!class_exists('PluginCallback', false)) {
    $cePluginCallback = dirname(__DIR__, 3) . '/modules/admin/models/PluginCallback.php';
    if (is_file($cePluginCallback)) {
        require_once $cePluginCallback;
    }
}

if (!class_exists('PluginGateway', false)) {
    $cePluginGateway = dirname(__DIR__, 3) . '/modules/billing/models/class.gateway.plugin.php';
    if (is_file($cePluginGateway)) {
        require_once $cePluginGateway;
    }
}

/**
 * Clientexec webhook callback adapter backed strictly by paymos/php-sdk.
 */
class PluginPaymosCallback extends PluginCallback
{
    public const MAX_WEBHOOK_BODY_BYTES = 1048576;

    private ?DbDriverInterface $dbDriver = null;
    private ?TransportInterface $transport = null;

    /** @var callable|null */
    private $keyProvider = null;

    /** @var callable|null */
    private $previousKeysProvider = null;

    /** @var callable|null */
    private $clock = null;

    /** @var callable|null */
    private $logger = null;

    /** @var callable|null */
    private $gatewayFactory = null;

    /** @var callable|null */
    private $billingInvoiceLoader = null;

    /** @var callable|null */
    private $refundNativeHandler = null;

    /** @var callable(array<string, mixed>): void|null */
    private $responseEmitter = null;

    private ?bool $emitHttpResponse = null;

    /** @var array<string, string> */
    private array $settingsOverride = [];

    /** @var list<array{platform_ref: string, note: string, context: array<string, mixed>}> */
    private array $recordedNotes = [];

    public function setDbDriver(DbDriverInterface $dbDriver): self
    {
        $this->dbDriver = $dbDriver;

        return $this;
    }

    public function setTransport(TransportInterface $transport): self
    {
        $this->transport = $transport;

        return $this;
    }

    public function setKeyProvider(callable $keyProvider): self
    {
        $this->keyProvider = $keyProvider;

        return $this;
    }

    public function setPreviousKeysProvider(callable $previousKeysProvider): self
    {
        $this->previousKeysProvider = $previousKeysProvider;

        return $this;
    }

    public function setClock(callable $clock): self
    {
        $this->clock = $clock;

        return $this;
    }

    public function setLogger(callable $logger): self
    {
        $this->logger = $logger;

        return $this;
    }

    public function setGatewayFactory(callable $factory): self
    {
        $this->gatewayFactory = $factory;

        return $this;
    }

    public function setBillingInvoiceLoader(callable $loader): self
    {
        $this->billingInvoiceLoader = $loader;

        return $this;
    }

    public function setRefundNativeHandler(callable $handler): self
    {
        $this->refundNativeHandler = $handler;

        return $this;
    }

    /**
     * @param callable(array<string, mixed>): void|null $emitter
     */
    public function setResponseEmitter(?callable $emitter): self
    {
        $this->responseEmitter = $emitter;

        return $this;
    }

    public function setEmitHttpResponse(?bool $emit): self
    {
        $this->emitHttpResponse = $emit;

        return $this;
    }

    /**
     * @param array<string, string> $settings
     */
    public function setSettingsOverride(array $settings): self
    {
        $this->settingsOverride = $settings;

        return $this;
    }

    /**
     * @return list<array{platform_ref: string, note: string, context: array<string, mixed>}>
     */
    public function getRecordedNotes(): array
    {
        return $this->recordedNotes;
    }

    /**
     * Process an incoming Paymos webhook delivery through CallbackProcessor.
     *
     * @param array<int|string, mixed>|null $headers
     * @return array{
     *   status: int,
     *   headers: array<string, string>,
     *   body: string,
     *   data: array<string, mixed>,
     *   duplicate: bool
     * }
     */
    public function processCallback(
        ?string $method = null,
        ?array $headers = null,
        ?string $rawBody = null,
        ?bool $emitResponse = null
    ): array {
        $effectiveMethod = strtoupper(trim($method ?? (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')));
        $effectiveHeaders = $headers ?? self::collectRequestHeaders();

        if ($effectiveMethod !== 'POST') {
            $response = $this->buildJsonResponse(405, ['error' => 'method_not_allowed'], false, ['Allow' => 'POST']);
            $this->maybeEmit($response, $emitResponse);
            return $response;
        }

        if ($rawBody === null) {
            $effectiveBody = self::readPhpInputBounded(self::MAX_WEBHOOK_BODY_BYTES);
            if ($effectiveBody === null) {
                $response = $this->buildJsonResponse(413, ['error' => 'payload_too_large'], false);
                $this->maybeEmit($response, $emitResponse);
                return $response;
            }
        } else {
            if (strlen($rawBody) > self::MAX_WEBHOOK_BODY_BYTES) {
                $response = $this->buildJsonResponse(413, ['error' => 'payload_too_large'], false);
                $this->maybeEmit($response, $emitResponse);
                return $response;
            }
            $effectiveBody = $rawBody;
        }

        try {
            $credentialStore = $this->makeCredentialStore();
            $credentials = $credentialStore->loadCredentials();
            $config = Config::forWebhook(['mode' => $this->resolveMode()], $credentials);
        } catch (\Throwable $e) {
            $response = $this->buildJsonResponse(500, ['error' => 'configuration_error'], false);
            $this->maybeEmit($response, $emitResponse);
            return $response;
        }

        $signatureHeader = self::extractHeader($effectiveHeaders, 'X-Webhook-Signature');
        $snapshots = new SnapshotStore($this->resolveDbDriver(), $this->resolveClock());
        $eventStore = new PdoEventStore($this->resolveDbDriver(), $this->resolveClock());
        $clientFactory = $this->makeClientFactory();

        $refundHandler = function (WebhookEvent $event, string $environment) use ($config, $credentialStore, $snapshots, $clientFactory): void {
            $refundStore = new RefundIntentStore($this->resolveDbDriver(), $credentialStore, $this->resolveClock());
            $adapter = new RefundAdapter(
                $config,
                $credentialStore,
                $snapshots,
                $refundStore,
                $clientFactory,
                $this->refundNativeHandler,
                static function (): void {
                },
                $this->resolveClock(),
                $this->resolveLogger(),
                $this->gatewayFactory
            );
            $adapter->callback($event, $environment);
        };

        $processor = new CallbackProcessor(
            $config,
            $snapshots,
            $eventStore,
            $clientFactory,
            $refundHandler,
            $this->resolveLogger()
        );

        $result = $processor->handle(
            $effectiveBody,
            $signatureHeader,
            $this->makeBillingInvoiceLoader($snapshots),
            $this->makePaymentApplier(),
            $this->makeNoteRecorder(),
            ($this->resolveClock())()
        );

        $response = $this->buildJsonResponse($result['status'], $result['body'], $result['duplicate']);
        $this->maybeEmit($response, $emitResponse);

        return $response;
    }

    /**
     * @param array<string, mixed>  $data
     * @param array<string, string> $extraHeaders
     * @return array{status: int, headers: array<string, string>, body: string, data: array<string, mixed>, duplicate: bool}
     */
    private function buildJsonResponse(int $status, array $data, bool $duplicate, array $extraHeaders = []): array
    {
        $encoded = json_encode($data, JSON_UNESCAPED_SLASHES);
        $headers = array_merge([
            'Content-Type' => 'application/json; charset=utf-8',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'no-store',
        ], $extraHeaders);

        return [
            'status' => $status,
            'headers' => $headers,
            'body' => is_string($encoded) ? $encoded : '{}',
            'data' => $data,
            'duplicate' => $duplicate,
        ];
    }

    /**
     * @param array<string, mixed> $response
     */
    private function maybeEmit(array $response, ?bool $emitResponse): void
    {
        $shouldEmit = $emitResponse
            ?? $this->emitHttpResponse
            ?? ($this->responseEmitter !== null || (\PHP_SAPI !== 'cli' && \PHP_SAPI !== 'phpdbg'));

        if (!$shouldEmit) {
            return;
        }

        if ($this->responseEmitter !== null) {
            ($this->responseEmitter)($response);
            return;
        }

        http_response_code((int) ($response['status'] ?? 500));

        if (!headers_sent()) {
            foreach ($response['headers'] as $name => $value) {
                if (is_string($name) && is_string($value)) {
                    header($name . ': ' . $value, true);
                }
            }
        }

        echo (string) ($response['body'] ?? '');
    }

    /**
     * @return callable(string): (?array<string, mixed>)
     */
    private function makeBillingInvoiceLoader(SnapshotStore $snapshots): callable
    {
        if ($this->billingInvoiceLoader !== null) {
            return $this->billingInvoiceLoader;
        }

        return static function (string $platformRef) use ($snapshots): ?array {
            $snap = $snapshots->findLatestForPlatformRef($platformRef);
            if ($snap === null) {
                return null;
            }
            $status = strtolower(trim((string) ($snap['status'] ?? '')));
            $isPaid = in_array($status, ['paid', 'paid_over'], true);

            return [
                'id' => $platformRef,
                'amount' => (string) ($snap['amount'] ?? ''),
                'currency' => (string) ($snap['currency'] ?? ''),
                'status' => $isPaid ? 'paid' : 'pending',
                'is_paid' => $isPaid,
                'transaction_ids' => !empty($snap['transaction_id']) ? [(string) $snap['transaction_id']] : [],
            ];
        };
    }

    /**
     * @return callable(string, string, string, array<string, mixed>): void
     */
    private function makePaymentApplier(): callable
    {
        $logger = $this->resolveLogger();

        return function (string $platformRef, string $amount, string $transactionId, array $eventData) use ($logger): void {
            $gateway = $this->instantiateGateway($platformRef);

            if (method_exists($gateway, 'setAction')) {
                $gateway->setAction('charge');
            }
            if (method_exists($gateway, 'setAmount')) {
                $gateway->setAmount($amount);
            }
            if (method_exists($gateway, 'setTransactionID')) {
                $gateway->setTransactionID($transactionId);
            }

            $invoiceId = isset($eventData['invoice_id']) && is_scalar($eventData['invoice_id'])
                ? (string) $eventData['invoice_id']
                : $transactionId;
            $currency = isset($eventData['order']['currency']) && is_scalar($eventData['order']['currency'])
                ? (string) $eventData['order']['currency']
                : '';
            $status = isset($eventData['status']) && is_scalar($eventData['status'])
                ? (string) $eventData['status']
                : 'paid';

            $message = Config::redactSecrets(
                "Paymos payment verified ({$status}): {$amount} {$currency} (invoice {$invoiceId}, tx {$transactionId})."
            );

            if (method_exists($gateway, 'paymentAccepted')) {
                $gateway->paymentAccepted($amount, $message, $transactionId);
            }

            $logger('info', $message, ['platform_ref' => $platformRef, 'transaction_id' => $transactionId]);
        };
    }

    /**
     * @return callable(string, string, array<string, mixed>): void
     */
    private function makeNoteRecorder(): callable
    {
        $logger = $this->resolveLogger();

        return function (string $platformRef, string $note, array $context = []) use ($logger): void {
            $clean = Config::redactSecrets($note);
            $this->recordedNotes[] = [
                'platform_ref' => $platformRef,
                'note' => $clean,
                'context' => $context,
            ];

            if ($this->gatewayFactory !== null || class_exists('PluginGateway')) {
                try {
                    $gateway = $this->instantiateGateway($platformRef);
                    if (method_exists($gateway, 'addInvoiceNote')) {
                        $gateway->addInvoiceNote($clean);
                    }
                } catch (\Throwable $e) {
                    // Do not break note logging if gateway lookup fails.
                }
            }

            $logger('warning', $clean, ['platform_ref' => $platformRef]);
        };
    }

    private function instantiateGateway(string $ceInvoiceId): object
    {
        if ($this->gatewayFactory !== null) {
            return ($this->gatewayFactory)($ceInvoiceId);
        }
        if (class_exists('PluginGateway')) {
            $user = $this->user ?? null;

            return new \PluginGateway($ceInvoiceId, 'paymos', $user);
        }

        throw new \RuntimeException('Clientexec PluginGateway class is unavailable.');
    }

    private function makeCredentialStore(): CredentialStore
    {
        $ceSettings = (isset($this->settings) && is_object($this->settings)) ? $this->settings : null;

        return new CredentialStore(
            $this->resolveDbDriver(),
            $this->keyProvider,
            $this->resolveClock(),
            $this->previousKeysProvider,
            $ceSettings
        );
    }

    private function resolveDbDriver(): DbDriverInterface
    {
        if ($this->dbDriver !== null) {
            return $this->dbDriver;
        }

        if (isset($this->db) && $this->db !== null) {
            $this->dbDriver = PdoDbDriver::fromClientexecDb($this->db);

            return $this->dbDriver;
        }

        throw new \RuntimeException('Paymos database driver is not configured for Clientexec.');
    }

    /**
     * @return callable(string, Config): Client
     */
    private function makeClientFactory(): callable
    {
        $transport = $this->transport;
        $clock = $this->resolveClock();

        return static function (string $environment, Config $config) use ($transport, $clock): Client {
            return new Client($config->clientConfig($environment), $transport, $clock);
        };
    }

    private function resolveMode(): string
    {
        foreach (['plugin_paymos_mode', 'plugin_paymos_Mode', 'mode', 'Mode'] as $key) {
            if (array_key_exists($key, $this->settingsOverride) && trim($this->settingsOverride[$key]) !== '') {
                return strtolower(trim($this->settingsOverride[$key]));
            }
        }

        if (isset($this->settings) && is_object($this->settings) && method_exists($this->settings, 'get')) {
            foreach (['plugin_paymos_mode', 'plugin_paymos_Mode'] as $key) {
                $val = $this->settings->get($key);
                if (is_scalar($val) && trim((string) $val) !== '') {
                    return strtolower(trim((string) $val));
                }
            }
        }

        return Config::ENV_SANDBOX;
    }

    /**
     * @return callable(): int
     */
    private function resolveClock(): callable
    {
        return $this->clock ?: static fn (): int => time();
    }

    /**
     * @return callable(string, string, array<string, mixed>): void
     */
    private function resolveLogger(): callable
    {
        if ($this->logger !== null) {
            return $this->logger;
        }

        return static function (string $level, string $message, array $context = []): void {
            $clean = Config::redactSecrets($message);
            if (class_exists('CE_Lib') && method_exists('CE_Lib', 'log')) {
                $ceLevel = match ($level) {
                    'error' => 1,
                    'warning' => 2,
                    'info' => 4,
                    default => 3,
                };
                \CE_Lib::log($ceLevel, $clean);
            }
        };
    }

    /**
     * @return array<string, string>
     */
    private static function collectRequestHeaders(): array
    {
        $headers = [];
        if (function_exists('getallheaders')) {
            $all = getallheaders();
            if (is_array($all)) {
                foreach ($all as $k => $v) {
                    if (is_string($k) && is_scalar($v)) {
                        $headers[$k] = (string) $v;
                    }
                }
            }
        }
        foreach ($_SERVER as $key => $value) {
            if (!is_string($key) || !is_scalar($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $name = str_replace(' ', '-', ucwords(strtolower(str_replace('_', ' ', substr($key, 5)))));
                if (!isset($headers[$name])) {
                    $headers[$name] = (string) $value;
                }
            }
        }

        return $headers;
    }

    /**
     * @param array<int|string, mixed> $headers
     */
    private static function extractHeader(array $headers, string $targetName): string
    {
        $needle = strtolower($targetName);
        foreach ($headers as $name => $value) {
            if (!is_string($name) || strtolower($name) !== $needle) {
                continue;
            }
            if (is_array($value)) {
                return '';
            }
            if (is_scalar($value)) {
                return trim((string) $value);
            }
        }

        return '';
    }

    private static function readPhpInputBounded(int $maxBytes): ?string
    {
        $stream = @fopen('php://input', 'rb');
        if ($stream === false) {
            return '';
        }

        try {
            $data = stream_get_contents($stream, $maxBytes + 1);
            if (!is_string($data)) {
                return '';
            }
            if (strlen($data) > $maxBytes) {
                return null;
            }

            return $data;
        } finally {
            fclose($stream);
        }
    }
}
