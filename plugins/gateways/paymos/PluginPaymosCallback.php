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

use Paymos\Clientexec\Client;
use Paymos\Clientexec\Constants;
use Paymos\Clientexec\FileStateStore;
use Paymos\Clientexec\ProblemDetails;
use Paymos\Clientexec\Redactor;
use Paymos\Clientexec\StateStoreInterface;
use Paymos\Clientexec\WebhookProcessor;
use Paymos\Clientexec\WebhookVerifier;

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
 * Clientexec webhook callback adapter for Paymos.
 *
 * Enforces fail-closed HMAC signature verification, atomic claim-before-dispatch
 * deduplication, mandatory reverse-verification GET /v1/invoices/{id} on terminal
 * invoice events, cross-environment isolation, and monotonic settlement via
 * PluginGateway::paymentAccepted() (never on paid_late or mismatch).
 */
class PluginPaymosCallback extends PluginCallback
{
    /** @var callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null */
    private $transport = null;

    private ?StateStoreInterface $stateStore = null;

    /** @var callable(): int|null */
    private $clock = null;

    /** @var callable(string): object|null */
    private $gatewayFactory = null;

    /** @var callable(array{status:int, headers:array<string, string>, body:string, outcome:string, event_id:?string, event_type:?string}): void|null */
    private $responseEmitter = null;

    private ?bool $emitHttpResponse = null;

    /** @var array<string, string> */
    private array $settingsOverride = [];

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

    /**
     * @param callable(string): object|null $factory
     */
    public function setGatewayFactory(?callable $factory): void
    {
        $this->gatewayFactory = $factory;
    }

    /**
     * Inject a custom HTTP response emitter (useful for tests or custom SAPI adapters).
     *
     * @param callable(array{status:int, headers:array<string, string>, body:string, outcome:string, event_id:?string, event_type:?string}): void|null $emitter
     */
    public function setResponseEmitter(?callable $emitter): void
    {
        $this->responseEmitter = $emitter;
    }

    /**
     * Explicitly enable or disable HTTP status/header/body emission from processCallback().
     * When null (default), automatically emits in web SAPIs (non-CLI) or whenever a custom emitter is set.
     */
    public function setEmitHttpResponse(?bool $emit): void
    {
        $this->emitHttpResponse = $emit;
    }

    /**
     * @param array<string, string> $settings
     */
    public function setSettingsOverride(array $settings): void
    {
        $this->settingsOverride = $settings;
    }

    /**
     * Process an incoming Paymos webhook delivery.
     *
     * When invoked in a web SAPI (such as via Clientexec library/front.php) or with emission
     * enabled, explicitly emits http_response_code(), response headers, and body so Clientexec
     * never silently turns 400/401/405/409/413/415/500 responses into HTTP 200.
     *
     * @param array<int|string, mixed>|null $headers
     * @return array{
     *   status:int,
     *   headers:array<string, string>,
     *   body:string,
     *   outcome:string,
     *   event_id:?string,
     *   event_type:?string
     * }
     */
    public function processCallback(
        ?string $method = null,
        ?array $headers = null,
        ?string $rawBody = null,
        ?bool $emitResponse = null
    ): array {
        $effectiveMethod = $method ?? (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $effectiveHeaders = $headers ?? WebhookVerifier::collectRequestHeaders();
        $effectiveBody = $rawBody ?? WebhookVerifier::readPhpInputBounded(Constants::MAX_WEBHOOK_BODY_BYTES);

        $apiKey = $this->readSetting('API Key');
        $apiSecret = $this->readSetting('API Secret');
        $projectId = $this->readSetting('Project ID');
        $webhookSecret = $this->readSetting('Webhook Secret');
        $previousWebhookSecret = $this->readSetting('Previous Webhook Secret');
        $toleranceRaw = $this->readSetting('Webhook Tolerance Seconds', (string) Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
        $storageDir = $this->readSetting('State Storage Directory');

        $tolerance = Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
        if (preg_match('/\A(?:0|[1-9][0-9]{0,5})\z/', $toleranceRaw) === 1) {
            $parsedTol = (int) $toleranceRaw;
            if ($parsedTol >= Constants::MIN_WEBHOOK_TOLERANCE_SECONDS && $parsedTol <= Constants::MAX_WEBHOOK_TOLERANCE_SECONDS) {
                $tolerance = $parsedTol;
            }
        }

        $client = null;
        $gatewayIsTest = null;
        if ($apiKey !== '' && $apiSecret !== '') {
            try {
                $meta = Redactor::validateCredentialPair($apiKey, $apiSecret);
                $gatewayIsTest = $meta['is_test'];
                $validProjectId = $projectId !== '' ? Client::validateProjectId($projectId) : '';
                $client = new Client(
                    $apiKey,
                    $apiSecret,
                    $validProjectId,
                    Constants::API_BASE_URL,
                    Constants::DEFAULT_TIMEOUT_SECONDS,
                    $this->transport,
                    $this->clock
                );
            } catch (\InvalidArgumentException) {
                // Keep fail-closed client without credentials; invalid config never creates an oracle.
                $client = new Client('', '', '', Constants::API_BASE_URL, Constants::DEFAULT_TIMEOUT_SECONDS, $this->transport, $this->clock);
            }
        } else {
            $client = new Client('', '', '', Constants::API_BASE_URL, Constants::DEFAULT_TIMEOUT_SECONDS, $this->transport, $this->clock);
        }

        $store = $this->stateStore ?? new FileStateStore($storageDir !== '' ? $storageDir : null);

        $processor = new WebhookProcessor(
            $client,
            $store,
            $webhookSecret,
            $previousWebhookSecret !== '' ? $previousWebhookSecret : null,
            $tolerance,
            $this->clock,
            $projectId !== '' ? $projectId : null,
            $gatewayIsTest
        );

        $response = $processor->processHttpRequest(
            $effectiveMethod,
            $effectiveHeaders,
            $effectiveBody,
            function (array $context): void {
                $this->applyClientexecAction($context);
            }
        );

        $shouldEmit = $emitResponse
            ?? $this->emitHttpResponse
            ?? ($this->responseEmitter !== null || (\PHP_SAPI !== 'cli' && \PHP_SAPI !== 'phpdbg'));

        if ($shouldEmit) {
            $this->emitHttpResponse($response);
        }

        return $response;
    }

    /**
     * Emit the exact HTTP status code, headers, and body for a webhook response.
     *
     * @param array{status:int, headers:array<string, string>, body:string, outcome:string, event_id:?string, event_type:?string} $response
     */
    private function emitHttpResponse(array $response): void
    {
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
     * Translate verified Paymos webhook outcomes into Clientexec PluginGateway calls.
     *
     * @param array<string, mixed> $context
     */
    private function applyClientexecAction(array $context): void
    {
        $action = (string) ($context['action'] ?? '');
        $ceInvoiceId = $this->resolveClientexecInvoiceId($context);

        if ($action === 'settle') {
            if ($ceInvoiceId === null) {
                $this->logSafe(1, 'Paymos verified settlement could not map to a Clientexec invoice ID.');

                return;
            }
            $gateway = $this->instantiateGateway($ceInvoiceId);
            $amount = (string) ($context['amount'] ?? '0');
            $currency = (string) ($context['currency'] ?? '');
            $paymosInvoiceId = (string) ($context['invoice_id'] ?? '');
            $status = (string) ($context['status'] ?? 'paid');
            $eventId = (string) ($context['event_id'] ?? '');

            if (method_exists($gateway, 'setAction')) {
                $gateway->setAction('charge');
            }
            if (method_exists($gateway, 'setAmount')) {
                $gateway->setAmount($amount);
            }
            if (method_exists($gateway, 'setTransactionID')) {
                $gateway->setTransactionID($paymosInvoiceId);
            }

            $message = Redactor::sanitizeForDisplay(
                "Paymos payment verified ({$status}): {$amount} {$currency} (invoice {$paymosInvoiceId}, event {$eventId})."
            );

            if (method_exists($gateway, 'paymentAccepted')) {
                $gateway->paymentAccepted($amount, $message, $paymosInvoiceId);
            }

            $this->logSafe(4, $message);

            return;
        }

        if ($action === 'paid_late_note') {
            $note = Redactor::sanitizeForDisplay((string) ($context['note'] ?? 'Paymos late payment received; manual review required.'));
            if ($ceInvoiceId !== null) {
                $gateway = $this->instantiateGateway($ceInvoiceId);
                if (method_exists($gateway, 'addInvoiceNote')) {
                    $gateway->addInvoiceNote($note);
                }
            }
            $this->logSafe(2, $note);

            return;
        }

        if ($action === 'manual_review') {
            $note = Redactor::sanitizeForDisplay((string) ($context['note'] ?? 'Paymos webhook requires manual review.'));
            if ($ceInvoiceId !== null) {
                $gateway = $this->instantiateGateway($ceInvoiceId);
                if (method_exists($gateway, 'addInvoiceNote')) {
                    $gateway->addInvoiceNote($note);
                }
            }
            $this->logSafe(1, $note);

            return;
        }

        if ($action === 'fail') {
            $status = (string) ($context['status'] ?? 'failed');
            $paymosInvoiceId = (string) ($context['invoice_id'] ?? '');
            $message = Redactor::sanitizeForDisplay("Paymos invoice {$paymosInvoiceId} ended with status {$status}.");
            if ($ceInvoiceId !== null) {
                $gateway = $this->instantiateGateway($ceInvoiceId);
                if (method_exists($gateway, 'paymentRejected')) {
                    $gateway->paymentRejected($message);
                } elseif (method_exists($gateway, 'addInvoiceNote')) {
                    $gateway->addInvoiceNote($message);
                }
            }
            $this->logSafe(3, $message);

            return;
        }

        if ($action === 'refund_update') {
            $withdrawalId = (string) ($context['withdrawal_id'] ?? '');
            $status = (string) ($context['status'] ?? '');
            $amount = (string) ($context['amount'] ?? '');
            $currency = (string) ($context['currency'] ?? '');
            $note = Redactor::sanitizeForDisplay(
                "Paymos refund {$withdrawalId} updated to status {$status} ({$amount} {$currency})."
            );
            if ($ceInvoiceId !== null) {
                $gateway = $this->instantiateGateway($ceInvoiceId);
                if ($status === 'completed' && method_exists($gateway, 'PaymentRefunded')) {
                    $gateway->PaymentRefunded($amount, $note, $withdrawalId);
                } elseif (method_exists($gateway, 'addInvoiceNote')) {
                    $gateway->addInvoiceNote($note);
                }
            }
            $this->logSafe(4, $note);
        }
    }

    /**
     * @param array<string, mixed> $context
     */
    private function resolveClientexecInvoiceId(array $context): ?string
    {
        if (isset($context['order_id']) && is_scalar($context['order_id'])) {
            $id = trim((string) $context['order_id']);
            if ($id !== '') {
                return $id;
            }
        }
        $externalOrderId = is_string($context['external_order_id'] ?? null) ? trim($context['external_order_id']) : '';
        if (str_starts_with($externalOrderId, 'ce-inv-')) {
            $suffix = substr($externalOrderId, strlen('ce-inv-'));
            if ($suffix !== '') {
                return $suffix;
            }
        }

        return null;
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

    private function readSetting(string $name, string $default = ''): string
    {
        $prefixed = 'plugin_paymos_' . $name;
        if (array_key_exists($prefixed, $this->settingsOverride)) {
            return trim($this->settingsOverride[$prefixed]);
        }
        if (array_key_exists($name, $this->settingsOverride)) {
            return trim($this->settingsOverride[$name]);
        }
        if (isset($this->settings) && is_object($this->settings) && method_exists($this->settings, 'get')) {
            $val = $this->settings->get($prefixed);
            if (is_scalar($val) && trim((string) $val) !== '') {
                return trim((string) $val);
            }
        }

        return $default;
    }

    private function logSafe(int $level, string $message): void
    {
        $clean = Redactor::sanitizeForDisplay($message);
        if (class_exists('CE_Lib') && method_exists('CE_Lib', 'log')) {
            \CE_Lib::log($level, $clean);
        }
    }
}
