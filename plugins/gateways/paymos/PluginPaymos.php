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

require_once __DIR__ . '/src/Autoloader.php';
\Paymos\Clientexec\Internal\Autoloader::register();

use Paymos\Client;
use Paymos\Clientexec\Internal\CallbackProcessor;
use Paymos\Clientexec\Internal\CheckoutService;
use Paymos\Clientexec\Internal\Config;
use Paymos\Clientexec\Internal\ConnectHandler;
use Paymos\Clientexec\Internal\CredentialStore;
use Paymos\Clientexec\Internal\DbDriverInterface;
use Paymos\Clientexec\Internal\PdoDbDriver;
use Paymos\Clientexec\Internal\PdoEventStore;
use Paymos\Clientexec\Internal\Reconciler;
use Paymos\Clientexec\Internal\RefundAdapter;
use Paymos\Clientexec\Internal\RefundIntentStore;
use Paymos\Clientexec\Internal\SnapshotStore;
use Paymos\Clientexec\Internal\Translation;
use Paymos\Http\TransportInterface;

if (!class_exists('GatewayPlugin', false)) {
    $ceGatewayPlugin = dirname(__DIR__, 3) . '/modules/admin/models/GatewayPlugin.php';
    if (is_file($ceGatewayPlugin)) {
        require_once $ceGatewayPlugin;
    }
}

/**
 * Clientexec payment gateway plugin powered by paymos/php-sdk and One-Click Connect.
 *
 * Supports 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across
 * 13 mainnet deposit networks, crash-safe Hosted Checkout, multi-environment
 * webhook verification, scheduled reconciliation, and async-safe refunds.
 */
class PluginPaymos extends GatewayPlugin
{
    public const CALLBACK_PATH = '/plugins/gateways/paymos/callback.php';

    public $interfaceName = 'Paymos';

    private ?DbDriverInterface $dbDriver = null;
    private ?TransportInterface $transport = null;

    /** @var callable|null */
    private $keyProvider = null;

    /** @var callable|null */
    private $previousKeysProvider = null;

    private ?string $connectBaseUrlOverride = null;
    private ?string $sourceUrlOverride = null;
    private ?string $localeOverride = null;

    /** @var callable|null */
    private $clock = null;

    /** @var callable|null */
    private $logger = null;

    /** @var callable|null */
    private $adminAuthorizer = null;

    /** @var callable|null */
    private $csrfVerifier = null;

    /** @var callable|null */
    private $billingInvoiceLoader = null;

    /** @var callable|null */
    private $paymentApplier = null;

    /** @var callable|null */
    private $noteRecorder = null;

    /** @var callable|null */
    private $refundNativeHandler = null;

    /** @var callable|null */
    private $gatewayFactory = null;

    private ?string $lastCheckoutUrl = null;

    /** @var array<string, mixed>|null */
    private ?array $lastInvoice = null;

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

    public function setConnectBaseUrlOverride(?string $connectBaseUrl): self
    {
        $this->connectBaseUrlOverride = $connectBaseUrl;

        return $this;
    }

    public function setSourceUrlOverride(?string $sourceUrl): self
    {
        $this->sourceUrlOverride = $sourceUrl;

        return $this;
    }

    public function setLocaleOverride(?string $locale): self
    {
        $this->localeOverride = $locale;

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

    public function setAdminAuthorizer(callable $authorizer): self
    {
        $this->adminAuthorizer = $authorizer;

        return $this;
    }

    public function setCsrfVerifier(callable $verifier): self
    {
        $this->csrfVerifier = $verifier;

        return $this;
    }

    public function setBillingInvoiceLoader(callable $loader): self
    {
        $this->billingInvoiceLoader = $loader;

        return $this;
    }

    public function setPaymentApplier(callable $applier): self
    {
        $this->paymentApplier = $applier;

        return $this;
    }

    public function setNoteRecorder(callable $recorder): self
    {
        $this->noteRecorder = $recorder;

        return $this;
    }

    public function setRefundNativeHandler(callable $handler): self
    {
        $this->refundNativeHandler = $handler;

        return $this;
    }

    public function setGatewayFactory(callable $factory): self
    {
        $this->gatewayFactory = $factory;

        return $this;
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
     * @return list<array{platform_ref: string, note: string, context: array<string, mixed>}>
     */
    public function getRecordedNotes(): array
    {
        return $this->recordedNotes;
    }

    public function getCredentialStore(): CredentialStore
    {
        return $this->makeCredentialStore();
    }

    public function getSnapshotStore(): SnapshotStore
    {
        return $this->makeSnapshotStore();
    }

    public function getRefundIntentStore(): RefundIntentStore
    {
        return $this->makeRefundIntentStore();
    }

    /**
     * Clientexec gateway configuration schema.
     *
     * Connect-only: ZERO manual API Key, API Secret, Project ID, or Webhook Secret fields.
     * Exposes only mode (sandbox|live), Signup Name, standard Clientexec metadata, and
     * the One-Click Connect section.
     *
     * @return array<string, array<string, mixed>>
     */
    public function getVariables(): array
    {
        $locale = $this->resolveLocale();
        $connected = false;
        try {
            $connected = $this->makeCredentialStore()->loadCredentials() !== [];
        } catch (\Throwable $e) {
            $connected = false;
        }

        $statusCopy = $connected
            ? Translation::text('config_connection_connected', $locale)
            : Translation::text('config_connection_disconnected', $locale);
        $buttonCopy = $connected
            ? Translation::text('connect_reconnect_button', $locale)
            : Translation::text('connect_button', $locale);

        return [
            'Plugin Name' => [
                'type' => 'hidden',
                'description' => 'How CE sees this plugin (not to be confused with the Signup Name).',
                'value' => 'Paymos',
            ],
            'Signup Name' => [
                'type' => 'text',
                'description' => Translation::text('signup_name_description', $locale),
                'value' => 'Paymos Crypto (USDT, USDC, USD1, DAI, XAUT)',
            ],
            'mode' => [
                'type' => 'options',
                'description' => Translation::text('config_mode_description', $locale),
                'value' => Config::ENV_SANDBOX,
                'options' => [
                    Config::ENV_SANDBOX => Translation::text('config_mode_sandbox', $locale),
                    Config::ENV_LIVE => Translation::text('config_mode_live', $locale),
                ],
            ],
            'One-Click Connect' => [
                'type' => 'fieldset',
                'label' => Translation::text('config_connection_label', $locale),
                'description' => $statusCopy . ' (' . Translation::text('connect_callback_label', $locale) . ' ' . self::CALLBACK_PATH . ')',
                'connected' => $connected,
                'button_label' => $buttonCopy,
                'callback_path' => self::CALLBACK_PATH,
                'html' => $this->renderConnectHtml($connected, $locale),
            ],
            'In Signup' => [
                'type' => 'yesno',
                'description' => 'Allow customers to choose Paymos during signup.',
                'value' => '1',
            ],
            'Auto Payment' => [
                'type' => 'hidden',
                'description' => 'Hosted crypto invoices do not support automated pull charges.',
                'value' => '0',
            ],
            'Dummy Plugin' => [
                'type' => 'hidden',
                'description' => 'Only used during Clientexec testing.',
                'value' => '0',
            ],
            'Auto Update' => [
                'type' => 'hidden',
                'description' => 'Disable legacy automatic plugin overwrite.',
                'value' => '0',
            ],
            'Callback URL' => [
                'type' => 'hidden',
                'description' => 'Paymos webhook endpoint relative path.',
                'value' => ltrim(self::CALLBACK_PATH, '/'),
            ],
        ];
    }

    /**
     * Initiate a crash-safe Paymos Hosted Checkout payment for a Clientexec invoice.
     *
     * @param array<string, mixed> $params
     */
    public function singlepayment($params): string
    {
        if (!is_array($params)) {
            throw new \InvalidArgumentException('Clientexec singlepayment expects a parameter array.');
        }

        $invoiceNumber = $this->extractInvoiceNumber($params);
        $currency = strtoupper(trim((string) ($params['userCurrency'] ?? $params['currency'] ?? $params['currencytype'] ?? 'USD')));
        $rawAmount = $params['invoiceTotal'] ?? $params['amount'] ?? null;

        $clientId = null;
        if (isset($params['userID']) && (is_int($params['userID']) || (is_string($params['userID']) && trim($params['userID']) !== ''))) {
            $clientId = 'ce-user-' . trim((string) $params['userID']);
        }

        $items = [];
        foreach (['products', 'invoiceEntries', 'items'] as $itemsKey) {
            if (isset($params[$itemsKey]) && is_iterable($params[$itemsKey])) {
                $items = $params[$itemsKey];
                break;
            }
        }

        $config = $this->loadActiveConfig($params);
        $checkout = new CheckoutService(
            $config,
            $this->makeSnapshotStore(),
            $this->makeClientFactory(),
            $this->resolveClock(),
            $this->resolveLogger()
        );

        $result = $checkout->createCheckout([
            'platform_ref' => $invoiceNumber,
            'amount' => $rawAmount,
            'invoice_total' => $params['invoiceOriginalTotal'] ?? $rawAmount,
            'currency' => $currency,
            'client_id' => $clientId,
            'items' => $items,
            'locale' => $this->resolveLocale(),
        ]);

        $checkoutUrl = (string) $result['payment_url'];
        $this->lastCheckoutUrl = $checkoutUrl;
        $this->lastInvoice = $result;

        return $this->renderRedirectHtml($checkoutUrl);
    }

    /**
     * Async-safe Clientexec credit() entry point powered by RefundAdapter & RefundCoordinator.
     *
     * Never debits Clientexec prematurely while a Paymos refund is created / processing / unknown.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function credit($params): array
    {
        if (!is_array($params)) {
            throw new \InvalidArgumentException('Clientexec credit expects a parameter array.');
        }

        $locale = $this->resolveLocale();
        if ($this->resolveDbDriver()->inTransaction()) {
            throw new \RuntimeException(Translation::text('refund_native_use_panel', $locale));
        }

        $config = $this->loadWebhookConfig($params);
        $authorize = $this->adminAuthorizer ?: function (): void {
            if (!$this->isAdminAuthorized([])) {
                throw new \RuntimeException('refund_admin_access_denied');
            }
        };

        $adapter = $this->makeRefundAdapter($config, $authorize);

        return $adapter->nativeRefund($params, $locale);
    }

    /**
     * Protected admin+CSRF action: start RFC 8628 One-Click Connect Paymos flow.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function connectStart(array $request = []): array
    {
        $authError = $this->enforceAdminRouteAuth($request, true);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale($request);
        try {
            $handler = new ConnectHandler(
                $this->makeCredentialStore(),
                $this->transport,
                static function (): void {
                },
                $this->connectBaseUrlOverride ?? ConnectHandler::CONNECT_BASE_URL
            );
            $sourceUrl = $this->resolveSourceUrl($request);
            $returnUrl = isset($request['return_url']) && is_string($request['return_url']) ? trim($request['return_url']) : '';
            $data = $handler->start($sourceUrl, $returnUrl);

            return ['status' => 200, 'body' => $data];
        } catch (\InvalidArgumentException $e) {
            return ['status' => 400, 'body' => ['error' => Translation::text('connect_https_required', $locale)]];
        } catch (\Throwable $e) {
            return ['status' => 400, 'body' => ['error' => Translation::text('connect_failed', $locale)]];
        }
    }

    /**
     * Protected admin+CSRF action: poll One-Click Connect approval and save encrypted Sandbox+Live keys.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function connectPoll(array $request = []): array
    {
        $authError = $this->enforceAdminRouteAuth($request, true);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale($request);
        try {
            $handler = new ConnectHandler(
                $this->makeCredentialStore(),
                $this->transport,
                static function (): void {
                },
                $this->connectBaseUrlOverride ?? ConnectHandler::CONNECT_BASE_URL
            );
            $sourceUrl = $this->resolveSourceUrl($request);
            $data = $handler->poll($sourceUrl);

            return ['status' => 200, 'body' => $data];
        } catch (\InvalidArgumentException $e) {
            return ['status' => 400, 'body' => ['error' => Translation::text('connect_https_required', $locale)]];
        } catch (\Throwable $e) {
            return ['status' => 400, 'body' => ['error' => Translation::text('connect_failed', $locale)]];
        }
    }

    /**
     * Protected admin+CSRF action: clear stored encrypted credentials and ephemeral connect state.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function connectDisconnect(array $request = []): array
    {
        $authError = $this->enforceAdminRouteAuth($request, true);
        if ($authError !== null) {
            return $authError;
        }

        try {
            $this->makeCredentialStore()->clearCredentials();

            return ['status' => 200, 'body' => ['status' => 'disconnected']];
        } catch (\Throwable $e) {
            return ['status' => 500, 'body' => ['error' => Translation::text('connect_failed', $this->resolveLocale($request))]];
        }
    }

    /**
     * Protected admin action: read-only Refund panel view-model for a Clientexec invoice.
     *
     * @param int|string           $invoiceId
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function refundPanel(int|string $invoiceId, array $request = []): array
    {
        $authError = $this->enforceAdminRouteAuth($request, false);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale($request);
        try {
            $config = $this->loadWebhookConfig($request);
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });
            $panel = $adapter->panel($invoiceId, $locale);

            return ['status' => 200, 'body' => $panel];
        } catch (\Throwable $e) {
            return [
                'status' => 400,
                'body' => [
                    'message' => Translation::text('refund_failed', $locale),
                    'reason' => Config::redactSecrets($e->getMessage()),
                ],
            ];
        }
    }

    /**
     * Protected admin+CSRF action: submit a managed full or overpayment refund.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function refundSubmit(array $request): array
    {
        $authError = $this->enforceAdminRouteAuth($request, true);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale($request);
        try {
            $config = $this->loadWebhookConfig([]);
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });
            $intent = $adapter->submit($request);

            return [
                'status' => 200,
                'body' => [
                    'operation_id' => $intent->operationId(),
                    'withdrawal_id' => $intent->withdrawalId(),
                    'cash_state' => $intent->cashState(),
                    'projection_state' => $intent->projectionState(),
                    'review_reason' => $intent->toArray()['review_reason'],
                ],
            ];
        } catch (\Throwable $e) {
            $reason = Config::redactSecrets($e->getMessage());
            $message = Translation::text('refund_failed', $locale);
            if ($reason === 'refund_reconnect_required') {
                $message .= ' ' . Translation::text('refund_reconnect_hint', $locale);
            }

            return [
                'status' => 409,
                'body' => [
                    'message' => $message,
                    'reason' => $reason,
                ],
            ];
        }
    }

    /**
     * Protected admin+CSRF action: reconcile an existing refund operation via fresh signed GETs.
     *
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}
     */
    public function refundCheck(array $request): array
    {
        $authError = $this->enforceAdminRouteAuth($request, true);
        if ($authError !== null) {
            return $authError;
        }

        $locale = $this->resolveLocale($request);
        try {
            $operationId = isset($request['operation_id']) && is_string($request['operation_id'])
                ? trim($request['operation_id'])
                : '';
            if ($operationId === '') {
                return ['status' => 400, 'body' => ['message' => 'operation_id is required.']];
            }

            $config = $this->loadWebhookConfig([]);
            $adapter = $this->makeRefundAdapter($config, static function (): void {
            });
            $action = $adapter->reconcile($operationId);

            return ['status' => 200, 'body' => ['ok' => true, 'action' => $action]];
        } catch (\Throwable $e) {
            return [
                'status' => 409,
                'body' => [
                    'message' => Translation::text('refund_failed', $locale),
                    'reason' => Config::redactSecrets($e->getMessage()),
                ],
            ];
        }
    }

    /**
     * Execute scheduled invoice and refund reconciliation (including RefundDiscovery).
     *
     * @return array{invoices: int, refunds: int}
     */
    public function runScheduledReconciliation(bool $force = false): array
    {
        $config = $this->loadWebhookConfig([]);
        $credentialStore = $this->makeCredentialStore();
        $snapshots = $this->makeSnapshotStore();
        $eventStore = new PdoEventStore($this->resolveDbDriver(), $this->resolveClock());
        $refundAdapter = $this->makeRefundAdapter($config, static function (): void {
        });

        $processor = new CallbackProcessor(
            $config,
            $snapshots,
            $eventStore,
            $this->makeClientFactory(),
            static function (\Paymos\Webhook\WebhookEvent $event, string $environment) use ($refundAdapter): void {
                $refundAdapter->callback($event, $environment);
            },
            $this->resolveLogger()
        );

        $reconciler = new Reconciler(
            $config,
            $credentialStore,
            $snapshots,
            $processor,
            $this->makeClientFactory(),
            $this->resolveClock(),
            $this->resolveLogger()
        );

        $invoicesApplied = $reconciler->run(
            $this->makeBillingInvoiceLoader(),
            $this->makePaymentApplier(),
            $this->makeNoteRecorder(),
            $force
        );

        $refundsChecked = $refundAdapter->run(($this->resolveClock())());

        return [
            'invoices' => $invoicesApplied,
            'refunds' => $refundsChecked,
        ];
    }

    /**
     * @param array<string, mixed> $params
     */
    private function loadActiveConfig(array $params = []): Config
    {
        $settings = ['mode' => $this->resolveMode($params)];
        $credentials = $this->makeCredentialStore()->loadCredentials();

        return Config::fromSettings($settings, $credentials);
    }

    /**
     * @param array<string, mixed> $params
     */
    private function loadWebhookConfig(array $params = []): Config
    {
        $settings = ['mode' => $this->resolveMode($params)];
        $credentials = $this->makeCredentialStore()->loadCredentials();

        return Config::forWebhook($settings, $credentials);
    }

    /**
     * @param array<string, mixed> $params
     */
    private function resolveMode(array $params = []): string
    {
        foreach (['plugin_paymos_mode', 'plugin_paymos_Mode'] as $key) {
            if (isset($params[$key]) && is_scalar($params[$key])) {
                $candidate = strtolower(trim((string) $params[$key]));
                if (in_array($candidate, [Config::ENV_SANDBOX, Config::ENV_LIVE], true)) {
                    return $candidate;
                }
            }
        }

        if (isset($this->settings) && is_object($this->settings) && method_exists($this->settings, 'get')) {
            foreach (['plugin_paymos_mode', 'plugin_paymos_Mode'] as $key) {
                $val = $this->settings->get($key);
                if (is_scalar($val)) {
                    $candidate = strtolower(trim((string) $val));
                    if (in_array($candidate, [Config::ENV_SANDBOX, Config::ENV_LIVE], true)) {
                        return $candidate;
                    }
                }
            }
        }

        foreach (['mode', 'Mode'] as $key) {
            if (isset($params[$key]) && is_scalar($params[$key])) {
                $candidate = strtolower(trim((string) $params[$key]));
                if (in_array($candidate, [Config::ENV_SANDBOX, Config::ENV_LIVE], true)) {
                    return $candidate;
                }
            }
        }

        return Config::ENV_SANDBOX;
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

    private function makeSnapshotStore(): SnapshotStore
    {
        return new SnapshotStore($this->resolveDbDriver(), $this->resolveClock());
    }

    private function makeRefundIntentStore(): RefundIntentStore
    {
        return new RefundIntentStore(
            $this->resolveDbDriver(),
            $this->makeCredentialStore(),
            $this->resolveClock()
        );
    }

    private function makeRefundAdapter(Config $config, callable $authorize): RefundAdapter
    {
        return new RefundAdapter(
            $config,
            $this->makeCredentialStore(),
            $this->makeSnapshotStore(),
            $this->makeRefundIntentStore(),
            $this->makeClientFactory(),
            $this->refundNativeHandler,
            $authorize,
            $this->resolveClock(),
            $this->resolveLogger(),
            $this->gatewayFactory
        );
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
     * @return callable(string): (?array<string, mixed>)
     */
    private function makeBillingInvoiceLoader(): callable
    {
        if ($this->billingInvoiceLoader !== null) {
            return $this->billingInvoiceLoader;
        }

        $snapshots = $this->makeSnapshotStore();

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
        if ($this->paymentApplier !== null) {
            return $this->paymentApplier;
        }

        $gatewayFactory = $this->gatewayFactory;
        $user = $this->user ?? null;
        $logger = $this->resolveLogger();

        return static function (string $platformRef, string $amount, string $transactionId, array $eventData) use ($gatewayFactory, $user, $logger): void {
            $gateway = $gatewayFactory !== null
                ? $gatewayFactory($platformRef)
                : (class_exists('PluginGateway') ? new \PluginGateway($platformRef, 'paymos', $user) : null);

            if ($gateway === null) {
                throw new \RuntimeException('Clientexec PluginGateway class is unavailable.');
            }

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
            $message = Config::redactSecrets(
                "Paymos payment verified: {$amount} {$currency} (invoice {$invoiceId}, tx {$transactionId})."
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
        if ($this->noteRecorder !== null) {
            return $this->noteRecorder;
        }

        $gatewayFactory = $this->gatewayFactory;
        $user = $this->user ?? null;
        $logger = $this->resolveLogger();

        return function (string $platformRef, string $note, array $context = []) use ($gatewayFactory, $user, $logger): void {
            $clean = Config::redactSecrets($note);
            $this->recordedNotes[] = [
                'platform_ref' => $platformRef,
                'note' => $clean,
                'context' => $context,
            ];

            $gateway = $gatewayFactory !== null
                ? $gatewayFactory($platformRef)
                : (class_exists('PluginGateway') ? new \PluginGateway($platformRef, 'paymos', $user) : null);

            if ($gateway !== null && method_exists($gateway, 'addInvoiceNote')) {
                $gateway->addInvoiceNote($clean);
            }

            $logger('warning', $clean, ['platform_ref' => $platformRef]);
        };
    }

    /**
     * @param array<string, mixed> $request
     * @return array{status: int, body: array<string, mixed>}|null
     */
    private function enforceAdminRouteAuth(array $request, bool $requireCsrf): ?array
    {
        if (!$this->isAdminAuthorized($request)) {
            return ['status' => 403, 'body' => ['error' => 'forbidden']];
        }

        if ($requireCsrf && !$this->verifyCsrf($request)) {
            return ['status' => 403, 'body' => ['error' => 'invalid_csrf_token']];
        }

        return null;
    }

    /**
     * @param array<string, mixed> $request
     */
    private function isAdminAuthorized(array $request): bool
    {
        if ($this->adminAuthorizer !== null) {
            try {
                $result = ($this->adminAuthorizer)($request);
                return $result === null ? true : (bool) $result;
            } catch (\Throwable $e) {
                return false;
            }
        }

        if (isset($this->user) && is_object($this->user)) {
            if (method_exists($this->user, 'isAdmin')) {
                return (bool) $this->user->isAdmin();
            }
            if (isset($this->user->isAdmin)) {
                return (bool) $this->user->isAdmin;
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $request
     */
    private function verifyCsrf(array $request): bool
    {
        if ($this->csrfVerifier !== null) {
            return (bool) ($this->csrfVerifier)($request);
        }

        $provided = '';
        foreach (['csrf_token', '_token', 'sessionHash'] as $key) {
            if (isset($request[$key]) && is_string($request[$key]) && trim($request[$key]) !== '') {
                $provided = trim($request[$key]);
                break;
            }
        }

        $expected = '';
        if (isset($_SESSION['sessionHash']) && is_string($_SESSION['sessionHash'])) {
            $expected = trim($_SESSION['sessionHash']);
        } elseif (isset($_SESSION['paymos_csrf_token']) && is_string($_SESSION['paymos_csrf_token'])) {
            $expected = trim($_SESSION['paymos_csrf_token']);
        }

        return $provided !== '' && $expected !== '' && hash_equals($expected, $provided);
    }

    /**
     * @param array<string, mixed> $request
     */
    private function resolveSourceUrl(array $request): string
    {
        if ($this->sourceUrlOverride !== null && trim($this->sourceUrlOverride) !== '') {
            return trim($this->sourceUrlOverride);
        }
        if (isset($request['source_url']) && is_string($request['source_url']) && trim($request['source_url']) !== '') {
            return trim($request['source_url']);
        }
        if (isset($this->settings) && is_object($this->settings) && method_exists($this->settings, 'get')) {
            foreach (['ClientExec URL', 'clientexec_url', 'System URL'] as $key) {
                $val = $this->settings->get($key);
                if (is_string($val) && trim($val) !== '') {
                    return trim($val);
                }
            }
        }

        return '';
    }

    /**
     * @param array<string, mixed> $request
     */
    private function resolveLocale(array $request = []): string
    {
        if ($this->localeOverride !== null && trim($this->localeOverride) !== '') {
            return Translation::resolveLocale($this->localeOverride);
        }
        if (isset($request['locale']) && is_string($request['locale']) && trim($request['locale']) !== '') {
            return Translation::resolveLocale($request['locale']);
        }
        if (isset($this->user) && is_object($this->user) && method_exists($this->user, 'getLanguage')) {
            $lang = $this->user->getLanguage();
            if (is_string($lang) && trim($lang) !== '') {
                return Translation::resolveLocale($lang);
            }
        }

        return 'en';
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

    private function renderConnectHtml(bool $connected, string $locale): string
    {
        $status = htmlspecialchars(
            $connected
                ? Translation::text('config_connection_connected', $locale)
                : Translation::text('config_connection_disconnected', $locale),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
        $button = htmlspecialchars(
            $connected
                ? Translation::text('connect_reconnect_button', $locale)
                : Translation::text('connect_button', $locale),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
        $callbackLabel = htmlspecialchars(Translation::text('connect_callback_label', $locale), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $callbackPath = htmlspecialchars(self::CALLBACK_PATH, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        return '<div class="paymos-connect-box" data-connected="' . ($connected ? '1' : '0') . '">'
            . '<p class="paymos-connect-status">' . $status . '</p>'
            . '<p class="paymos-connect-callback"><strong>' . $callbackLabel . '</strong> <code>' . $callbackPath . '</code></p>'
            . '<button type="button" class="btn btn-primary paymos-connect-btn">' . $button . '</button>'
            . '</div>';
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
