<?php

/**
 * Paymos Payments for Clientexec — Deterministic Clientexec Runtime Stubs for Tests.
 *
 * @package Paymos\Clientexec\Tests
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

if (!class_exists('CE_Lib', false)) {
    class CE_Lib
    {
        /** @var list<array{level: int, message: string}> */
        public static array $logs = [];

        public static function log(int $level, string $message): void
        {
            self::$logs[] = ['level' => $level, 'message' => $message];
        }

        public static function resetLogs(): void
        {
            self::$logs = [];
        }
    }
}

if (!class_exists('ClientexecUserStub', false)) {
    class ClientexecUserStub
    {
        private bool $admin;
        private string $language;

        public function __construct(bool $admin = false, string $language = 'en')
        {
            $this->admin = $admin;
            $this->language = $language;
        }

        public function isAdmin(): bool
        {
            return $this->admin;
        }

        public function getLanguage(): string
        {
            return $this->language;
        }
    }
}

if (!class_exists('ClientexecSettingsStub', false)) {
    class ClientexecSettingsStub
    {
        /** @var array<string, mixed> */
        private array $values;

        /**
         * @param array<string, mixed> $values
         */
        public function __construct(array $values = [])
        {
            $this->values = $values;
        }

        public function get(string $key): mixed
        {
            return $this->values[$key] ?? null;
        }

        public function set(string $key, mixed $value): void
        {
            $this->values[$key] = $value;
        }
    }
}

if (!class_exists('GatewayPlugin', false)) {
    abstract class GatewayPlugin
    {
        public mixed $user = null;
        public mixed $settings = null;
        public mixed $db = null;

        public function __construct(mixed $user = null, mixed $settings = null)
        {
            $this->user = $user;
            $this->settings = $settings ?? new ClientexecSettingsStub();
        }
    }
}

if (!class_exists('PluginCallback', false)) {
    abstract class PluginCallback
    {
        public mixed $user = null;
        public mixed $settings = null;
        public mixed $db = null;

        public function __construct(mixed $user = null, mixed $settings = null)
        {
            $this->user = $user;
            $this->settings = $settings ?? new ClientexecSettingsStub();
        }
    }
}

if (!class_exists('PluginGateway', false)) {
    class PluginGateway
    {
        public string $invoiceId;
        public string $gatewayName;
        public mixed $user;
        public string $action = '';
        public string $amount = '';
        public string $transactionId = '';

        /** @var list<array{amount: string, message: string, transaction_id: string}> */
        public array $acceptedPayments = [];

        /** @var list<string> */
        public array $rejectedPayments = [];

        /** @var list<array{amount: string, message: string, transaction_id: string}> */
        public array $refundedPayments = [];

        /** @var list<string> */
        public array $notes = [];

        public function __construct(string|int $invoiceId, string $gatewayName = 'paymos', mixed $user = null)
        {
            $this->invoiceId = (string) $invoiceId;
            $this->gatewayName = $gatewayName;
            $this->user = $user;
        }

        public function setAction(string $action): void
        {
            $this->action = $action;
        }

        public function setAmount(string|float|int $amount): void
        {
            $this->amount = (string) $amount;
        }

        public function setTransactionID(string $transactionId): void
        {
            $this->transactionId = $transactionId;
        }

        public function paymentAccepted(string|float|int $amount, string $message, string $transactionId = ''): void
        {
            $this->acceptedPayments[] = [
                'amount' => (string) $amount,
                'message' => $message,
                'transaction_id' => $transactionId,
            ];
        }

        public function paymentRejected(string $message): void
        {
            $this->rejectedPayments[] = $message;
        }

        public function PaymentRefunded(string|float|int $amount, string $message, string $transactionId = ''): void
        {
            $this->refundedPayments[] = [
                'amount' => (string) $amount,
                'message' => $message,
                'transaction_id' => $transactionId,
            ];
        }

        public function addInvoiceNote(string $note): void
        {
            $this->notes[] = $note;
        }
    }
}
