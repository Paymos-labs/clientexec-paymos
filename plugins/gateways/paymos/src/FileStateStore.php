<?php

/**
 * Paymos Payments for Clientexec — Atomic flock()-Backed State Store.
 *
 * @package Paymos\Clientexec
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec;

use RuntimeException;

/**
 * Atomic, file-locked JSON persistence for webhook event deduplication and
 * Clientexec order/invoice environment snapshots using flock(LOCK_EX).
 */
final class FileStateStore implements StateStoreInterface
{
    public const DEFAULT_FILENAME = 'paymos-clientexec-state.json';
    public const DEFAULT_STALE_CLAIM_TTL_SECONDS = 300;

    private string $filePath;
    private int $staleClaimTtlSeconds;

    /** @var callable(string): bool */
    private $isLinkChecker;

    /**
     * @param callable(string): bool|null $isLinkChecker Optional symlink probe override for deterministic tests.
     */
    public function __construct(
        ?string $storageDirectory = null,
        int $staleClaimTtlSeconds = self::DEFAULT_STALE_CLAIM_TTL_SECONDS,
        ?callable $isLinkChecker = null
    ) {
        if ($storageDirectory !== null && trim($storageDirectory) !== '') {
            $dir = rtrim(trim($storageDirectory), "\\/");
        } else {
            // Avoid predictable world-writable /tmp paths: default to a private, installation-keyed
            // plugin-local directory created with 0700 permissions and web access denied.
            $installRoot = dirname(__DIR__);
            $key = substr(hash('sha256', realpath($installRoot) ?: $installRoot), 0, 16);
            $dir = $installRoot . DIRECTORY_SEPARATOR . '.paymos-state-' . $key;
        }

        $this->filePath = $dir . DIRECTORY_SEPARATOR . self::DEFAULT_FILENAME;
        $this->staleClaimTtlSeconds = max(1, $staleClaimTtlSeconds);
        $this->isLinkChecker = $isLinkChecker ?? static fn(string $path): bool => is_link($path);
    }

    /**
     * @param callable(string): bool|null $isLinkChecker
     */
    public static function fromFilePath(
        string $filePath,
        int $staleClaimTtlSeconds = self::DEFAULT_STALE_CLAIM_TTL_SECONDS,
        ?callable $isLinkChecker = null
    ): self {
        $instance = new self(dirname($filePath), $staleClaimTtlSeconds, $isLinkChecker);
        $instance->filePath = $filePath;

        return $instance;
    }

    public function getFilePath(): string
    {
        return $this->filePath;
    }

    public function tryClaimEvent(string $eventId, int $now): string
    {
        return $this->withExclusiveLock(function (array &$state) use ($eventId, $now): string {
            $existing = $state['events'][$eventId] ?? null;
            if (is_array($existing)) {
                $status = (string) ($existing['status'] ?? '');
                if ($status === 'processed') {
                    return 'processed';
                }
                if ($status === 'in_progress') {
                    $updatedAt = is_int($existing['updated_at'] ?? null) ? $existing['updated_at'] : 0;
                    if (($now - $updatedAt) < $this->staleClaimTtlSeconds) {
                        return 'in_progress';
                    }
                }
            }

            $state['events'][$eventId] = [
                'status'     => 'in_progress',
                'updated_at' => $now,
            ];

            return 'claimed';
        }, true);
    }

    public function markEventProcessed(string $eventId, int $now): void
    {
        $this->withExclusiveLock(static function (array &$state) use ($eventId, $now): void {
            $state['events'][$eventId] = [
                'status'     => 'processed',
                'updated_at' => $now,
            ];
        }, true);
    }

    public function releaseEventClaim(string $eventId): void
    {
        $this->withExclusiveLock(static function (array &$state) use ($eventId): void {
            if (isset($state['events'][$eventId]) && ($state['events'][$eventId]['status'] ?? null) === 'in_progress') {
                unset($state['events'][$eventId]);
            }
        }, true);
    }

    /**
     * @param array<string, mixed> $record
     */
    public function saveOrderAttempt(string $externalOrderId, array $record): void
    {
        $this->withExclusiveLock(static function (array &$state) use ($externalOrderId, $record): void {
            $existing = isset($state['orders'][$externalOrderId]) && is_array($state['orders'][$externalOrderId])
                ? $state['orders'][$externalOrderId]
                : [];

            $merged = array_merge($existing, $record);
            $merged['external_order_id'] = $externalOrderId;
            if (!isset($merged['manual_review']) || !is_bool($merged['manual_review'])) {
                $merged['manual_review'] = (bool) ($existing['manual_review'] ?? false);
            }
            if (!isset($merged['notes']) || !is_array($merged['notes'])) {
                $merged['notes'] = is_array($existing['notes'] ?? null) ? $existing['notes'] : [];
            }

            $state['orders'][$externalOrderId] = $merged;
        }, true);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findOrderAttempt(string $externalOrderId): ?array
    {
        return $this->withExclusiveLock(static function (array &$state) use ($externalOrderId): ?array {
            $row = $state['orders'][$externalOrderId] ?? null;

            return is_array($row) ? $row : null;
        }, false);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findOrderAttemptByInvoiceId(string $invoiceId): ?array
    {
        return $this->withExclusiveLock(static function (array &$state) use ($invoiceId): ?array {
            foreach ($state['orders'] as $row) {
                if (is_array($row) && ($row['invoice_id'] ?? null) === $invoiceId) {
                    return $row;
                }
            }

            return null;
        }, false);
    }

    /**
     * Inspect an event's stored dedup record (useful for diagnostics and tests).
     *
     * @return array{status:string, updated_at:int}|null
     */
    public function getEventRecord(string $eventId): ?array
    {
        return $this->withExclusiveLock(static function (array &$state) use ($eventId): ?array {
            $row = $state['events'][$eventId] ?? null;
            if (!is_array($row) || !is_string($row['status'] ?? null) || !is_int($row['updated_at'] ?? null)) {
                return null;
            }

            return [
                'status'     => $row['status'],
                'updated_at' => $row['updated_at'],
            ];
        }, false);
    }

    private function assertNotSymlink(string $path, string $label): void
    {
        if (str_contains($path, "\x00")) {
            throw new RuntimeException("Paymos {$label} path contains NUL bytes.");
        }
        clearstatcache(true, $path);
        if (($this->isLinkChecker)($path)) {
            throw new RuntimeException("Paymos {$label} must not be a symbolic link.");
        }
    }

    /**
     * @template T
     * @param callable(array{events:array<string, mixed>, orders:array<string, mixed>}&): T $fn
     * @return T
     */
    private function withExclusiveLock(callable $fn, bool $writeBack): mixed
    {
        $dir = dirname($this->filePath);
        $this->assertNotSymlink($dir, 'state directory');

        if (!is_dir($dir)) {
            $parent = dirname($dir);
            if ($parent !== '' && $parent !== $dir) {
                $this->assertNotSymlink($parent, 'state parent directory');
            }
            if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
                throw new RuntimeException('Unable to create Paymos state directory.');
            }
            @chmod($dir, 0700);
            $htaccess = $dir . DIRECTORY_SEPARATOR . '.htaccess';
            if (!is_file($htaccess) && !($this->isLinkChecker)($htaccess)) {
                @file_put_contents($htaccess, "Require all denied\nDeny from all\n");
                @chmod($htaccess, 0600);
            }
        }

        $this->assertNotSymlink($dir, 'state directory');
        $this->assertNotSymlink($this->filePath, 'state file');

        $fp = @fopen($this->filePath, 'c+');
        if ($fp === false) {
            throw new RuntimeException('Unable to open Paymos state file.');
        }

        try {
            // Re-verify after open to defend against symlink replacement races.
            $this->assertNotSymlink($this->filePath, 'state file');
            @chmod($this->filePath, 0600);

            if (!flock($fp, LOCK_EX)) {
                throw new RuntimeException('Unable to acquire exclusive lock on Paymos state file.');
            }

            rewind($fp);
            $raw = stream_get_contents($fp);
            $state = ['events' => [], 'orders' => []];

            if (is_string($raw) && trim($raw) !== '') {
                try {
                    $decoded = json_decode($raw, true, Constants::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
                    if (is_array($decoded)) {
                        if (isset($decoded['events']) && is_array($decoded['events'])) {
                            $state['events'] = $decoded['events'];
                        }
                        if (isset($decoded['orders']) && is_array($decoded['orders'])) {
                            $state['orders'] = $decoded['orders'];
                        }
                    }
                } catch (\JsonException) {
                    throw new RuntimeException('Corrupted Paymos state file.');
                }
            }

            $result = $fn($state);

            if ($writeBack) {
                $encoded = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                if (!ftruncate($fp, 0)) {
                    throw new RuntimeException('Unable to truncate Paymos state file.');
                }
                rewind($fp);
                $written = fwrite($fp, $encoded);
                if ($written === false || $written !== strlen($encoded)) {
                    throw new RuntimeException('Unable to write Paymos state file.');
                }
                fflush($fp);
            }

            return $result;
        } finally {
            @flock($fp, LOCK_UN);
            fclose($fp);
        }
    }
}
