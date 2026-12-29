<?php

declare(strict_types=1);

namespace Paymos\Clientexec\Internal;

final class InMemoryDbDriver implements DbDriverInterface
{
    /** @var array<string, list<string>> */
    private const ALLOWED_TABLES = [
        PdoEventStore::TABLE => [
            'event_id',
            'owner_token',
            'state',
            'expires_at',
            'created_at',
        ],
        SnapshotStore::TABLE => [
            'external_order_id',
            'paymos_invoice_id',
            'platform_ref',
            'client_id',
            'payload_meta',
            'amount',
            'invoice_total',
            'currency',
            'environment',
            'project_id',
            'payment_url',
            'transaction_id',
            'expires_at',
            'renewal_attempt',
            'status',
            'paid_late_noted',
            'created_at',
            'updated_at',
        ],
        CredentialStore::TABLE => [
            'setting_key',
            'setting_value',
            'updated_at',
        ],
        RefundIntentStore::TABLE => [
            'operation_id',
            'installation_id',
            'request_token',
            'external_order_id',
            'native_payment_key',
            'withdrawal_id',
            'payload',
            'version',
            'created_at',
            'next_check',
        ],
        RefundIntentStore::EXTERNAL_TABLE => [
            'withdrawal_id',
            'native_payment_key',
            'payload',
            'updated_at',
        ],
    ];

    /** @var array<string, list<list<string>>> */
    private const UNIQUE_KEYS = [
        RefundIntentStore::TABLE => [
            ['installation_id', 'request_token'],
            ['external_order_id'],
            ['withdrawal_id'],
        ],
    ];

    /** @var array<string, array<string, array<string, mixed>>> */
    private array $tables = [];

    private bool $schemaEnsured = false;

    /** @var array<string, bool> */
    private array $locks = [];

    /** @var array<string, bool> */
    private array $externalBusyLocks = [];

    /** @var list<array<string, array<string, array<string, mixed>>>> */
    private array $txSnapshots = [];

    public function ensureSchema(): void
    {
        if ($this->schemaEnsured) {
            return;
        }
        foreach (array_keys(self::ALLOWED_TABLES) as $table) {
            if (!isset($this->tables[$table])) {
                $this->tables[$table] = [];
            }
        }
        $this->schemaEnsured = true;
    }

    public function tablesExist(): bool
    {
        return $this->schemaEnsured;
    }

    public function insertUnique(string $table, array $row, string $primaryKey): bool
    {
        $this->ensureSchema();
        $this->assertTable($table);
        $this->assertColumn($table, $primaryKey);
        if ($row === [] || !array_key_exists($primaryKey, $row) || $row[$primaryKey] === null) {
            throw new \InvalidArgumentException('Insert row must contain primary key.');
        }

        foreach (array_keys($row) as $col) {
            $this->assertColumn($table, $col);
        }

        $pkVal = (string) $row[$primaryKey];
        if (isset($this->tables[$table][$pkVal])) {
            return false;
        }

        if ($this->violatesUnique($table, $row, null)) {
            return false;
        }

        $this->tables[$table][$pkVal] = $this->normalizeRow($table, $row);

        return true;
    }

    public function upsert(string $table, array $row, string $primaryKey): void
    {
        $this->ensureSchema();
        $this->assertTable($table);
        $this->assertColumn($table, $primaryKey);
        if ($row === [] || !array_key_exists($primaryKey, $row) || $row[$primaryKey] === null) {
            throw new \InvalidArgumentException('Upsert row must contain primary key.');
        }

        foreach (array_keys($row) as $col) {
            $this->assertColumn($table, $col);
        }

        $pkVal = (string) $row[$primaryKey];
        $existing = $this->tables[$table][$pkVal] ?? [];
        $merged = array_replace($existing, $row);

        if ($this->violatesUnique($table, $merged, $pkVal)) {
            throw new \RuntimeException('Paymos database upsert failed due to unique constraint.');
        }

        $this->tables[$table][$pkVal] = $this->normalizeRow($table, $merged);
    }

    public function selectOne(string $table, array $where, ?string $orderBy = null): ?array
    {
        $rows = $this->selectAll($table, $where, $orderBy, 1);

        return $rows[0] ?? null;
    }

    public function selectAll(
        string $table,
        array $where,
        ?string $orderBy = null,
        ?int $limit = null,
        array $gteWhere = [],
        array $lteWhere = [],
        array $gtWhere = [],
        array $notInWhere = [],
        ?array $keysetDesc = null
    ): array {
        $this->ensureSchema();
        $this->assertTable($table);
        foreach (array_keys($where) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($gteWhere) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($lteWhere) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($gtWhere) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($notInWhere) as $c) {
            $this->assertColumn($table, $c);
        }
        if ($keysetDesc !== null) {
            $this->assertColumn($table, $keysetDesc['columns'][0]);
            $this->assertColumn($table, $keysetDesc['columns'][1]);
        }

        $matched = [];
        foreach ($this->tables[$table] as $row) {
            if ($this->matches($row, $where, [], $lteWhere, $gteWhere, $gtWhere, $notInWhere, $keysetDesc)) {
                $matched[] = $row;
            }
        }

        if ($orderBy !== null && trim($orderBy) !== '') {
            $specs = $this->parseOrderBy($table, $orderBy);
            usort($matched, static function (array $a, array $b) use ($specs): int {
                foreach ($specs as [$col, $dir]) {
                    $cmp = self::compareValues($a[$col] ?? null, $b[$col] ?? null);
                    if ($cmp !== 0) {
                        return $dir === 'DESC' ? -$cmp : $cmp;
                    }
                }
                return 0;
            });
        }

        if ($limit !== null) {
            if ($limit < 1) {
                return [];
            }
            $matched = array_slice($matched, 0, $limit);
        }

        return array_values($matched);
    }

    public function updateWhere(string $table, array $values, array $where, array $lteWhere = []): int
    {
        $this->ensureSchema();
        $this->assertTable($table);
        if ($values === []) {
            throw new \InvalidArgumentException('Update values must not be empty.');
        }

        foreach (array_keys($values) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($where) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($lteWhere) as $c) {
            $this->assertColumn($table, $c);
        }

        $affected = 0;
        foreach ($this->tables[$table] as $pkVal => $row) {
            if (!$this->matches($row, $where, [], $lteWhere, [], [])) {
                continue;
            }
            $candidate = array_replace($row, $values);
            if ($this->violatesUnique($table, $candidate, (string) $pkVal)) {
                throw new \RuntimeException('Paymos database update failed due to unique constraint.');
            }
            $this->tables[$table][$pkVal] = $this->normalizeRow($table, $candidate);
            $affected++;
        }

        return $affected;
    }

    public function deleteWhere(
        string $table,
        array $where,
        array $ltWhere = [],
        ?int $limit = null,
        array $lteWhere = []
    ): int {
        $this->ensureSchema();
        $this->assertTable($table);
        foreach (array_keys($where) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($ltWhere) as $c) {
            $this->assertColumn($table, $c);
        }
        foreach (array_keys($lteWhere) as $c) {
            $this->assertColumn($table, $c);
        }

        if ($limit !== null && $limit < 1) {
            return 0;
        }

        $deleted = 0;
        foreach (array_keys($this->tables[$table]) as $pkVal) {
            $row = $this->tables[$table][$pkVal];
            if (!$this->matches($row, $where, $ltWhere, $lteWhere, [], [])) {
                continue;
            }
            unset($this->tables[$table][$pkVal]);
            $deleted++;
            if ($limit !== null && $deleted >= $limit) {
                break;
            }
        }

        return $deleted;
    }

    public function acquireNamedLock(string $name, int $timeoutSeconds = 10): bool
    {
        if (!empty($this->externalBusyLocks[$name])) {
            return false;
        }
        $this->locks[$name] = true;

        return true;
    }

    public function ownsNamedLock(string $name): bool
    {
        return !empty($this->locks[$name]) && empty($this->externalBusyLocks[$name]);
    }

    public function releaseNamedLock(string $name): void
    {
        unset($this->locks[$name]);
    }

    public function setExternalBusyLock(string $name, bool $busy): void
    {
        if ($busy) {
            $this->externalBusyLocks[$name] = true;
        } else {
            unset($this->externalBusyLocks[$name]);
        }
    }

    public function inTransaction(): bool
    {
        return $this->txSnapshots !== [];
    }

    public function beginTransaction(): void
    {
        $this->ensureSchema();
        $this->txSnapshots[] = $this->tables;
    }

    public function commit(): bool
    {
        if ($this->txSnapshots === []) {
            return false;
        }
        array_pop($this->txSnapshots);

        return true;
    }

    public function rollBack(): void
    {
        if ($this->txSnapshots === []) {
            return;
        }
        $this->tables = array_pop($this->txSnapshots);
    }

    /**
     * @param array<string, mixed>                                                                 $row
     * @param array<string, scalar|null>                                                           $where
     * @param array<string, scalar>                                                                $ltWhere
     * @param array<string, scalar>                                                                $lteWhere
     * @param array<string, scalar>                                                                $gteWhere
     * @param array<string, scalar>                                                                $gtWhere
     * @param array<string, list<scalar>>                                                          $notInWhere
     * @param array{columns: array{0: string, 1: string}, values: array{0: scalar, 1: scalar}}|null $keysetDesc
     */
    private function matches(
        array $row,
        array $where,
        array $ltWhere,
        array $lteWhere,
        array $gteWhere,
        array $gtWhere,
        array $notInWhere = [],
        ?array $keysetDesc = null
    ): bool {
        foreach ($where as $col => $expected) {
            $actual = $row[$col] ?? null;
            if ($expected === null) {
                if ($actual !== null) {
                    return false;
                }
            } else {
                if ($actual === null || self::compareValues($actual, $expected) !== 0) {
                    return false;
                }
            }
        }

        foreach ($ltWhere as $col => $bound) {
            $actual = $row[$col] ?? null;
            if ($actual === null || self::compareValues($actual, $bound) >= 0) {
                return false;
            }
        }

        foreach ($lteWhere as $col => $bound) {
            $actual = $row[$col] ?? null;
            if ($actual === null || self::compareValues($actual, $bound) > 0) {
                return false;
            }
        }

        foreach ($gteWhere as $col => $bound) {
            $actual = $row[$col] ?? null;
            if ($actual === null || self::compareValues($actual, $bound) < 0) {
                return false;
            }
        }

        foreach ($gtWhere as $col => $bound) {
            $actual = $row[$col] ?? null;
            if ($actual === null || self::compareValues($actual, $bound) <= 0) {
                return false;
            }
        }

        foreach ($notInWhere as $col => $disallowed) {
            $actual = $row[$col] ?? null;
            foreach ($disallowed as $item) {
                if ($actual !== null && self::compareValues($actual, $item) === 0) {
                    return false;
                }
            }
        }

        if ($keysetDesc !== null) {
            $c1 = $keysetDesc['columns'][0];
            $c2 = $keysetDesc['columns'][1];
            $v1 = $keysetDesc['values'][0];
            $v2 = $keysetDesc['values'][1];
            $cmp1 = self::compareValues($row[$c1] ?? null, $v1);
            if ($cmp1 > 0) {
                return false;
            }
            if ($cmp1 === 0 && self::compareValues($row[$c2] ?? null, $v2) >= 0) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $candidate
     */
    private function violatesUnique(string $table, array $candidate, ?string $ignorePk): bool
    {
        if (!isset(self::UNIQUE_KEYS[$table])) {
            return false;
        }

        foreach (self::UNIQUE_KEYS[$table] as $cols) {
            $allNull = true;
            foreach ($cols as $col) {
                if (($candidate[$col] ?? null) !== null) {
                    $allNull = false;
                    break;
                }
            }
            if ($allNull) {
                continue;
            }

            foreach ($this->tables[$table] as $pkVal => $existing) {
                if ($ignorePk !== null && (string) $pkVal === $ignorePk) {
                    continue;
                }
                $same = true;
                foreach ($cols as $col) {
                    $a = $existing[$col] ?? null;
                    $b = $candidate[$col] ?? null;
                    if ($a === null || $b === null || self::compareValues($a, $b) !== 0) {
                        $same = false;
                        break;
                    }
                }
                if ($same) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeRow(string $table, array $row): array
    {
        $normalized = [];
        foreach (self::ALLOWED_TABLES[$table] as $col) {
            $normalized[$col] = array_key_exists($col, $row) ? $row[$col] : null;
        }

        return $normalized;
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    private function parseOrderBy(string $table, string $orderBy): array
    {
        $parts = array_filter(array_map('trim', explode(',', $orderBy)), static fn (string $p): bool => $p !== '');
        if ($parts === []) {
            throw new \InvalidArgumentException('Invalid ORDER BY clause.');
        }

        $specs = [];
        foreach ($parts as $part) {
            $tokens = preg_split('/\s+/', $part);
            if (!is_array($tokens) || count($tokens) < 1 || count($tokens) > 2) {
                throw new \InvalidArgumentException('Invalid ORDER BY segment.');
            }
            $col = $tokens[0];
            $this->assertColumn($table, $col);
            $dir = isset($tokens[1]) ? strtoupper($tokens[1]) : 'ASC';
            if (!in_array($dir, ['ASC', 'DESC'], true)) {
                throw new \InvalidArgumentException('Invalid ORDER BY direction.');
            }
            $specs[] = [$col, $dir];
        }

        return $specs;
    }

    private static function compareValues(mixed $a, mixed $b): int
    {
        if ($a === null && $b === null) {
            return 0;
        }
        if ($a === null) {
            return -1;
        }
        if ($b === null) {
            return 1;
        }
        if ((is_int($a) || is_float($a)) && (is_int($b) || is_float($b))) {
            return $a <=> $b;
        }
        if (is_numeric($a) && is_numeric($b) && !is_string($a) && !is_string($b)) {
            return (float) $a <=> (float) $b;
        }
        if ((is_int($a) && is_string($b) && preg_match('/^-?[0-9]+$/D', $b) === 1)
            || (is_int($b) && is_string($a) && preg_match('/^-?[0-9]+$/D', $a) === 1)
        ) {
            return (int) $a <=> (int) $b;
        }

        return strcmp((string) $a, (string) $b);
    }

    private function assertTable(string $table): void
    {
        if (!isset(self::ALLOWED_TABLES[$table])) {
            throw new \InvalidArgumentException('Unknown Paymos database table: ' . $table);
        }
    }

    private function assertColumn(string $table, string $column): void
    {
        if (!in_array($column, self::ALLOWED_TABLES[$table], true)) {
            throw new \InvalidArgumentException('Unknown Paymos database column: ' . $column);
        }
    }
}
