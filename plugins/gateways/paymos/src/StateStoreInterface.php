<?php

/**
 * Paymos Payments for Clientexec — Persistent State & Webhook Deduplication Contract.
 *
 * @package Paymos\Clientexec
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec;

/**
 * Contract for atomic webhook event_id claim-before-dispatch deduplication
 * and persistent Clientexec order/invoice environment snapshots.
 */
interface StateStoreInterface
{
    /**
     * Atomically attempt to claim a webhook event_id prior to processing.
     *
     * @return 'claimed'|'in_progress'|'processed'
     */
    public function tryClaimEvent(string $eventId, int $now): string;

    /**
     * Mark a previously claimed webhook event_id as durably processed.
     */
    public function markEventProcessed(string $eventId, int $now): void;

    /**
     * Release an in-progress claim on transient/unexpected processing failure so retries can proceed.
     */
    public function releaseEventClaim(string $eventId): void;

    /**
     * Persist or update an order/invoice attempt snapshot.
     * Required fields: invoice_id, is_test, project_id, amount, currency, status, manual_review.
     *
     * @param array<string, mixed> $record
     */
    public function saveOrderAttempt(string $externalOrderId, array $record): void;

    /**
     * Look up an order attempt by external_order_id.
     *
     * @return array<string, mixed>|null
     */
    public function findOrderAttempt(string $externalOrderId): ?array;

    /**
     * Look up an order attempt by Paymos invoice_id.
     *
     * @return array<string, mixed>|null
     */
    public function findOrderAttemptByInvoiceId(string $invoiceId): ?array;
}
