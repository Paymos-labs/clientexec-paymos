<?php

/**
 * Paymos Payments for Clientexec — Structured HTTP + RFC 9457 Exception.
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
use Throwable;

/**
 * Structured exception carrying a sanitized RFC 9457 ProblemDetails envelope.
 * Never leaks raw Paymos credentials, webhook secrets, or unredacted upstream errors.
 */
final class PaymosException extends RuntimeException
{
    private ProblemDetails $problem;

    public function __construct(ProblemDetails $problem, ?Throwable $previous = null)
    {
        $this->problem = $problem;
        parent::__construct($problem->toSafeSummary(), $problem->getStatus(), $previous);
    }

    public static function fromProblem(ProblemDetails $problem, ?Throwable $previous = null): self
    {
        return new self($problem, $previous);
    }

    /**
     * @param list<string> $explicitSecrets
     */
    public static function create(
        int $status,
        string $code,
        string $detail,
        ?string $title = null,
        array $explicitSecrets = [],
        ?Throwable $previous = null
    ): self {
        $problem = new ProblemDetails(
            $status,
            $code,
            $detail,
            $title,
            ProblemDetails::problemTypeUri($code),
            null,
            [],
            [],
            null,
            null,
            $explicitSecrets
        );

        return new self($problem, $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->problem->getStatus();
    }

    public function getErrorCode(): string
    {
        return $this->problem->getCode() ?? ProblemDetails::defaultCodeForStatus($this->problem->getStatus());
    }

    public function getProblemDetails(): ProblemDetails
    {
        return $this->problem;
    }
}
