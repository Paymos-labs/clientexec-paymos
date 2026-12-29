<?php

/**
 * Paymos Payments for Clientexec — HTTP Webhook Callback Entrypoint.
 *
 * Configure this endpoint in Paymos Dashboard -> Webhooks:
 *   https://<your-clientexec-domain>/plugins/gateways/paymos/callback.php
 *
 * @package Paymos\Clientexec
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

use Paymos\Clientexec\ProblemDetails;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'PluginPaymosCallback.php';

/**
 * Emit a Paymos webhook HTTP response with explicit http_response_code() and safe headers.
 *
 * @param array{status:int, headers:array<string, string>, body:string} $response
 */
function paymos_clientexec_emit_http_response(array $response): void
{
    $status = (int) ($response['status'] ?? 500);
    http_response_code($status);

    if (!headers_sent()) {
        $headers = is_array($response['headers'] ?? null) ? $response['headers'] : [];
        foreach ($headers as $name => $value) {
            if (is_string($name) && is_string($value)) {
                header($name . ': ' . $value, true);
            }
        }
    }

    echo (string) ($response['body'] ?? '');
}

/**
 * Execute the Clientexec Paymos callback handler and emit the resulting HTTP status/body.
 *
 * @param array<int|string, mixed>|null $headers
 * @return array{status:int, headers:array<string, string>, body:string, outcome:string, event_id:?string, event_type:?string}
 */
function paymos_clientexec_handle_callback(
    ?PluginPaymosCallback $callback = null,
    ?string $method = null,
    ?array $headers = null,
    ?string $rawBody = null,
    bool $emitOutput = true
): array {
    try {
        $handler = $callback ?? new PluginPaymosCallback();
        // Suppress inner emission so paymos_clientexec_emit_http_response() emits at most once.
        $response = $handler->processCallback($method, $headers, $rawBody, false);
    } catch (\Throwable) {
        $problem = ProblemDetails::create(
            500,
            'webhook_processing_failed',
            'Unable to process webhook event.',
            'Internal Server Error'
        )->toHttpResponse();

        $response = [
            'status'     => $problem['status'],
            'headers'    => $problem['headers'],
            'body'       => $problem['body'],
            'outcome'    => 'unhandled_exception',
            'event_id'   => null,
            'event_type' => null,
        ];
    }

    if ($emitOutput) {
        paymos_clientexec_emit_http_response($response);
    }

    return $response;
}

/**
 * Strictly mutually exclusive entrypoint dispatcher: routes through Clientexec library/front.php
 * when present, or runs standalone fallback otherwise — never both.
 *
 * @param callable(string): void|null $frontLoader
 * @param callable(): void|null       $standaloneDispatcher
 * @return 'front'|'standalone'
 */
function paymos_clientexec_dispatch_entrypoint(
    string $ceFrontPath,
    ?callable $frontLoader = null,
    ?callable $standaloneDispatcher = null
): string {
    if ($ceFrontPath !== '' && is_file($ceFrontPath)) {
        $_GET['fuse'] = 'billing';
        $_GET['action'] = 'gatewaycallback';
        $_GET['plugin'] = 'paymos';
        if ($frontLoader !== null) {
            $frontLoader($ceFrontPath);
        } else {
            require_once $ceFrontPath;
        }

        return 'front';
    }

    if ($standaloneDispatcher !== null) {
        $standaloneDispatcher();
    } else {
        paymos_clientexec_handle_callback(null, null, null, null, true);
    }

    return 'standalone';
}

if (
    !defined('PAYMOS_CLIENTEXEC_CALLBACK_NO_AUTO_DISPATCH')
    && realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)
) {
    $ceFront = dirname(__DIR__, 3) . '/library/front.php';
    paymos_clientexec_dispatch_entrypoint($ceFront);

    return;
}
