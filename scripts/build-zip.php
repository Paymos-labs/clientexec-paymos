#!/usr/bin/env php
<?php

/**
 * Deterministic Clientexec release packager for Paymos.
 *
 * Builds dist/Paymos-Clientexec-<VERSION>.zip (or --output=<path>) containing ONLY
 * Clientexec runtime files under plugins/gateways/paymos/ (excluding tests/, vendor/,
 * .github/, scripts/, dist/, composer.json, phpunit.xml.dist, and .gitignore).
 *
 * Uses a deterministic pure-PHP PKZIP 2.0 writer (native zlib gzdeflate + crc32)
 * so reproducible archives can be built with or without ext-zip installed.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Clientexec\Build;

use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

/**
 * Collect the exact sorted list of runtime directories and files to package.
 *
 * @return array{dirs: list<string>, files: list<array{archivePath: string, sourcePath: string}>}
 */
function collectRuntimeEntries(string $rootDir): array
{
    $pluginRelDir = 'plugins/gateways/paymos';
    $pluginAbsDir = $rootDir . DIRECTORY_SEPARATOR . 'plugins' . DIRECTORY_SEPARATOR . 'gateways' . DIRECTORY_SEPARATOR . 'paymos';

    if (!is_dir($pluginAbsDir)) {
        throw new RuntimeException('Missing required plugin directory: ' . $pluginRelDir);
    }

    $dirs = [
        'plugins/',
        'plugins/gateways/',
        $pluginRelDir . '/',
    ];
    $files = [];

    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($pluginAbsDir, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    /** @var SplFileInfo $entry */
    foreach ($iterator as $entry) {
        $rel = substr($entry->getPathname(), strlen($rootDir) + 1);
        $posixRel = str_replace('\\', '/', $rel);
        if ($entry->isDir()) {
            $dirs[] = rtrim($posixRel, '/') . '/';
        } elseif ($entry->isFile() && str_ends_with($entry->getFilename(), '.php')) {
            $files[] = [
                'archivePath' => $posixRel,
                'sourcePath'  => $entry->getPathname(),
            ];
        }
    }

    $docFiles = [
        'LICENSE',
        'README.md',
        'CHANGELOG.md',
        'SECURITY.md',
    ];
    foreach ($docFiles as $doc) {
        $fullPath = $rootDir . DIRECTORY_SEPARATOR . $doc;
        if (!is_file($fullPath)) {
            throw new RuntimeException('Missing required release documentation file: ' . $doc);
        }
        $files[] = [
            'archivePath' => $pluginRelDir . '/' . $doc,
            'sourcePath'  => $fullPath,
        ];
    }

    $dirs = array_values(array_unique($dirs));
    sort($dirs, SORT_STRING);

    usort(
        $files,
        static fn(array $a, array $b): int => strcmp($a['archivePath'], $b['archivePath'])
    );

    return [
        'dirs'  => $dirs,
        'files' => $files,
    ];
}

/**
 * Write a deterministic PKZIP 2.0 archive with fixed DOS timestamp (2026-01-01 00:00:00).
 *
 * @param list<string>                                            $dirs
 * @param list<array{archivePath: string, sourcePath: string}>    $files
 */
function writeDeterministicZip(string $outputPath, array $dirs, array $files): void
{
    $outDir = dirname($outputPath);
    if (!is_dir($outDir) && !mkdir($outDir, 0775, true) && !is_dir($outDir)) {
        throw new RuntimeException('Unable to create output directory: ' . $outDir);
    }

    // Fixed DOS date/time: 2026-01-01 00:00:00 -> date=((2026-1980)<<9)|(1<<5)|1 = 0x5C21, time=0x0000
    $dosTime = 0x0000;
    $dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;
    $gpFlags = 0x0800; // UTF-8 filename flag

    $localData = '';
    $centralDirectory = '';
    $entryCount = 0;

    foreach ($dirs as $dirName) {
        $offset = strlen($localData);
        $nameLen = strlen($dirName);

        $localData .= pack(
            'VvvvvvVVVvv',
            0x04034b50,
            20,
            $gpFlags,
            0,
            $dosTime,
            $dosDate,
            0,
            0,
            0,
            $nameLen,
            0
        ) . $dirName;

        $extAttr = (0040755 << 16) | 0x10;
        $centralDirectory .= pack(
            'VvvvvvvVVVvvvvvVV',
            0x02014b50,
            0x0314,
            20,
            $gpFlags,
            0,
            $dosTime,
            $dosDate,
            0,
            0,
            0,
            $nameLen,
            0,
            0,
            0,
            0,
            $extAttr,
            $offset
        ) . $dirName;

        $entryCount++;
    }

    foreach ($files as $file) {
        $raw = file_get_contents($file['sourcePath']);
        if ($raw === false) {
            throw new RuntimeException('Unable to read source file: ' . $file['sourcePath']);
        }

        $content = str_replace("\r\n", "\n", $raw);
        $uncompressedSize = strlen($content);
        $crc = crc32($content) & 0xFFFFFFFF;

        $method = 8;
        $compressed = gzdeflate($content, 9);
        if ($compressed === false || strlen($compressed) >= $uncompressedSize) {
            $method = 0;
            $compressed = $content;
        }
        $compressedSize = strlen($compressed);

        $archivePath = $file['archivePath'];
        $nameLen = strlen($archivePath);
        $offset = strlen($localData);

        $localData .= pack(
            'VvvvvvVVVvv',
            0x04034b50,
            20,
            $gpFlags,
            $method,
            $dosTime,
            $dosDate,
            $crc,
            $compressedSize,
            $uncompressedSize,
            $nameLen,
            0
        ) . $archivePath . $compressed;

        $extAttr = (0100644 << 16);
        $centralDirectory .= pack(
            'VvvvvvvVVVvvvvvVV',
            0x02014b50,
            0x0314,
            20,
            $gpFlags,
            $method,
            $dosTime,
            $dosDate,
            $crc,
            $compressedSize,
            $uncompressedSize,
            $nameLen,
            0,
            0,
            0,
            0,
            $extAttr,
            $offset
        ) . $archivePath;

        $entryCount++;
    }

    $cdOffset = strlen($localData);
    $cdSize = strlen($centralDirectory);

    $eocd = pack(
        'VvvvvVVv',
        0x06054b50,
        0,
        0,
        $entryCount,
        $entryCount,
        $cdSize,
        $cdOffset,
        0
    );

    $written = file_put_contents($outputPath, $localData . $centralDirectory . $eocd);
    if ($written === false) {
        throw new RuntimeException('Unable to write archive: ' . $outputPath);
    }
}

/**
 * Build the Clientexec release archive and return summary metadata.
 *
 * @return array{outputPath: string, version: string, entryCount: int, entries: list<string>, sha256: string}
 */
function buildReleaseArchive(string $rootDir, ?string $outputPath = null): array
{
    require_once $rootDir
        . DIRECTORY_SEPARATOR . 'plugins'
        . DIRECTORY_SEPARATOR . 'gateways'
        . DIRECTORY_SEPARATOR . 'paymos'
        . DIRECTORY_SEPARATOR . 'src'
        . DIRECTORY_SEPARATOR . 'Constants.php';

    $version = \Paymos\Clientexec\Constants::PLUGIN_VERSION;
    $pluginName = \Paymos\Clientexec\Constants::PLUGIN_NAME;

    $target = $outputPath ?? ($rootDir . DIRECTORY_SEPARATOR . 'dist' . DIRECTORY_SEPARATOR . $pluginName . '-' . $version . '.zip');
    $collected = collectRuntimeEntries($rootDir);
    writeDeterministicZip($target, $collected['dirs'], $collected['files']);

    $allEntries = array_merge(
        $collected['dirs'],
        array_map(static fn(array $f): string => $f['archivePath'], $collected['files'])
    );

    return [
        'outputPath' => $target,
        'version'    => $version,
        'entryCount' => count($allEntries),
        'entries'    => $allEntries,
        'sha256'     => hash_file('sha256', $target) ?: '',
    ];
}

if (PHP_SAPI === 'cli' && realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    $rootDir = dirname(__DIR__);
    $outputPath = null;
    foreach (array_slice($argv, 1) as $arg) {
        if (str_starts_with($arg, '--output=')) {
            $outputPath = substr($arg, strlen('--output='));
        }
    }

    $result = buildReleaseArchive($rootDir, $outputPath);
    echo sprintf(
        "Built %s (%d entries, sha256=%s)\n",
        $result['outputPath'],
        $result['entryCount'],
        $result['sha256']
    );
}
