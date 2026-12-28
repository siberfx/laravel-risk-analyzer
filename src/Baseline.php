<?php

namespace Siberfx\RiskAnalyzer;

use JsonException;
use RuntimeException;

/**
 * A committed list of accepted findings. Findings whose fingerprint is in
 * the baseline are still reported, but never fail a scan.
 */
final class Baseline
{
    /**
     * @param  array<string, array{rule: string, file: ?string, message: string, count: ?int}>  $entries  keyed by fingerprint; count is null in files written before 2.11
     */
    public function __construct(private array $entries = []) {}

    public static function load(string $path): self
    {
        if (! is_file($path)) {
            return new self;
        }

        try {
            $data = json_decode((string) file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException("Baseline {$path} is not valid JSON: {$exception->getMessage()}");
        }

        $entries = [];

        foreach ((array) ($data['findings'] ?? []) as $entry) {
            if (isset($entry['fingerprint'])) {
                $entries[(string) $entry['fingerprint']] = [
                    'rule' => (string) ($entry['rule'] ?? ''),
                    'file' => $entry['file'] ?? null,
                    'message' => (string) ($entry['message'] ?? ''),
                    'count' => is_int($entry['count'] ?? null) ? $entry['count'] : null,
                ];
            }
        }

        return new self($entries);
    }

    /**
     * @param  iterable<Finding>  $findings
     */
    public static function fromFindings(iterable $findings): self
    {
        $entries = [];

        foreach ($findings as $finding) {
            $fingerprint = $finding->fingerprint();
            $entries[$fingerprint] = [
                'rule' => $finding->rule,
                'file' => $finding->file,
                'message' => $finding->message,
                'count' => ($entries[$fingerprint]['count'] ?? 0) + 1,
            ];
        }

        return new self($entries);
    }

    public function contains(Finding $finding): bool
    {
        return isset($this->entries[$finding->fingerprint()]);
    }

    /**
     * Whether the $occurrence-th finding with this fingerprint was accepted, so
     * a new copy of a baselined line is new. Older files accept every copy.
     */
    public function accepts(Finding $finding, int $occurrence): bool
    {
        $entry = $this->entries[$finding->fingerprint()] ?? null;

        return $entry !== null && ($entry['count'] === null || $occurrence <= $entry['count']);
    }

    public function count(): int
    {
        return array_sum(array_map(fn (array $entry) => $entry['count'] ?? 1, $this->entries));
    }

    public function save(string $path): void
    {
        ksort($this->entries);

        $findings = [];

        foreach ($this->entries as $fingerprint => $entry) {
            $findings[] = ['fingerprint' => $fingerprint, ...array_filter($entry, fn (mixed $value, string $key) => $key !== 'count' || $value !== null, ARRAY_FILTER_USE_BOTH)];
        }

        usort($findings, fn (array $a, array $b) => [$a['rule'], $a['file'] ?? ''] <=> [$b['rule'], $b['file'] ?? '']);

        $json = json_encode([
            'tool' => 'siberfx/laravel-risk-analyzer',
            'note' => 'Accepted findings. Regenerate with: php artisan risk-analyzer:baseline',
            'findings' => $findings,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        file_put_contents($path, $json.PHP_EOL);
    }
}
