<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Performance\FreeDSx\Ldap\Stats;

/**
 * Frozen result of a load run.
 */
final class StatsSnapshot
{
    /**
     * Samples a tail percentile needs beyond it before it is reported, keeping one slow sample from standing in for it.
     */
    public const MIN_TAIL_SAMPLES = 10;

    /**
     * @param array<string, array<int, int>> $samples op -> nanosecond latencies
     * @param array<string, int> $counts op -> total successes
     * @param array<string, int> $entries op -> entries returned
     * @param array<string, int> $errors op -> total errors
     * @param array<string, array<string, int>> $errorClasses op -> exception class -> count
     * @param array<string, int> $substituted "fromOp->toOp" -> count
     */
    public function __construct(
        public readonly array $samples,
        public readonly array $counts,
        public readonly array $entries,
        public readonly array $errors,
        public readonly array $errorClasses,
        public readonly array $substituted,
        public readonly float $elapsedSeconds,
    ) {}

    /**
     * Combine per-worker snapshots (from forked processes) into one, concatenating samples and summing counters.
     *
     * @param list<self> $snapshots
     */
    public static function merge(
        array $snapshots,
        float $elapsedSeconds,
    ): self {
        $samples = [];
        $counts = [];
        $entries = [];
        $errors = [];
        $errorClasses = [];
        $substituted = [];

        foreach ($snapshots as $snapshot) {
            foreach ($snapshot->samples as $op => $opSamples) {
                foreach ($opSamples as $nanos) {
                    $samples[$op][] = $nanos;
                }
            }
            foreach ($snapshot->counts as $op => $count) {
                $counts[$op] = ($counts[$op] ?? 0) + $count;
            }
            foreach ($snapshot->entries as $op => $count) {
                $entries[$op] = ($entries[$op] ?? 0) + $count;
            }
            foreach ($snapshot->errors as $op => $count) {
                $errors[$op] = ($errors[$op] ?? 0) + $count;
            }
            foreach ($snapshot->errorClasses as $op => $classes) {
                foreach ($classes as $class => $count) {
                    $errorClasses[$op][$class] = ($errorClasses[$op][$class] ?? 0) + $count;
                }
            }
            foreach ($snapshot->substituted as $key => $count) {
                $substituted[$key] = ($substituted[$key] ?? 0) + $count;
            }
        }

        return new self(
            samples: $samples,
            counts: $counts,
            entries: $entries,
            errors: $errors,
            errorClasses: $errorClasses,
            substituted: $substituted,
            elapsedSeconds: max($elapsedSeconds, 0.000001),
        );
    }

    /**
     * @return list<string> ops ordered by total activity (successes + errors) descending
     */
    public function operations(): array
    {
        $allOps = array_unique(array_merge(
            array_keys($this->counts),
            array_keys($this->errors),
        ));

        usort($allOps, fn($a, $b) => $this->activity($b) <=> $this->activity($a));

        return $allOps;
    }

    public function successCount(string $op): int
    {
        return $this->counts[$op] ?? 0;
    }

    public function errorCount(string $op): int
    {
        return $this->errors[$op] ?? 0;
    }

    public function entryCount(string $op): int
    {
        return $this->entries[$op] ?? 0;
    }

    /**
     * Ops that ran but never saw a single entry, which measures the refusal rather than the work.
     *
     * @param list<string> $expected Ops whose whole purpose is to return entries.
     *
     * @return list<string>
     */
    public function opsReturningNothing(array $expected): array
    {
        $barren = [];

        foreach ($expected as $op) {
            if ($this->successCount($op) > 0 && $this->entryCount($op) === 0) {
                $barren[] = $op;
            }
        }

        return $barren;
    }

    public function throughput(string $op): float
    {
        return $this->successCount($op) / $this->elapsedSeconds;
    }

    /**
     * @return array{min: int, max: int, mean: int, p50: int, p95: ?int, p99: ?int}
     */
    public function latencyStats(string $op): array
    {
        $sorted = $this->samples[$op] ?? [];

        if ($sorted === []) {
            return ['min' => 0, 'max' => 0, 'mean' => 0, 'p50' => 0, 'p95' => null, 'p99' => null];
        }

        sort($sorted);
        $n = count($sorted);

        return [
            'min' => $sorted[0],
            'max' => $sorted[$n - 1],
            'mean' => (int) (array_sum($sorted) / $n),
            'p50' => self::percentile($sorted, 0.50),
            'p95' => self::tailPercentile(
                $sorted,
                95,
            ),
            'p99' => self::tailPercentile(
                $sorted,
                99,
            ),
        ];
    }

    /**
     * Whether any op ran too few times for its p99 to be reported.
     */
    public function hasThinTails(): bool
    {
        foreach ($this->operations() as $op) {
            if ($this->latencyStats($op)['p99'] === null) {
                return true;
            }
        }

        return false;
    }

    /**
     * Samples an op needs for the percentile to be reported.
     */
    public static function samplesFor(int $percent): int
    {
        return intdiv(
            self::MIN_TAIL_SAMPLES * 100,
            100 - $percent,
        );
    }

    public function totalSuccess(): int
    {
        return array_sum($this->counts);
    }

    public function totalErrors(): int
    {
        return array_sum($this->errors);
    }

    public function overallThroughput(): float
    {
        return $this->totalSuccess() / $this->elapsedSeconds;
    }

    /**
     * @return list<array{class: string, count: int}> top N exception classes across all ops
     */
    public function topErrorClasses(int $limit = 3): array
    {
        $totals = [];
        foreach ($this->errorClasses as $classes) {
            foreach ($classes as $class => $count) {
                $totals[$class] = ($totals[$class] ?? 0) + $count;
            }
        }

        arsort($totals);
        $top = array_slice($totals, 0, $limit, true);

        $result = [];
        foreach ($top as $class => $count) {
            $result[] = ['class' => $class, 'count' => $count];
        }

        return $result;
    }

    private function activity(string $op): int
    {
        return ($this->counts[$op] ?? 0) + ($this->errors[$op] ?? 0);
    }

    /**
     * @param array<int, int> $sorted values in ascending order, keyed 0..n-1
     */
    private static function tailPercentile(
        array $sorted,
        int $percent,
    ): ?int {
        if (count($sorted) < self::samplesFor($percent)) {
            return null;
        }

        return self::percentile(
            $sorted,
            $percent / 100,
        );
    }

    /**
     * @param array<int, int> $sorted values in ascending order, keyed 0..n-1
     */
    private static function percentile(
        array $sorted,
        float $p,
    ): int {
        $n = count($sorted);
        $idx = (int) floor($p * ($n - 1));

        return $sorted[$idx];
    }
}
