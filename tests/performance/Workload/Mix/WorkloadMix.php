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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Mix;

use InvalidArgumentException;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationRegistry;

/**
 * Draws ops in proportion to the weights a "bind=5,search-read=90,add=2" spec gives them.
 */
final class WorkloadMix
{
    /**
     * @var array<string, int> op name -> declared weight
     */
    private readonly array $weights;

    /**
     * @var list<string> ops indexed in order matching $cumulative
     */
    private readonly array $ops;

    /**
     * @var list<int> cumulative weights (strictly increasing)
     */
    private readonly array $cumulative;

    private readonly int $total;

    public function __construct(string $spec)
    {
        $weights = $this->combine($this->parse($spec));
        $total = array_sum($weights);

        if ($total <= 0) {
            throw new InvalidArgumentException('Workload mix weights must sum to a positive value.');
        }

        $this->weights = $weights;
        $this->ops = array_keys($weights);
        $this->cumulative = $this->accumulate($weights);
        $this->total = $total;
    }

    /**
     * Writes weights keyed by op class as the comma-separated spec a --mix option takes.
     *
     * @param array<class-string<OperationInterface>, int> $weights
     */
    public static function spec(array $weights): string
    {
        $parts = [];

        foreach ($weights as $operation => $weight) {
            $parts[] = $operation::name() . '=' . $weight;
        }

        return implode(
            ',',
            $parts,
        );
    }

    public function pick(): string
    {
        $roll = mt_rand(
            1,
            $this->total,
        );

        foreach ($this->cumulative as $idx => $bound) {
            if ($roll <= $bound) {
                return $this->ops[$idx];
            }
        }

        return $this->ops[count($this->ops) - 1];
    }

    /**
     * @return array<string, int>
     */
    public function weights(): array
    {
        return $this->weights;
    }

    /**
     * @param list<string> $ops
     */
    public function drawsAny(array $ops): bool
    {
        foreach ($ops as $op) {
            if (isset($this->weights[$op])) {
                return true;
            }
        }

        return false;
    }

    public function describe(): string
    {
        $parts = [];

        foreach ($this->weights as $op => $weight) {
            $parts[] = "{$op}={$weight}";
        }

        return implode(
            ', ',
            $parts,
        );
    }

    /**
     * @return non-empty-list<array{string, int}>
     */
    private function parse(string $spec): array
    {
        $pairs = [];
        $parts = explode(
            ',',
            $spec,
        );

        foreach ($parts as $part) {
            $part = trim($part);

            if ($part === '') {
                continue;
            }

            $pairs[] = $this->parsePair($part);
        }

        if ($pairs === []) {
            throw new InvalidArgumentException('Workload mix spec is empty.');
        }

        return $pairs;
    }

    /**
     * Sums the weights of an op named more than once, keeping the order each op was first named in.
     *
     * @param list<array{string, int}> $pairs
     *
     * @return array<string, int>
     */
    private function combine(array $pairs): array
    {
        $combined = [];

        foreach ($pairs as [$op, $weight]) {
            $combined[$op] = ($combined[$op] ?? 0) + $weight;
        }

        return $combined;
    }

    /**
     * @param array<string, int> $weights
     *
     * @return list<int>
     */
    private function accumulate(array $weights): array
    {
        $cumulative = [];
        $running = 0;

        foreach ($weights as $weight) {
            $running += $weight;
            $cumulative[] = $running;
        }

        return $cumulative;
    }

    /**
     * @return array{string, int}
     */
    private function parsePair(string $pair): array
    {
        $eq = strpos(
            $pair,
            '=',
        );

        if ($eq === false) {
            throw new InvalidArgumentException("Invalid mix entry \"{$pair}\": expected op=weight.");
        }

        $op = strtolower(trim(substr(
            $pair,
            0,
            $eq,
        )));
        $weight = (int) trim(substr(
            $pair,
            $eq + 1,
        ));
        $this->assertSupported($op);

        if ($weight <= 0) {
            throw new InvalidArgumentException("Mix weight for \"{$op}\" must be positive, got {$weight}.");
        }

        return [$op, $weight];
    }

    private function assertSupported(string $op): void
    {
        $supported = OperationRegistry::names();

        if (in_array($op, $supported, true)) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'Unsupported op "%s" in mix. Supported: %s.',
            $op,
            implode(
                ', ',
                $supported,
            ),
        ));
    }
}
