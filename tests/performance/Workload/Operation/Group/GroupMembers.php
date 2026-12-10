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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group;

use LogicException;
use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Support\FreeDSx\Ldap\Seed\SeedDn;

/**
 * The group a worker owns and the member pools its add and remove ops draw from.
 */
final class GroupMembers
{
    /**
     * Each worker gets its own group, keeping one worker's members from colliding with another's.
     */
    private readonly string $dn;

    /**
     * @var list<string> Seeded DNs not currently in the group; member adds draw from here.
     */
    private array $spare;

    /**
     * @var list<string> DNs this worker put in the group; member removals draw from here.
     */
    private array $added = [];

    public function __construct(
        private readonly int $workerId,
        private readonly Config $config,
        private readonly SeedDn $seedDn,
    ) {
        $this->dn = $this->config->seed->groups > 0
            ? $this->seedDn->group('load-group-' . ($this->workerId % $this->config->seed->groups))
            : '';
        $this->spare = $this->buildSpare();
    }

    public function dn(): string
    {
        return $this->dn;
    }

    public function hasSpare(): bool
    {
        return $this->spare !== [];
    }

    public function hasAdded(): bool
    {
        return $this->added !== [];
    }

    public function drawSpare(): string
    {
        return $this->draw($this->spare);
    }

    public function drawAdded(): string
    {
        return $this->draw($this->added);
    }

    public function markAdded(string $dn): void
    {
        $this->added[] = $dn;
    }

    public function markRemoved(string $dn): void
    {
        $this->spare[] = $dn;
    }

    /**
     * @return list<string>
     */
    public function seeded(): array
    {
        $members = [];

        for ($i = 1; $i <= $this->config->seed->groupSize; $i++) {
            $members[] = $this->seedDn->person($i);
        }

        return $members;
    }

    public function reset(): void
    {
        $this->spare = $this->buildSpare();
        $this->added = [];
    }

    /**
     * @param list<string> $pool
     */
    private function draw(array &$pool): string
    {
        $dn = array_pop($pool);

        if ($dn === null) {
            throw new LogicException('A group op drew from an empty member pool.');
        }

        return $dn;
    }

    /**
     * @return list<string>
     */
    private function buildSpare(): array
    {
        $clients = max(
            $this->config->run->clients,
            1,
        );
        $spare = [];

        for ($i = $this->config->seed->groupSize + 1; $i <= $this->config->seed->entries; $i++) {
            if ($i % $clients === $this->workerId % $clients) {
                $spare[] = $this->seedDn->person($i);
            }
        }

        return $spare;
    }
}
