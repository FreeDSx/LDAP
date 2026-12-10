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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Support\FreeDSx\Ldap\Seed\SeedDn;

/**
 * Random picks among the seeded entries and the fixture entry every directory holds.
 */
final readonly class SeedPicks
{
    private const FIXTURE_CN = 'alice';

    private string $fixtureDn;

    /**
     * @var list<string> DNs known to exist at startup, read when no seeded entry is picked.
     */
    private array $fixedReadDns;

    public function __construct(
        private Config $config,
        private SeedDn $seedDn,
    ) {
        $this->fixtureDn = 'cn=' . self::FIXTURE_CN . ',' . $this->seedDn->people;
        $this->fixedReadDns = [
            $this->config->directory->baseDn,
            $this->seedDn->people,
            $this->fixtureDn,
        ];
    }

    public function fixtureDn(): string
    {
        return $this->fixtureDn;
    }

    public function fixtureMail(): string
    {
        return $this->seedDn->mail(self::FIXTURE_CN);
    }

    public function seedIndex(): int
    {
        return mt_rand(
            1,
            $this->config->seed->entries,
        );
    }

    public function readDn(): string
    {
        if ($this->picksSeeded()) {
            return $this->seedDn->person($this->seedIndex());
        }

        return $this->fixedReadDns[array_rand($this->fixedReadDns)];
    }

    public function equalityFilter(): FilterInterface
    {
        $cn = $this->picksSeeded()
            ? $this->seedDn->personCn($this->seedIndex())
            : self::FIXTURE_CN;

        if (mt_rand(0, 1) === 0) {
            return Filters::equal(
                'cn',
                $cn,
            );
        }

        return Filters::equal(
            'mail',
            $this->seedDn->mail($cn),
        );
    }

    /**
     * Picks a seeded entry four times in five while any are seeded, leaving the rest to the fixed entries.
     */
    private function picksSeeded(): bool
    {
        if ($this->config->seed->entries < 1) {
            return false;
        }

        return mt_rand(
            1,
            100,
        ) <= 80;
    }
}
