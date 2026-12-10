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

use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\Auth;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\Bind;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\Connect;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\Compare;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchAnd;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchEq;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchList;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchOr;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchPaged;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchRange;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchRead;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchSort;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchSub;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchSubstr;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchSuffix;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchVlv;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write\Add;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write\Delete;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write\Modify;

/**
 * Every op that needs no seeded group, weighted toward the reads a directory mostly serves.
 */
final readonly class DefaultMix
{
    /**
     * Listed in draw order, which a fixed RNG seed depends on.
     *
     * @var array<class-string<OperationInterface>, int>
     */
    private const WEIGHTS = [
        Bind::class => 5,
        Auth::class => 5,
        Connect::class => 2,
        SearchRead::class => 35,
        SearchEq::class => 20,
        SearchSub::class => 8,
        SearchList::class => 4,
        SearchSort::class => 3,
        SearchPaged::class => 2,
        SearchVlv::class => 2,
        SearchAnd::class => 2,
        SearchOr::class => 2,
        SearchSubstr::class => 1,
        SearchSuffix::class => 1,
        SearchRange::class => 1,
        Compare::class => 2,
        Add::class => 2,
        Modify::class => 2,
        Delete::class => 1,
    ];

    /**
     * The mix as the comma-separated weights a --mix option takes.
     */
    public static function spec(): string
    {
        $parts = [];

        foreach (self::WEIGHTS as $operation => $weight) {
            $parts[] = $operation::name() . '=' . $weight;
        }

        return implode(
            ',',
            $parts,
        );
    }
}
