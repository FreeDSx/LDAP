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

use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\Auth;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\AuthFail;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\Bind;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\Connect;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group\GroupAddMember;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group\GroupDelMember;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group\GroupReadRange;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group\GroupReset;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group\SearchMemberOf;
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
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\Compare;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write\Add;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write\Delete;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write\Modify;

/**
 * Every op a mix can draw, in the order help text and reports list them.
 */
final readonly class OperationRegistry
{
    private const OPERATIONS = [
        Bind::class,
        Connect::class,
        Auth::class,
        AuthFail::class,
        SearchRead::class,
        SearchEq::class,
        SearchSub::class,
        SearchSubstr::class,
        SearchSuffix::class,
        SearchRange::class,
        SearchList::class,
        SearchAnd::class,
        SearchOr::class,
        SearchSort::class,
        SearchPaged::class,
        SearchVlv::class,
        Compare::class,
        Add::class,
        Modify::class,
        Delete::class,
        GroupAddMember::class,
        GroupDelMember::class,
        GroupReset::class,
        GroupReadRange::class,
        SearchMemberOf::class,
    ];

    /**
     * @return list<string>
     */
    public static function names(): array
    {
        return array_map(
            static fn(string $operation): string => $operation::name(),
            self::operations(),
        );
    }

    /**
     * @return list<string>
     */
    public static function namesFlagged(OperationFlag $flag): array
    {
        $names = [];

        foreach (self::operations() as $operation) {
            if (in_array($flag, $operation::flags(), true)) {
                $names[] = $operation::name();
            }
        }

        return $names;
    }

    /**
     * Builds every op for one worker over the state its context shares between them.
     */
    public static function build(OperationContext $context): OperationSet
    {
        $operations = [];

        foreach (self::operations() as $operation) {
            $operations[$operation::name()] = $operation::create($context);
        }

        return new OperationSet(
            $operations,
            $context,
        );
    }

    /**
     * Typed as the interface for the dead-code check, which reads a typed constant as its literal class names.
     *
     * @return list<class-string<OperationInterface>>
     */
    private static function operations(): array
    {
        return self::OPERATIONS;
    }
}
