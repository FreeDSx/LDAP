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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use function array_map;
use function array_push;
use function array_unique;
use function hash;
use function implode;
use function sort;

use const SORT_STRING;

/**
 * Tells one collection of stored definitions from another, whichever sets hold them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaFingerprint
{
    /**
     * Never the fingerprint of any sets, for stored ones that cannot be read.
     */
    public const UNREADABLE = 'unreadable';

    private function __construct() {}

    /**
     * @param list<SchemaSet> $sets
     */
    public static function of(array $sets): string
    {
        $definitions = [];

        foreach ($sets as $set) {
            array_push(
                $definitions,
                ...self::definitionsOf($set),
            );
        }

        $definitions = array_unique($definitions);
        sort(
            $definitions,
            SORT_STRING,
        );

        return hash(
            'sha256',
            implode(
                "\0",
                $definitions,
            ),
        );
    }

    /**
     * @return list<string>
     */
    private static function definitionsOf(SchemaSet $set): array
    {
        $definitions = [];

        foreach ($set->descriptions() as $kind => $descriptions) {
            // Definitions of two kinds may share one description.
            array_push(
                $definitions,
                ...array_map(
                    static fn(string $description): string => $kind . ' ' . $description,
                    $descriptions,
                ),
            );
        }

        return $definitions;
    }
}
