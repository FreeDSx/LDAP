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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function array_map;

/**
 * Builds the cn=config entries that hold the others, which the server rewrites on every start.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigContextBuilder
{
    public const OBJECT_CLASS = 'freeDSxServerConfig';

    /**
     * The subtree holding the settings meant to be the same on every server.
     */
    public const SHARED_DN = 'cn=shared,' . NamingContextRegistry::CONFIG_SUFFIX;

    /**
     * Holds the password policies of the accounts the server owns, kept by each server for itself.
     */
    public const SYSTEM_POLICIES_DN = 'cn=system policies,' . NamingContextRegistry::CONFIG_SUFFIX;

    /**
     * The configuration entries, ordered parent-first so each exists before the entries beneath it.
     *
     * @return list<Entry>
     */
    public function build(): array
    {
        return array_map(
            self::container(...),
            [
                NamingContextRegistry::CONFIG_SUFFIX,
                self::SYSTEM_POLICIES_DN,
                self::SHARED_DN,
                NodeEntry::CONTAINER_DN,
            ],
        );
    }

    private static function container(string $dn): Entry
    {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => [ObjectClassOid::NAME_TOP, self::OBJECT_CLASS],
                'cn' => [(new Dn($dn))->getRdn()->getValue()],
            ],
        );
    }
}
