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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;

use function array_map;

/**
 * Builds the cn=config and cn=shared entries that hold the others, which the server rewrites on every start.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigContextBuilder
{
    public const OBJECT_CLASS = 'freeDSxServerConfig';

    /**
     * @param bool $holdsShared Whether the server builds cn=shared, which a replica receives instead.
     */
    public function __construct(private bool $holdsShared = true) {}

    /**
     * The configuration entries, ordered parent-first so each exists before the entries beneath it.
     *
     * @return list<Entry>
     */
    public function build(): array
    {
        return array_map(
            self::container(...),
            $this->holdsShared
                ? [
                    ConfigDn::Root,
                    ConfigDn::SystemPolicies,
                    ConfigDn::Shared,
                    ConfigDn::Nodes,
                    ConfigDn::PasswordPolicies,
                ]
                : [
                    ConfigDn::Root,
                    ConfigDn::SystemPolicies,
                ],
        );
    }

    private static function container(ConfigDn $dn): Entry
    {
        return Entry::fromArray(
            $dn->value,
            [
                'objectClass' => [ObjectClassOid::NAME_TOP, self::OBJECT_CLASS],
                'cn' => [$dn->dn()->getRdn()->getValue()],
            ],
        );
    }
}
