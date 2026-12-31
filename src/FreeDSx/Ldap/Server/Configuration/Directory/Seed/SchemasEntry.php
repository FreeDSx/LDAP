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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;

/**
 * The entry the schema sets are stored beneath. It holds no settings of its own.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemasEntry implements SeededEntryInterface
{
    public function dn(): Dn
    {
        return ConfigDn::Schemas->dn();
    }

    public function settings(): array
    {
        return [];
    }

    public function seed(ServerOptions $options): Entry
    {
        return Entry::fromArray(
            ConfigDn::Schemas->value,
            [
                AttributeTypeOid::NAME_OBJECT_CLASS => [
                    ObjectClassOid::NAME_TOP,
                    ObjectClassOid::NAME_FREEDSX_SERVER_CONFIG,
                ],
                AttributeTypeOid::NAME_CN => [ConfigDn::Schemas->dn()->getRdn()->getValue()],
            ],
        );
    }

    public function overridden(
        Entry $stored,
        ServerOptions $options,
    ): array {
        return [];
    }

    public function assertValid(Entry $entry): void {}
}
