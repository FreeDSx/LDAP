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
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;

use function random_bytes;
use function strlen;

/**
 * The entry holding the SASL settings every server shares.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SaslEntry implements SeededEntryInterface
{
    public const OBJECT_CLASS = 'freeDSxSasl';

    public const SECRET = 'freeDSxScramMockSecret';

    public const SECRET_BYTES = 32;

    public function dn(): Dn
    {
        return ConfigDn::Sasl->dn();
    }

    public function settings(): array
    {
        return [];
    }

    public function seed(ServerOptions $options): Entry
    {
        return Entry::fromArray(
            ConfigDn::Sasl->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => [ConfigDn::Sasl->dn()->getRdn()->getValue()],
                self::SECRET => [random_bytes(self::SECRET_BYTES)],
            ],
        );
    }

    public function isOverridden(
        Entry $stored,
        ServerOptions $options,
    ): bool {
        return false;
    }

    /**
     * @throws InvalidArgumentException when the entry no longer holds a secret of the expected length
     */
    public function assertValid(Entry $entry): void
    {
        if (strlen((string) $entry->get(self::SECRET)?->firstValue()) === self::SECRET_BYTES) {
            return;
        }

        throw new InvalidArgumentException('The SASL settings must hold a SCRAM secret of the expected length.');
    }
}
