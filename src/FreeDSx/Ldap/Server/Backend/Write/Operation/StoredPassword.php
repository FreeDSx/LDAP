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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;

/**
 * The userPassword an entry stores: validated against the limits and the writer, then encoded for storage.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredPassword
{
    public function __construct(
        private StoredPasswordGuard $guard,
        private PasswordStorageEncoder $encoder,
    ) {}

    /**
     * The userPassword values an entry holds, read before a write to mark which values it may keep as they are.
     *
     * @return list<string>
     */
    public function valuesOf(Entry $entry): array
    {
        return $this->guard->valuesOf($entry);
    }

    /**
     * @param list<string> $heldBefore The values the entry held before the write.
     *
     * @throws OperationException
     */
    public function prepareForStorage(
        Entry $entry,
        array $heldBefore,
        WriteContext $context,
    ): void {
        $this->guard->assertStorable(
            $entry,
            $heldBefore,
            $context,
        );
        $this->encoder->encode(
            $entry,
            $heldBefore,
            $context,
        );
    }
}
