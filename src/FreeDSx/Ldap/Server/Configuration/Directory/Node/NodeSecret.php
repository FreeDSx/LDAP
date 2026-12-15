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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Text;
use SensitiveParameter;

use function sprintf;

/**
 * What a node's password must be, as a node can sync every entry with its hash.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeSecret
{
    public const MIN_LENGTH = 32;

    /**
     * The length of a secret the server generates for a node, 256 bits as hex.
     */
    public const GENERATED_LENGTH = 64;

    /**
     * Refuses a cleartext password for a node that is shorter than a node's secret may be.
     *
     * @throws OperationException
     */
    public static function assertLongEnough(
        Dn $dn,
        #[SensitiveParameter]
        string $password,
    ): void {
        if (!NodeEntry::isNode($dn) || Text::lengthOf($password) >= self::MIN_LENGTH) {
            return;
        }

        throw new OperationException(
            sprintf(
                'A node password must be at least %d characters.',
                self::MIN_LENGTH,
            ),
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    /**
     * Refuses a pre-hashed password the caller found for a node, whose length no one could then check.
     *
     * @throws OperationException
     */
    public static function refusePreHashedFor(Dn $dn): void
    {
        if (!NodeEntry::isNode($dn)) {
            return;
        }

        throw new OperationException(
            'A node password cannot be supplied pre-hashed.',
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }
}
