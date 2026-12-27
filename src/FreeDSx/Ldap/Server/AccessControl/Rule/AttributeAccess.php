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

namespace FreeDSx\Ldap\Server\AccessControl\Rule;

/**
 * The access direction an attribute rule applies to.
 *
 * Only a rule may be Write or Both.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum AttributeAccess
{
    case Read;

    /**
     * Writing the attribute of an entry being added.
     */
    case Add;

    /**
     * Writing the attribute of an entry that exists.
     */
    case Modify;

    /**
     * Both Add and Modify.
     */
    case Write;

    case Both;

    /**
     * Whether a rule with this scope applies to the requested access direction.
     */
    public function includes(self $requested): bool
    {
        return match ($this) {
            self::Both => true,
            self::Write => $requested !== self::Read && $requested !== self::Both,
            default => $this === $requested,
        };
    }
}
