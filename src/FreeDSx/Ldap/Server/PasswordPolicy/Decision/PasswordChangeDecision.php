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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Decision;

/**
 * An accepted password change: the bookkeeping to store with it, and whether it drops history it could not read.
 */
final readonly class PasswordChangeDecision
{
    public function __construct(
        public OperationalChanges $changes,
        public bool $dropsUnreadableHistory = false,
    ) {}

    public static function none(): self
    {
        return new self(OperationalChanges::none());
    }
}
