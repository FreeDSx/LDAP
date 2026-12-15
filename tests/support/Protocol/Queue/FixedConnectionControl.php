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

namespace Tests\Support\FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Ldap\Protocol\Queue\ConnectionControl;

/**
 * A connection that is encrypted or not from the start, for tests that only ask which.
 */
final readonly class FixedConnectionControl implements ConnectionControl
{
    public function __construct(private bool $isEncrypted) {}

    public function isEncrypted(): bool
    {
        return $this->isEncrypted;
    }

    public function hasBufferedInput(): bool
    {
        return false;
    }

    public function encrypt(): static
    {
        return $this;
    }

    public function close(): void {}
}
