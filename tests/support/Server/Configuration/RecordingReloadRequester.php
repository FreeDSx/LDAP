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

namespace Tests\Support\FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;

/**
 * Counts the reloads asked for, in place of signalling a running server.
 */
final class RecordingReloadRequester implements ReloadRequesterInterface
{
    public int $requests = 0;

    public function request(): void
    {
        $this->requests++;
    }
}
