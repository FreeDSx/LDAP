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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;

/**
 * Has a process of a pool ask for a reload of every worker.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SharedReloadRequester implements ReloadRequesterInterface
{
    public function __construct(private ReloadRounds $reloadRounds) {}

    public function request(): void
    {
        $this->reloadRounds->ask();
    }
}
