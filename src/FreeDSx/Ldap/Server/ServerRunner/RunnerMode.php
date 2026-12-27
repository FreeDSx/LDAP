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

namespace FreeDSx\Ldap\Server\ServerRunner;

/**
 * The process model the server runs under, selecting the runner and runner-appropriate collaborators.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum RunnerMode: string
{
    case Pcntl = 'pcntl';

    case Swoole = 'swoole';

    case Fiber = 'fiber';

    /**
     * Whether one process serves many clients rather than each client having its own.
     */
    public function sharesProcess(): bool
    {
        return match ($this) {
            self::Pcntl => false,
            self::Swoole,
            self::Fiber => true,
        };
    }
}
