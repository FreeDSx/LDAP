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

/**
 * How far a process of a pool has come with a reload round.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ReloadStep
{
    /**
     * The pool wants every worker to apply it.
     */
    case Requested;

    /**
     * A worker is about to read the configuration for it.
     */
    case Begun;

    /**
     * A running worker serves its configuration.
     */
    case Applied;

    /**
     * A worker that started after the request serves its configuration.
     */
    case StartedWith;

    public function counter(): Counter
    {
        return match ($this) {
            self::Requested => Counter::RequestedReload,
            self::Begun => Counter::BegunReload,
            self::Applied => Counter::AppliedReload,
            self::StartedWith => Counter::StartedWithReload,
        };
    }
}
