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

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask;

/**
 * Background work that runs until it is stopped.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface LongLivedRunnableInterface
{
    /**
     * Blocks until stopped, as a return or a throw before then counts as a failure.
     */
    public function run(): void;

    /**
     * Ends the run; safe to call from a signal handler or another coroutine.
     */
    public function stop(): void;
}
