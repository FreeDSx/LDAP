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

use Closure;

/**
 * A unit of background work that runs continuously until shutdown, started again whenever it ends before then.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LongLivedTask
{
    /**
     * @param Closure(): LongLivedRunnableInterface $make Builds a fresh instance for each start, as a crash may break one.
     */
    public function __construct(
        public string $name,
        public Closure $make,
    ) {}
}
