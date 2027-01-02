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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Forked;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolFilesInterface;
use FreeDSx\Ldap\Server\System\Files\SharedFile;

/**
 * The files of a pool that opens them for its processes before it forks.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ForkedPoolFiles implements PoolFilesInterface
{
    /**
     * @param int $processes How many processes share the files, counting the pool itself.
     */
    public function __construct(private int $processes) {}

    public function counters(): array
    {
        return SharedFile::openForEach($this->processes);
    }

    public function metrics(): array
    {
        return SharedFile::openForEach($this->processes);
    }
}
