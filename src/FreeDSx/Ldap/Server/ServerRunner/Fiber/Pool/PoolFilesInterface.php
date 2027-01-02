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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Files\SharedFile;

/**
 * The files that the processes of a pool share, one handle for each by its id and the last for the pool itself.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PoolFilesInterface
{
    /**
     * @return non-empty-list<SharedFile>
     * @throws FileException
     */
    public function counters(): array;

    /**
     * @return non-empty-list<SharedFile>
     * @throws FileException
     */
    public function metrics(): array;
}
