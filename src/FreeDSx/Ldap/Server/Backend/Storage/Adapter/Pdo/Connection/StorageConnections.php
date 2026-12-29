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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

/**
 * The connections a server reaches its database with, by what each is used for.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StorageConnections
{
    /**
     * @param PdoConnectionProviderInterface $writes Used by the queued writes, one of which runs at a time.
     * @param ?PdoConnectionProviderInterface $longReads Null when they run like any other read.
     */
    public function __construct(
        public PdoConnectionProviderInterface $reads,
        public PdoConnectionProviderInterface $writes,
        public ?PdoConnectionProviderInterface $longReads = null,
    ) {}
}
