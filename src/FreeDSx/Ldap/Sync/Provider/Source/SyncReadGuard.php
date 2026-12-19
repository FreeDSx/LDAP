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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeReadGuardInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\ReadDeadline;

use function microtime;

/**
 * Stops a sync's journal read once the consumer gives up on the sync or its time limit passes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncReadGuard implements ChangeReadGuardInterface
{
    public function __construct(
        private OperationSignalInterface $signal,
        private ?ReadDeadline $deadline = null,
    ) {}

    /**
     * @throws OperationSignalledException
     * @throws OperationException
     */
    public function beforeRecord(): void
    {
        if ($this->signal->dueAt() !== INF) {
            $this->signal->checkpoint(microtime(true));
        }

        $this->deadline?->assertNotPassed();
    }
}
