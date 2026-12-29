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

use Closure;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use PDO;

/**
 * Hands the serialized writer its own connection and every other caller the reads connection.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class RoutingPdoConnectionProvider implements PdoConnectionProviderInterface
{
    public function __construct(
        private readonly StorageConnections $connections,
        private readonly WriteScope $scope,
    ) {}

    public function get(): PDO
    {
        return $this->route()->get();
    }

    public function txState(): PdoTxState
    {
        return $this->route()->txState();
    }

    public function onConnectionClosed(Closure $listener): void
    {
        $this->connections->reads->onConnectionClosed($listener);
        $this->connections->writes->onConnectionClosed($listener);
    }

    public function reset(): void
    {
        $this->connections->reads->reset();
        $this->connections->writes->reset();
        $this->connections->longReads?->reset();
    }

    public function discard(): void
    {
        $this->route()->discard();
    }

    public function apart(Closure $read): mixed
    {
        return $this->route()->apart($read);
    }

    public function release(): void
    {
        $this->route()->release();
        $this->connections->longReads?->release();
    }

    /**
     * The writer's connection holds its open transaction, which a reads connection cannot see.
     */
    private function route(): PdoConnectionProviderInterface
    {
        return $this->scope->isActive()
            ? $this->connections->writes
            : $this->connections->reads;
    }
}
