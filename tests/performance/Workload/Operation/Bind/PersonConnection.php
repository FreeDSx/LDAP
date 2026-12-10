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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind;

use FreeDSx\Ldap\Exception\BindException;
use Tests\Performance\FreeDSx\Ldap\Workload\HeldConnection;
use Throwable;

/**
 * The connection seeded people bind on, kept apart so the worker's own identity never changes.
 */
final readonly class PersonConnection
{
    public function __construct(
        private HeldConnection $connection,
    ) {}

    public function open(): void
    {
        $this->connection->open();
    }

    /**
     * Binds as a person, closing the connection only when no server answered, as a heard rejection leaves it usable.
     */
    public function bind(
        string $dn,
        string $password,
    ): void {
        try {
            $this->connection->client()->bind(
                $dn,
                $password,
            );
        } catch (Throwable $e) {
            $this->closeUnlessAnswered($e);

            throw $e;
        }
    }

    public function close(): void
    {
        $this->connection->close();
    }

    private function closeUnlessAnswered(Throwable $e): void
    {
        if ($e instanceof BindException && $e->isAnswered()) {
            return;
        }

        $this->connection->close();
    }
}
