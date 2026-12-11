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
use FreeDSx\Ldap\LdapClient;

/**
 * Finds a seeded person by mail and binds as them, the lookup and bind an application makes to authenticate a user.
 */
final readonly class PersonBinder
{
    public function __construct(
        private PersonLookup $people,
        private PersonConnection $connection,
    ) {}

    public function open(): void
    {
        $this->connection->open();
    }

    /**
     * @throws BindException when the server refuses the bind
     */
    public function bind(
        LdapClient $client,
        int $index,
        string $password,
    ): void {
        $this->connection->bind(
            $this->people->dnOf(
                $client,
                $index,
            ),
            $password,
        );
    }
}
