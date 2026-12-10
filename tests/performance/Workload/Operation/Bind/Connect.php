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

use FreeDSx\Ldap\LdapClient;
use Tests\Performance\FreeDSx\Ldap\Workload\Connector;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;

/**
 * Opens, binds and closes a new connection, timing how long a client waits to be served while the server is busy.
 */
final readonly class Connect implements OperationInterface
{
    public function __construct(
        private Connector $connector,
    ) {}

    public static function name(): string
    {
        return 'connect';
    }

    public static function flags(): array
    {
        return [];
    }

    public static function create(OperationContext $context): self
    {
        return new self($context->connector);
    }

    public function run(LdapClient $client): int
    {
        $this->connector->disconnect($this->connector->connect());

        return 0;
    }
}
