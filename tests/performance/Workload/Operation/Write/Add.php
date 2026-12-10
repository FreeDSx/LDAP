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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write;

use FreeDSx\Ldap\LdapClient;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;

/**
 * Adds an entry this worker then owns for its modifies and deletes.
 */
final readonly class Add implements OperationInterface
{
    public function __construct(
        private OwnedEntries $entries,
    ) {}

    public static function name(): string
    {
        return 'add';
    }

    public static function flags(): array
    {
        return [];
    }

    public static function create(OperationContext $context): self
    {
        return new self($context->ownedEntries);
    }

    public function run(LdapClient $client): int
    {
        $entry = $this->entries->next();
        $client->create($entry);
        $this->entries->own($entry->getDn()->toString());

        return 0;
    }
}
