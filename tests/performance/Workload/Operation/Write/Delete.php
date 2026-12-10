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
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\SubstitutingOperationInterface;

/**
 * Deletes an entry this worker owns.
 */
final readonly class Delete implements SubstitutingOperationInterface
{
    public function __construct(
        private OwnedEntries $entries,
    ) {}

    public static function name(): string
    {
        return 'delete';
    }

    public static function flags(): array
    {
        return [];
    }

    public static function create(OperationContext $context): self
    {
        return new self($context->ownedEntries);
    }

    /**
     * Runs as an add while this worker owns no entry to delete.
     */
    public function effectiveName(): string
    {
        return $this->entries->isEmpty()
            ? Add::name()
            : self::name();
    }

    public function run(LdapClient $client): int
    {
        $dn = $this->entries->pick();
        $client->delete($dn);
        $this->entries->release($dn);

        return 0;
    }
}
