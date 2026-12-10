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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search;

use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Search\Filters;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationInterface;

/**
 * A size-limited single-level search listing the people under the write base.
 */
final readonly class SearchList implements OperationInterface
{
    public function __construct(
        private SearchRequests $searches,
        private EntryCounter $counter,
        private string $writeBase,
    ) {}

    public static function name(): string
    {
        return 'search-list';
    }

    public static function flags(): array
    {
        return [OperationFlag::ReturnsEntries];
    }

    public static function create(OperationContext $context): self
    {
        return new self(
            $context->searches,
            $context->counter,
            $context->config->directory->writeBase,
        );
    }

    public function run(LdapClient $client): int
    {
        $request = $this->searches->request(Filters::equal(
            'objectClass',
            'inetOrgPerson',
        ))
            ->base($this->writeBase)
            ->useSingleLevelScope();

        return $this->counter->count(
            $client,
            $this->searches->limitSize($request),
        );
    }
}
