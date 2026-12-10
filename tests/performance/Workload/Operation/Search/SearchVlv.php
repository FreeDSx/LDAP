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
use Tests\Performance\FreeDSx\Ldap\Workload\HeldConnection;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\ClosableOperationInterface;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\PreparedOperationInterface;

/**
 * Fetches one window of a VLV (draft-ietf-ldapext-ldapv3-vlv) view per op, sorted by sn and sized like a page.
 */
final readonly class SearchVlv implements PreparedOperationInterface, ClosableOperationInterface
{
    public function __construct(
        private SearchRequests $searches,
        private VlvView $view,
    ) {}

    public static function name(): string
    {
        return 'search-vlv';
    }

    public static function flags(): array
    {
        return [OperationFlag::ReturnsEntries];
    }

    public static function create(OperationContext $context): self
    {
        return new self(
            $context->searches,
            new VlvView(
                new HeldConnection($context->connector),
                $context->searches,
            ),
        );
    }

    public function prepare(LdapClient $client): void
    {
        $this->view->advance($this->searches->pageSize() ?? $client->getOptions()->getPageSize());
    }

    public function run(LdapClient $client): int
    {
        return $this->view->read();
    }

    public function close(): void
    {
        $this->view->close();
    }
}
