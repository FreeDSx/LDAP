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
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Seed\SeedDn;

/**
 * Finds a seeded person by mail, the lookup an application makes before binding as a user.
 */
final readonly class PersonLookup
{
    public function __construct(
        private string $baseDn,
        private SeedDn $seedDn,
    ) {}

    public function dnOf(
        LdapClient $client,
        int $index,
    ): string {
        $person = $client->search(
            Operations::search(
                Filters::equal(
                    'mail',
                    $this->seedDn->mail($this->seedDn->personCn($index)),
                ),
                SearchRequest::ATTRIBUTES_NONE,
            )
                ->base($this->baseDn)
                ->useSubtreeScope(),
        )->first();

        if ($person === null) {
            throw new RuntimeException('No seeded person was found to bind as.');
        }

        return $person->getDn()->toString();
    }
}
