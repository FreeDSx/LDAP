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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Performance\FreeDSx\Ldap\Workload\Connector;
use Tests\Performance\FreeDSx\Ldap\Workload\HeldConnection;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\PersonBinder;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\PersonConnection;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\PersonLookup;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Group\GroupMembers;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\EntryCounter;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search\SearchRequests;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Write\OwnedEntries;
use Tests\Support\FreeDSx\Ldap\Seed\SeedDn;

/**
 * The state one worker's ops share, letting ops that draw on the same state see each other's changes.
 */
final readonly class OperationContext
{
    public function __construct(
        public Config $config,
        public Connector $connector,
        public SearchRequests $searches,
        public EntryCounter $counter,
        public SeedPicks $picks,
        public OwnedEntries $ownedEntries,
        public GroupMembers $groupMembers,
        public PersonConnection $personConnection,
        public PersonBinder $personBinder,
    ) {}

    public static function forWorker(
        int $workerId,
        Config $config,
        Connector $connector,
    ): self {
        // The load groups sit beside the people, under the write base.
        $seedDn = SeedDn::fromBaseDn(
            $config->directory->baseDn,
            $config->directory->writeBase,
            $config->directory->writeBase,
        );
        $personConnection = new PersonConnection(new HeldConnection($connector));

        return new self(
            config: $config,
            connector: $connector,
            searches: new SearchRequests($config),
            counter: new EntryCounter(),
            picks: new SeedPicks(
                $config,
                $seedDn,
            ),
            ownedEntries: new OwnedEntries(
                $workerId,
                $config->directory->writeBase,
            ),
            groupMembers: new GroupMembers(
                $workerId,
                $config,
                $seedDn,
            ),
            personConnection: $personConnection,
            personBinder: new PersonBinder(
                new PersonLookup(
                    $config->directory->baseDn,
                    $seedDn,
                ),
                $personConnection,
            ),
        );
    }

    /**
     * Closes the connections the shared state holds, once for all the ops that use them.
     */
    public function close(): void
    {
        $this->personConnection->close();
    }
}
