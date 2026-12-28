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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

/**
 * A unix socket satisfies a provider that requires a confidential connection for replication.
 */
final class ReplicationUnixSocketTest extends ServerTestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const NODE_PASSWORD = 'a-node-secret-long-enough-for-a-node';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->requireUnix('Cannot construct unix based socket on Windows.');
        $this->createServerProcess(
            'unix',
            [
                '--manager',
                '--require-sync-confidentiality',
            ],
        );
    }

    public function test_a_sync_over_a_unix_socket_is_served(): void
    {
        $manager = $this->buildClient('unix');
        $manager->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );
        $manager->create(NodeFixture::registration(
            self::NODE_DN,
            self::NODE_PASSWORD,
        ));
        $manager->unbind();

        $node = $this->buildClient('unix');
        $node->bind(
            self::NODE_DN,
            self::NODE_PASSWORD,
        );
        $sync = $node->syncRepl();
        $sync->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
        $entryDNs = [];
        $sync->poll(static function (SyncEntryResult $result) use (&$entryDNs): void {
            $entryDNs[] = strtolower($result->getEntry()->getDn()->toString());
        });

        self::assertContains(
            'dc=foo,dc=bar',
            $entryDNs,
        );
    }
}
