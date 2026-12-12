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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

/**
 * Keeps the server configuration, and the credentials it holds, out of content synchronization.
 */
final class ConfigurationSyncServerTest extends ServerTestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const NODE_PASSWORD = 'a-node-secret';

    private const ALIAS_DN = 'cn=toconfig,dc=foo,dc=bar';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--sasl',
                '--manager',
            ],
        );
    }

    #[DataProvider('serverConfigurationBases')]
    public function test_a_registered_node_cannot_sync_the_server_configuration(string $base): void
    {
        $this->registerNode();

        $this->assertSyncRefused(
            $this->boundAs(
                self::NODE_DN,
                self::NODE_PASSWORD,
            ),
            $base,
        );
    }

    #[DataProvider('serverConfigurationBases')]
    public function test_the_manager_cannot_sync_the_server_configuration(string $base): void
    {
        $this->assertSyncRefused(
            $this->boundAs(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            ),
            $base,
        );
    }

    public function test_an_alias_cannot_lead_a_sync_into_the_server_configuration(): void
    {
        $this->registerNode();
        $this->asManager(static fn(LdapClient $manager) => $manager->create(Entry::fromArray(
            self::ALIAS_DN,
            [
                'objectClass' => ['top', 'alias', 'extensibleObject'],
                'cn' => 'toconfig',
                'aliasedObjectName' => ConfigDn::Root->value,
            ],
        )));

        $this->assertSyncRefused(
            $this->boundAs(
                self::NODE_DN,
                self::NODE_PASSWORD,
            ),
            self::ALIAS_DN,
            SearchRequest::DEREF_FINDING_BASE_OBJECT,
        );
    }

    public function test_a_registered_node_syncing_from_the_root_receives_no_server_configuration(): void
    {
        $this->registerNode();

        $dns = $this->syncedDns(
            $this->boundAs(
                self::NODE_DN,
                self::NODE_PASSWORD,
            ),
            '',
        );

        self::assertContains(
            'dc=foo,dc=bar',
            $dns,
        );
        self::assertSame(
            [],
            array_values(array_filter(
                $dns,
                static fn(string $dn): bool => str_ends_with(
                    $dn,
                    ConfigDn::Root->value,
                ),
            )),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function serverConfigurationBases(): iterable
    {
        yield 'the configuration root' => [ConfigDn::Root->value];
        yield 'the shared subtree' => [ConfigDn::Shared->value];
    }

    private function assertSyncRefused(
        LdapClient $client,
        string $base,
        int $derefAliases = SearchRequest::DEREF_NEVER,
    ): void {
        $code = null;

        try {
            $this->syncedDns(
                $client,
                $base,
                $derefAliases,
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $code,
        );
    }

    /**
     * @return list<string>
     */
    private function syncedDns(
        LdapClient $client,
        string $base,
        int $derefAliases = SearchRequest::DEREF_NEVER,
    ): array {
        $sync = $client->syncRepl();
        $sync->request()
            ->base($base)
            ->useSubtreeScope()
            ->setDereferenceAliases($derefAliases);

        $dns = [];
        $sync->poll(static function (SyncEntryResult $result) use (&$dns): void {
            $dns[] = strtolower($result->getEntry()->getDn()->toString());
        });

        return $dns;
    }

    private function boundAs(
        string $dn,
        string $password,
    ): LdapClient {
        $client = $this->buildClient('tcp');
        $client->bind(
            $dn,
            $password,
        );

        return $client;
    }

    private function registerNode(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            self::NODE_PASSWORD,
        )));
    }
}
