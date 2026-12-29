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

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\ConfigIdentityAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\EntryAuthenticatorInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DirectoryDumper;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DumpOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

/**
 * Builds the cn=config tree through the real container, then checks who may reach it.
 */
final class ConfigContextTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    private const HASH = '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=';

    private const CONFIG_DN = ConfigDn::Root->value;

    private const SHARED_DN = ConfigDn::Shared->value;

    private const LIMITS_DN = ConfigDn::Limits->value;

    private Container $graph;

    private ServerOptions $options;

    private ConfigIdentityAuthenticator $authenticator;

    private InMemoryStorage $storage;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::withManagerPassword(self::HASH);
        $this->storage = EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'dc=foo,dc=bar',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['foo'],
                ],
            ),
            Entry::fromArray(
                self::USER_DN,
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['user'],
                    'sn' => ['User'],
                    'userPassword' => [self::HASH],
                ],
            ),
        );
        $this->graph = $this->containerFor(
            $this->storage,
            $this->options,
        );

        $stored = $this->graph
            ->forConnection(
                $this->createMock(Socket::class),
                new ConnectionContext(),
            )
            ->get(EntryAuthenticatorInterface::class);
        $this->authenticator = new ConfigIdentityAuthenticator(
            $stored,
            null,
            new ManagerElevation(),
            new NodeElevation(
                $this->graph->get(NodeIdentities::class),
                $this->graph->get(AttributeTypeSpelling::class),
                NodeFixture::admission(),
                $this->graph->get(NodeBindMechanismRecorder::class),
            ),
        );

        $this->graph->get(ConfigContextInitializer::class)->initialize();
        $this->graph->get(SeededEntryInitializer::class)->initialize();
    }

    public function test_the_configuration_tree_is_built_in_storage(): void
    {
        $storage = $this->graph->get(ReadEntryInterface::class);

        self::assertSame(
            [true, true],
            [
                $storage->exists(new Dn(self::CONFIG_DN)),
                $storage->exists(new Dn(self::SHARED_DN)),
            ],
        );
    }

    public function test_the_manager_is_governed_by_its_system_policy(): void
    {
        $storage = $this->graph->get(ReadEntryInterface::class);
        $manager = $storage->find(ConfigDn::Manager->dn());
        $policy = $storage->find(ConfigDn::ManagerPolicy->dn());
        self::assertNotNull($manager);
        self::assertNotNull($policy);

        self::assertEquals(
            PasswordPolicy::fromEntry($policy),
            $this->graph
                ->get(PasswordPolicyResolver::class)
                ->resolveFor($manager),
        );
    }

    public function test_the_search_limits_are_stored_in_the_configuration_tree_from_the_configuration(): void
    {
        self::assertSame(
            (string) $this->options->getInitialSettings()->getSearchLimits()->getMaxSearchSize(),
            $this->graph->get(ReadEntryInterface::class)
                ->find(new Dn(self::LIMITS_DN))
                ?->get('freeDSxLimitSize')
                ?->firstValue(),
        );
    }

    public function test_a_setting_an_older_version_never_stored_is_stored_and_served_on_the_next_start(): void
    {
        $stored = $this->storage->find((new Dn(self::LIMITS_DN))->normalize());
        self::assertNotNull($stored);
        $this->storage->store($stored
            ->reset('freeDSxLimitTime')
            ->remove(
                SeededEntryInitializer::SEEDED_SETTING,
                'freeDSxLimitTime',
            ));
        $options = clone $this->options;
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(maxSearchTimeLimit: 42));
        $restarted = $this->containerFor(
            $this->storage,
            $options,
        );

        $restarted->get(SeededEntryInitializer::class)->initialize();

        self::assertSame(
            42,
            $restarted->get(DirectorySettings::class)
                ->servedOver($options)
                ->searchLimits
                ->getMaxSearchTimeLimit(),
        );
    }

    public function test_a_replayed_change_to_the_search_limits_is_what_the_server_serves(): void
    {
        $this->replayMaxSearchSize('3');

        self::assertSame(
            3,
            $this->graph->get(DirectorySettings::class)
                ->servedOver($this->options)
                ->searchLimits
                ->getMaxSearchSize(),
        );
    }

    public function test_a_replayed_change_the_search_limits_do_not_accept_is_refused(): void
    {
        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->replayMaxSearchSize('-1');
    }

    public function test_a_change_to_the_search_limits_is_journaled_for_the_nodes(): void
    {
        $this->options = TestServerOptions::provider();
        $this->graph = $this->containerFor(
            EntryFixture::inMemoryStorage(),
            $this->options,
        );
        $this->graph->get(ConfigContextInitializer::class)->initialize();
        $this->graph->get(SeededEntryInitializer::class)->initialize();
        $journal = $this->graph->get(ChangeJournalInterface::class);
        $seeded = $journal->latestSeq();

        $this->replayMaxSearchSize('3');

        self::assertSame(
            [[
                ChangeType::Modify,
                self::LIMITS_DN,
            ]],
            array_map(
                static fn(ChangeRecord $record): array => [
                    $record->change->changeType,
                    $record->change->dn->toString(),
                ],
                iterator_to_array(
                    $journal->read($seeded),
                    false,
                ),
            ),
        );
    }

    public function test_a_dump_with_no_base_leaves_out_the_configuration_tree(): void
    {
        $ldif = implode(
            '',
            iterator_to_array(
                $this->graph->get(DirectoryDumper::class)->dump(new DumpOptions()),
                false,
            ),
        );

        self::assertStringContainsString(
            'dn: ' . self::USER_DN,
            $ldif,
        );
        self::assertStringNotContainsString(
            'dn: ' . self::CONFIG_DN,
            $ldif,
        );
        self::assertStringNotContainsString(
            'dn: ' . self::SHARED_DN,
            $ldif,
        );
    }

    public function test_rebuilding_the_tree_keeps_each_entry_identity(): void
    {
        $storage = $this->graph->get(ReadEntryInterface::class);
        $before = $storage->find(new Dn(self::SHARED_DN))?->getUuid();

        // A second start reconciles the tree in place rather than replacing it.
        $this->graph->get(ConfigContextInitializer::class)->initialize();

        self::assertNotNull($before);
        self::assertSame(
            $before,
            $storage->find(new Dn(self::SHARED_DN))?->getUuid(),
        );
    }

    public function test_a_root_scoped_search_does_not_cross_into_the_configuration_tree(): void
    {
        $subtree = $this->rootSearchDNs(
            Operations::search(Filters::present('objectClass'))
                ->base('')
                ->useSubtreeScope(),
        );
        self::assertContains(
            'dc=foo,dc=bar',
            $subtree,
        );
        self::assertNotContains(
            self::CONFIG_DN,
            $subtree,
        );
        self::assertNotContains(
            self::SHARED_DN,
            $subtree,
        );

        // A one-level search at the root lists the naming-context roots, of which only the server's own are here.
        $oneLevel = $this->rootSearchDNs(
            Operations::search(Filters::present('objectClass'))
                ->base('')
                ->useSingleLevelScope(),
        );
        self::assertNotContains(
            self::CONFIG_DN,
            $oneLevel,
        );
        self::assertNotContains(
            self::SHARED_DN,
            $oneLevel,
        );
    }

    public function test_the_manager_may_read_the_configuration_tree(): void
    {
        $this->expectNotToPerformAssertions();

        $this->graph->get(AccessControlInterface::class)->authorizeOperation(
            OperationType::Search,
            $this->bind(ConfigDn::Manager->value),
            new Dn(self::CONFIG_DN),
        );
    }

    public function test_an_ordinary_identity_is_denied_the_configuration_tree(): void
    {
        $this->expectException(OperationException::class);

        $this->graph->get(AccessControlInterface::class)->authorizeOperation(
            OperationType::Search,
            $this->bind(self::USER_DN),
            new Dn(self::CONFIG_DN),
        );
    }

    public function test_an_ordinary_identity_is_denied_the_shared_configuration(): void
    {
        $this->expectException(OperationException::class);

        $this->graph->get(AccessControlInterface::class)->authorizeOperation(
            OperationType::Search,
            $this->bind(self::USER_DN),
            new Dn(self::SHARED_DN),
        );
    }

    /**
     * @return list<string>
     */
    private function rootSearchDNs(SearchRequest $search): array
    {
        $entryDNs = [];
        foreach ($this->graph->get(ReadBackendInterface::class)->search(
            $search,
            SubentryVisibility::All,
        )->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }

        return $entryDNs;
    }

    private function replayMaxSearchSize(string $value): void
    {
        (new LdapServer(
            $this->options,
            $this->graph,
        ))->applyChanges(new StringLdifLoader(implode(
            PHP_EOL,
            [
                'dn: ' . self::LIMITS_DN,
                'changetype: modify',
                'replace: freeDSxLimitSize',
                'freeDSxLimitSize: ' . $value,
                '-',
                '',
            ],
        )));
    }

    private function bind(string $dn): TokenInterface
    {
        return $this->authenticator->authenticate(
            $dn,
            self::PASSWORD,
        );
    }
}
