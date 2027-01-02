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

use Closure;
use DateTimeImmutable;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\EntryIndexReindexer;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\AddEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\UpdateEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayOptions;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\SystemToken;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\StoredConfigurationTrait;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\RecordingReloadRequester;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_map;
use function iterator_to_array;

/**
 * Stores the configured schema sets in a database that each start and offline command opens afresh.
 */
final class StoredSchemasSqliteTest extends TestCase
{
    use StoredConfigurationTrait;

    private const WIDGET_DN = 'cn=widget,dc=foo,dc=bar';

    private const DOMAIN = <<<LDIF
        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo
        LDIF;

    private const CONTENT = self::DOMAIN . <<<LDIF


        dn: cn=widget,dc=foo,dc=bar
        objectClass: device
        objectClass: extensibleObject
        cn: widget
        acmeColor: Blue
        LDIF;

    private const POSIX_GROUP_DN = 'cn=staff,dc=foo,dc=bar';

    private const POSIX_GROUP = self::DOMAIN . <<<LDIF


        dn: cn=staff,dc=foo,dc=bar
        objectClass: groupOfNames
        objectClass: posixGroup
        cn: staff
        gidNumber: 10
        LDIF;

    public function test_the_first_start_stores_the_nis_schema(): void
    {
        $this->start();

        self::assertNotNull($this->stored(SchemaSetFixture::dn('nis')));
    }

    public function test_the_nis_schema_stays_out_once_the_first_start_left_it_out(): void
    {
        $this->start($this->optionsWithoutNis());

        $this->start();

        self::assertNull($this->stored(SchemaSetFixture::dn('nis')));
        self::assertNull(
            Container::forServer($this->defaultOptions())
                ->get(Schema::class)
                ->getAttributeType('uidNumber'),
        );
    }

    public function test_leaving_out_the_nis_schema_once_it_is_stored_is_reported(): void
    {
        $this->start();
        $logger = new RecordingLogger();

        $this->start($this->optionsWithoutNis()->setLogger($logger));

        self::assertSame(
            [SchemaSetFixture::dn('nis')],
            $logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    public function test_a_group_of_names_can_be_a_posix_group_once_rfc2307bis_replaces_nis(): void
    {
        $this->start($this->optionsWithRfc2307bis());

        $this->server()->seed(new StringLdifLoader(self::POSIX_GROUP));

        self::assertNotNull($this->stored(self::POSIX_GROUP_DN));
    }

    public function test_the_default_settings_report_nothing_about_another_nis_schema_that_is_stored(): void
    {
        $this->start($this->optionsWithRfc2307bis());
        $logger = new RecordingLogger();

        $this->start($this->defaultOptions()->setLogger($logger));

        self::assertSame(
            [],
            $logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    public function test_a_set_stored_on_the_first_start_is_served_without_being_configured(): void
    {
        $this->start($this->optionsWith());

        $this->start();

        self::assertSame(
            MatchingRuleOid::OID_CASE_IGNORE_MATCH,
            $this->servedColor()?->equalityOid,
        );
    }

    public function test_the_stored_set_wins_over_one_configured_differently_since(): void
    {
        $this->start($this->optionsWith());
        $logger = new RecordingLogger();

        $changed = $this->optionsWith(MatchingRuleOid::OID_CASE_EXACT_MATCH)->setLogger($logger);
        $this->start($changed);

        self::assertSame(
            [
                MatchingRuleOid::OID_CASE_IGNORE_MATCH,
                [SchemaSetFixture::dn('acme')],
            ],
            [
                $this->servedColor($changed)?->equalityOid,
                $logger->valuesOf(
                    ServerEvent::ConfigOverridden,
                    EventContext::DN,
                ),
            ],
        );
    }

    public function test_a_file_that_is_gone_after_the_first_start_is_reported_and_stops_no_start(): void
    {
        $this->start($this->optionsWith());
        $logger = new RecordingLogger();
        $options = $this->defaultOptions()->setLogger($logger);
        $options->getInitialSettings()->addSchema(
            'acme',
            new LdifSchemaSource(__DIR__ . '/no-such-file.ldif'),
        );

        $this->start($options);

        self::assertSame(
            [SchemaSetFixture::dn('acme')],
            $logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    public function test_an_access_rule_stored_on_the_first_start_may_name_an_attribute_of_a_set(): void
    {
        $options = $this->optionsWith();
        $options->getInitialSettings()->setAccess(new AccessSettings(rules: [
            AccessRule::deny(
                'hide colors',
                order: 10,
                rights: [AccessRight::Read],
            )
                ->to(RuleSubject::anyone())
                ->on(AccessTarget::everyEntry())
                ->forAttributes('acmeColor'),
        ]));

        $this->start($options);

        self::assertNotNull($this->stored(AccessRuleFixture::dn('hide colors')));
    }

    public function test_a_set_the_server_refuses_stops_the_start_and_stores_nothing(): void
    {
        $options = $this->defaultOptions();
        $options->getInitialSettings()->addSchema(
            'acme',
            FixedSchemaSource::withAttributeTypes(new AttributeType(
                '1.3.6.1.4.1.99999.20.1',
                ['mail'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
            )),
        );
        $refusal = null;

        try {
            $this->start($options);
        } catch (UnreadableEntryException $e) {
            $refusal = $e->getMessage();
        }

        self::assertStringContainsString(
            SchemaSetFixture::dn('acme'),
            (string) $refusal,
        );
        self::assertNull($this->stored(SchemaSetFixture::dn('acme')));
    }

    public function test_servers_that_each_added_a_set_store_no_other_entry_until_they_use_both_sets(): void
    {
        $this->start();
        $first = $this->startedServer();
        $second = $this->startedServer();
        self::add(
            $first,
            SchemaSetFixture::entry('acme'),
        );
        self::add(
            $second,
            SchemaSetFixture::entry(
                'badges',
                [SchemaSetFixture::BADGE],
            ),
        );

        self::assertSame(
            [
                'first' => false,
                'second' => false,
                'started since' => true,
            ],
            [
                'first' => $this->storesTheDomain($first),
                'second' => $this->storesTheDomain($second),
                'started since' => $this->storesTheDomain($this->startedServer()),
            ],
        );
    }

    /**
     * @param Closure(Container): void $write
     */
    #[DataProvider('outdatedWriteProvider')]
    public function test_a_server_that_started_before_a_set_was_added_refuses(Closure $write): void
    {
        $this->start();
        $this->server()->seed(new StringLdifLoader(self::DOMAIN));
        $outdated = $this->containerInUse();
        self::add(
            $this->startedServer(),
            SchemaSetFixture::entry('acme'),
        );

        $this->expectException(OutdatedSchemaException::class);

        $write($outdated);
    }

    /**
     * @return iterable<string, array{Closure(Container): void}>
     */
    public static function outdatedWriteProvider(): iterable
    {
        yield 'a modify' => [
            static function (Container $server): void {
                $server->get(UpdateEntryHandler::class)->handle(
                    new UpdateCommand(
                        new Dn('dc=foo,dc=bar'),
                        [Change::replace(
                            'description',
                            'Changed',
                        )],
                    ),
                    self::writeContext(),
                );
            },
        ];
        yield 'an import' => [
            static function (Container $server): void {
                $server->get(LdapImporter::class)->importEntries([Entry::fromArray(
                    self::WIDGET_DN,
                    [
                        'objectClass' => ['device'],
                        'cn' => ['widget'],
                    ],
                )]);
            },
        ];
        yield 'a reindex' => [
            static function (Container $server): void {
                $server->get(EntryIndexReindexer::class)->reindex();
            },
        ];
    }

    public function test_a_seed_before_the_first_start_may_use_a_configured_set(): void
    {
        (new LdapServer($this->optionsWith()))->seed(new StringLdifLoader(self::CONTENT));
        $this->start($this->optionsWith());

        self::assertSame(
            [self::WIDGET_DN],
            $this->namesWithColor('BLUE'),
        );
    }

    public function test_a_replica_neither_stores_nor_serves_a_set_of_its_own(): void
    {
        $options = $this->optionsWith()->setReplicationConfig(TestServerOptions::replicaRole());

        $this->start($options);

        self::assertNull($this->servedColor($options));
        self::assertNull($this->stored(SchemaSetFixture::dn('acme')));
    }

    public function test_a_reindex_keeps_an_attribute_of_a_stored_set_matching_by_its_own_rule(): void
    {
        $this->start($this->optionsWith());
        $this->server()->seed(new StringLdifLoader(self::CONTENT));

        $this->server()->reindex();

        self::assertSame(
            [self::WIDGET_DN],
            $this->namesWithColor('BLUE'),
        );
    }

    public function test_a_replica_that_cannot_use_a_stored_set_refuses_to_reindex(): void
    {
        $this->start($this->optionsWith());
        $this->breakTheStoredSet();
        $replica = new LdapServer($this->defaultOptions()->setReplicationConfig(TestServerOptions::replicaRole()));

        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage(SchemaSetFixture::dn('acme'));

        $replica->reindex();
    }

    public function test_a_replay_ignoring_the_stored_settings_still_uses_a_stored_set_it_can_read(): void
    {
        $this->start($this->optionsWith());
        $this->server()->seed(new StringLdifLoader(self::CONTENT));

        $this->server()->applyChanges(
            new StringLdifLoader(<<<LDIF
                dn: cn=widget,dc=foo,dc=bar
                changetype: modify
                replace: acmeColor
                acmeColor: Green
                -
                LDIF),
            new ReplayOptions(ignoreStoredSettings: true),
        );

        self::assertSame(
            [self::WIDGET_DN],
            $this->namesWithColor('GREEN'),
        );
    }

    public function test_a_stored_set_that_cannot_be_read_stops_a_start_but_no_replay_ignoring_the_stored_settings(): void
    {
        $this->start($this->optionsWith());
        $this->breakTheStoredSet();
        $refusal = null;

        try {
            $this->start();
        } catch (UnreadableEntryException $e) {
            $refusal = $e;
        }

        $this->server()->applyChanges(
            new StringLdifLoader(<<<LDIF
                dn: cn=schema,cn=shared
                changetype: modify
                replace: description
                description: Repaired
                -
                LDIF),
            new ReplayOptions(ignoreStoredSettings: true),
        );

        self::assertNotNull($refusal);
        self::assertSame(
            'Repaired',
            $this->descriptionOfTheSchemas(),
        );
    }

    public function test_a_replay_ignoring_the_stored_settings_can_delete_a_set_that_cannot_be_read(): void
    {
        $this->start($this->optionsWith());
        $this->breakTheStoredSet();

        $this->server()->applyChanges(
            new StringLdifLoader(<<<LDIF
                dn: cn=acme,cn=schema,cn=shared
                changetype: delete
                LDIF),
            new ReplayOptions(ignoreStoredSettings: true),
        );
        $this->start();

        self::assertNull($this->servedColor());
    }

    /**
     * The add handler of a server that keeps using the schema stored at this moment.
     */
    private function startedServer(): AddEntryHandler
    {
        return $this->containerInUse()->get(AddEntryHandler::class);
    }

    private function containerInUse(): Container
    {
        $container = Container::forServer(
            $this->defaultOptions(),
            [ReloadRequesterInterface::class => new RecordingReloadRequester()],
        );
        // Read here, or the schema would be the one stored when it is first needed.
        $container->get(ResolvedSchema::class);

        return $container;
    }

    private static function writeContext(): WriteContext
    {
        return new WriteContext(
            new SystemToken(),
            new ControlBag(),
        );
    }

    private static function add(
        AddEntryHandler $server,
        Entry $entry,
    ): void {
        $server->handle(
            new AddCommand($entry),
            self::writeContext(),
        );
    }

    private function storesTheDomain(AddEntryHandler $server): bool
    {
        try {
            self::add(
                $server,
                Entry::fromArray(
                    'dc=foo,dc=bar',
                    [
                        'objectClass' => ['domain'],
                        'dc' => ['foo'],
                    ],
                ),
            );
        } catch (OutdatedSchemaException) {
        }

        return $this->stored('dc=foo,dc=bar') !== null;
    }

    private function server(): LdapServer
    {
        return new LdapServer($this->defaultOptions());
    }

    private function servedColor(?ServerOptions $options = null): ?AttributeType
    {
        return Container::forServer($options ?? $this->defaultOptions())
            ->get(Schema::class)
            ->getAttributeType('acmeColor');
    }

    /**
     * @return list<string>
     */
    private function namesWithColor(string $color): array
    {
        $found = Container::forServer($this->defaultOptions())
            ->get(ListEntryInterface::class)
            ->list(new StorageListOptions(
                scope: new ListScope(
                    baseDn: (new Dn('dc=foo,dc=bar'))->normalize(),
                    subtree: true,
                ),
                filter: Filters::equal(
                    'acmeColor',
                    $color,
                ),
            ));

        return array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array(
                $found->entries(),
                preserve_keys: false,
            ),
        );
    }

    private function descriptionOfTheSchemas(): ?string
    {
        $options = $this->defaultOptions();
        $shipped = new ResolvedSchema(
            $options->getSchema(),
            new DateTimeImmutable(),
        );

        return Container::forServer(
            $options,
            [ResolvedSchema::class => $shipped],
        )
            ->get(ReadEntryInterface::class)
            ->find(ConfigDn::Schemas->dn()->normalize())
            ?->get('description')
            ?->firstValue();
    }

    private function breakTheStoredSet(): void
    {
        $container = Container::forServer($this->defaultOptions());
        $container->get(WriteEntryInterface::class)->store(
            $this->storedOrFail(SchemaSetFixture::dn('acme'))->set(
                'attributeTypes',
                '( broken',
            ),
        );
    }

    private function optionsWithoutNis(): ServerOptions
    {
        $options = $this->defaultOptions();
        $options->getInitialSettings()->removeSchema('nis');

        return $options;
    }

    private function optionsWithRfc2307bis(): ServerOptions
    {
        $options = $this->optionsWithoutNis();
        $options->getInitialSettings()->addSchema(
            'nis',
            new LdifSchemaSource(__DIR__ . '/../../resources/schema/rfc2307bis.ldif'),
        );

        return $options;
    }

    private function optionsWith(string $equality = MatchingRuleOid::OID_CASE_IGNORE_MATCH): ServerOptions
    {
        $options = $this->defaultOptions();
        $options->getInitialSettings()->addSchema(
            'acme',
            FixedSchemaSource::withAttributeTypes(new AttributeType(
                '1.3.6.1.4.1.99999.20.1',
                ['acmeColor'],
                equalityOid: $equality,
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
            )),
        );

        return $options;
    }
}
