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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryInitializer;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;
use function array_keys;
use function array_map;
use function array_values;
use function sort;

final class InitialEntryInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage(
            Entry::fromArray(
                ConfigDn::Shared->value,
                ['objectClass' => ['freeDSxServerConfig'], 'cn' => ['shared']],
            ),
            Entry::fromArray(
                ConfigDn::Access->value,
                ['objectClass' => ['freeDSxServerConfig'], 'cn' => ['access']],
            ),
        );
        $this->logger = new RecordingLogger();
    }

    public function test_the_first_start_stores_each_configured_rule(): void
    {
        $this->start(
            self::reading('staff'),
            self::reading('others'),
        );

        self::assertSame(
            ['others', 'staff'],
            $this->storedNames(),
        );
        self::assertNotNull($this->find('staff')?->getUuid());
    }

    public function test_a_start_without_rules_stores_none_and_leaves_later_ones_to_be_stored(): void
    {
        $this->start();
        self::assertSame(
            [],
            $this->storedNames(),
        );

        $this->start(self::reading('staff'));
        self::assertSame(
            ['staff'],
            $this->storedNames(),
        );
    }

    public function test_a_later_start_keeps_the_rule_the_directory_holds_and_reports_it(): void
    {
        $this->start(self::reading('staff'));

        $this->start(self::reading(
            'staff',
            'mail',
        ));

        self::assertSame(
            ['cn'],
            $this->find('staff')?->get(AccessRuleEntry::ATTRIBUTE)?->getValues(),
        );
        self::assertSame(
            [AccessRuleFixture::dn('staff') => [AccessRuleEntry::ATTRIBUTE]],
            $this->overridden(),
        );
    }

    public function test_an_unchanged_rule_is_not_reported_on_a_later_start(): void
    {
        $this->start(self::reading('staff'));

        $this->start(self::reading('staff'));

        self::assertSame(
            [],
            $this->overridden(),
        );
    }

    public function test_a_rule_the_manager_deleted_stays_gone_and_is_reported(): void
    {
        $this->start(self::reading('staff'));
        $this->storage->remove((new Dn(AccessRuleFixture::dn('staff')))->normalize());

        $this->start(self::reading('staff'));

        self::assertSame(
            [],
            $this->storedNames(),
        );
        self::assertSame(
            [AccessRuleFixture::dn('staff')],
            array_keys($this->overridden()),
        );
    }

    public function test_the_managers_own_rules_keep_the_configured_ones_out_for_good(): void
    {
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny('own')));

        $this->start(self::reading('staff'));
        self::assertSame(
            ['own'],
            $this->storedNames(),
        );

        $this->storage->remove((new Dn(AccessRuleFixture::dn('own')))->normalize());
        $this->start(self::reading('staff'));
        self::assertSame(
            [],
            $this->storedNames(),
        );
    }

    public function test_an_allow_that_cannot_be_read_keeps_the_configured_rules_out(): void
    {
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::allow(
            'later',
            [AccessRuleEntry::RIGHT => ['teleport']],
        )));

        $this->start(self::reading('staff'));

        self::assertNull($this->find('staff'));
    }

    public function test_a_misspelled_attribute_stores_no_rule_and_names_the_one_that_holds_it(): void
    {
        $access = $this->accessSettings();

        try {
            $this->start(
                self::reading('staff'),
                self::reading(
                    'typo',
                    'mial',
                ),
            );
            self::fail('The misspelled attribute was accepted.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString(
                '"' . AccessRuleFixture::dn('typo') . '"',
                $e->getMessage(),
            );
        }

        self::assertSame(
            [],
            $this->storedNames(),
        );
        self::assertEquals(
            $access,
            $this->accessSettings(),
        );
    }

    public function test_rules_another_server_stores_meanwhile_keep_the_configured_ones_out(): void
    {
        $locks = $this->createStub(RowLockableInterface::class);
        $locks
            ->method('lockForWrite')
            ->willReturnCallback(function (array $targets): array {
                $this->start(self::reading('theirs'));

                return $targets;
            });

        $this->startLocking(
            $locks,
            self::reading('ours'),
        );

        self::assertSame(
            ['theirs'],
            $this->storedNames(),
        );
        self::assertSame(
            [AccessRuleFixture::dn('ours')],
            array_keys($this->overridden()),
        );
    }

    private static function reading(
        string $name,
        string $attribute = 'cn',
    ): AccessRule {
        return AccessRule::allow(
            $name,
            order: 10,
            rights: [AccessRight::Read],
        )
            ->to(RuleSubject::authenticated())
            ->on(AccessTarget::everyEntry())
            ->forAttributes($attribute);
    }

    private function start(AccessRule ...$configured): void
    {
        $this->startLocking(
            new UnlockedRows($this->storage),
            ...$configured,
        );
    }

    private function startLocking(
        RowLockableInterface $locks,
        AccessRule ...$configured,
    ): void {
        $options = TestServerOptions::defaults();

        (new InitialEntryInitializer(
            new ConfigEntryWriter(
                $this->storage,
                $this->storage,
                $this->storage,
                $locks,
            ),
            $this->storage,
            new AccessRuleKind(
                new StoredAccessRules($this->storage),
                new AccessRuleRegistrations($options->getSchema()),
                array_map(
                    static fn(AccessRule $rule): StoredAccessRule => $rule->toStored(),
                    array_values($configured),
                ),
            ),
            new EventLogger(
                $this->logger,
                $options->getEventLogPolicy(),
            ),
        ))->initialize();
    }

    /**
     * @return list<string>
     */
    private function storedNames(): array
    {
        $names = array_column(
            (new StoredAccessRules($this->storage))->read()->rules,
            'name',
        );
        sort($names);

        return $names;
    }

    private function accessSettings(): ?Entry
    {
        return $this->storage->find(ConfigDn::Access->dn()->normalize());
    }

    private function find(string $name): ?Entry
    {
        return $this->storage->find((new Dn(AccessRuleFixture::dn($name)))->normalize());
    }

    /**
     * @return array<mixed> The settings reported, by the rule they were reported of.
     */
    private function overridden(): array
    {
        return array_column(
            array_map(
                null,
                $this->logger->valuesOf(
                    ServerEvent::ConfigOverridden,
                    EventContext::DN,
                ),
                $this->logger->valuesOf(
                    ServerEvent::ConfigOverridden,
                    EventContext::SETTINGS,
                ),
            ),
            1,
            0,
        );
    }
}
