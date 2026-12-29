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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\DirectReads;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_column;
use function array_values;

final class StoredAccessSettingsTest extends TestCase
{
    private InMemoryStorage $storage;

    private SharedSyncState $copy;

    private StoredAccessSettings $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->copy = new SharedSyncState(
            $this->storage,
            $this->storage,
        );
        $this->subject = $this->readingFrom($this->storage);
    }

    public function test_the_stored_settings_are_read_on_every_call(): void
    {
        $this->store('cn=admin,dc=foo,dc=bar');
        $first = $this->subject->current()?->getAdministrators();
        $this->store('cn=other,dc=foo,dc=bar');

        self::assertSame(
            [
                ['cn=admin,dc=foo,dc=bar'],
                ['cn=other,dc=foo,dc=bar'],
            ],
            [
                $first,
                $this->subject->current()?->getAdministrators(),
            ],
        );
    }

    public function test_the_stored_rules_are_read_in_the_order_they_are_evaluated(): void
    {
        $this->store('cn=admin,dc=foo,dc=bar');
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny('second')));
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny(
            'first',
            [RuleAttributes::ORDER => ['5']],
        )));

        self::assertSame(
            ['first', 'second'],
            array_column(
                $this->subject->current()?->getRules() ?? [],
                'name',
            ),
        );
    }

    public function test_it_is_unavailable_while_a_stored_deny_cannot_be_read(): void
    {
        $this->store('cn=admin,dc=foo,dc=bar');
        $this->storage->store(EntryFixture::withUuid(AccessRuleFixture::deny(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        )));

        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject->current();
    }

    public function test_there_are_none_while_a_replicas_copy_is_partial(): void
    {
        $this->store('cn=admin,dc=foo,dc=bar');
        $this->copy->markPartial();
        $subject = $this->readingFrom(
            $this->storage,
            $this->copy,
        );
        $whilePartial = $subject->current();
        $this->copy->markComplete();

        self::assertSame(
            [null, ['cn=admin,dc=foo,dc=bar']],
            [
                $whilePartial,
                $subject->current()?->getAdministrators(),
            ],
        );
    }

    /**
     * @param list<string> $administrators
     */
    #[DataProvider('readDuringRefreshProvider')]
    public function test_there_are_none_when_a_refresh_begins_while_they_are_read(array $administrators): void
    {
        $this->copy->markComplete();
        $storage = $this->createStub(ReadEntryInterface::class);
        $storage->method('find')
            ->willReturnCallback(function () use ($administrators): Entry {
                $this->copy->markPartial();

                return self::accessEntry(...$administrators);
            });

        $subject = $this->readingFrom(
            $storage,
            $this->copy,
        );

        self::assertNull($subject->current());
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function readDuringRefreshProvider(): iterable
    {
        yield 'readable settings' => [['cn=admin,dc=foo,dc=bar']];
        yield 'settings that are not accepted' => [['cn=manager,cn=config']];
    }

    public function test_it_is_unavailable_while_nothing_is_stored(): void
    {
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject->current();
    }

    public function test_it_is_unavailable_while_the_stored_entry_holds_an_invalid_value(): void
    {
        $this->store('cn=manager,cn=config');

        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject->current();
    }

    public function test_it_is_unavailable_while_the_storage_cannot_be_read(): void
    {
        $storage = $this->createStub(ReadEntryInterface::class);
        $storage->method('find')
            ->willThrowException(new RuntimeException('the database went away'));

        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->readingFrom($storage)->current();
    }

    private function readingFrom(
        ReadEntryInterface $storage,
        ?SharedSyncState $copy = null,
    ): StoredAccessSettings {
        return new StoredAccessSettings(
            $storage,
            new DirectReads(),
            new AccessSection(),
            new StoredAccessRules($this->storage),
            $copy,
        );
    }

    private function store(string $administrator): void
    {
        $this->storage->store(EntryFixture::withUuid(self::accessEntry($administrator)));
    }

    private static function accessEntry(string ...$administrators): Entry
    {
        return Entry::fromArray(
            ConfigDn::Access->value,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxAccess'],
                'cn' => ['access'],
                AccessSection::ADMINISTRATOR => array_values($administrators),
            ],
        );
    }
}
