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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprint;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ServedSchemasTest extends TestCase
{
    private InMemoryStorage $storage;

    private FrozenClock $clock;

    private ServedSchemas $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->clock = FrozenClock::fromString('2026-10-12T10:00:00Z');
        $source = $this->createStub(SchemaSourceInterface::class);
        $source
            ->method('load')
            ->willReturn(SchemaSetFixture::set('configured')->definitions);

        $this->subject = SchemaSetFixture::servedFrom(
            $this->storage,
            ['configured' => $source],
            $this->clock,
        );
    }

    public function test_the_configured_sets_are_served_until_the_first_start_stores_them(): void
    {
        self::assertSame(
            [true, false],
            $this->servesColorAndBadge(),
        );
    }

    public function test_the_stored_sets_are_served_in_place_of_the_configured_ones(): void
    {
        $this->storeBadge();

        self::assertSame(
            [false, true],
            $this->servesColorAndBadge(),
        );
    }

    public function test_the_configured_sets_stay_unused_after_the_stored_ones_are_all_deleted(): void
    {
        $this->storage->store(self::initializedContainer());

        self::assertSame(
            [false, false],
            $this->servesColorAndBadge(),
        );
    }

    public function test_sets_another_server_stores_during_the_read_are_served(): void
    {
        $reads = $this->createStub(ReadEntryInterface::class);
        $reads
            ->method('find')
            ->willReturnCallback(function (): Entry {
                $this->storeBadge();

                return self::initializedContainer();
            });

        $this->subject = SchemaSetFixture::servedFrom(
            $this->storage,
            reads: $reads,
        );

        self::assertSame(
            [false, true],
            $this->servesColorAndBadge(),
        );
    }

    public function test_the_fingerprint_changes_only_with_the_definitions(): void
    {
        $configured = $this->subject->read();
        $this->storage->store(self::initializedContainer());
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry('configured')));
        $stored = $this->subject->read();
        $this->storeBadge();

        self::assertSame(
            [
                SchemaFingerprint::of([SchemaSetFixture::set('configured')]),
                $configured->fingerprint,
                true,
            ],
            [
                $configured->fingerprint,
                $stored->fingerprint,
                $this->subject->read()->fingerprint !== $stored->fingerprint,
            ],
        );
    }

    public function test_the_configured_sets_count_as_stored_only_after_the_first_start(): void
    {
        $before = $this->subject->read();
        $this->storage->store(self::initializedContainer());
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry('configured')));

        self::assertSame(
            [false, true],
            [$before->isStored, $this->subject->read()->isStored],
        );
    }

    public function test_the_time_changes_only_with_the_sets(): void
    {
        $first = $this->subject->read();
        $this->clock->setTo(new DateTimeImmutable('2026-10-12T11:00:00Z'));
        $unchanged = $this->subject->read();
        $this->storeBadge();
        $changed = $this->subject->read();

        self::assertSame(
            [$first, '2026-10-12T11:00:00+00:00'],
            [$unchanged, $changed->changedAt->format(DATE_ATOM)],
        );
    }

    public function test_a_replica_keeps_the_last_schema_it_could_use_once_a_set_is_unusable(): void
    {
        $this->storeBadge();
        $usable = $this->subject->readOrLastUsable();
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry(
            'broken',
            ['( broken'],
        )));

        self::assertSame(
            $usable,
            $this->subject->readOrLastUsable(),
        );
    }

    public function test_a_replica_that_never_had_a_usable_set_keeps_one_shipped_schema(): void
    {
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry(
            'broken',
            ['( broken'],
        )));

        self::assertSame(
            $this->subject->readOrLastUsable(),
            $this->subject->readOrLastUsable(),
        );
    }

    private static function initializedContainer(): Entry
    {
        return EntryFixture::withUuid(Entry::fromArray(
            ConfigDn::Schemas->value,
            [
                'objectClass' => ['freeDSxServerConfig'],
                'cn' => ['schema'],
                SeededEntryInitializer::SEEDED_SETTING => [SchemaEntry::OBJECT_CLASS],
            ],
        ));
    }

    private function storeBadge(): void
    {
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry(
            'badges',
            [SchemaSetFixture::BADGE],
        )));
    }

    /**
     * @return array{bool, bool}
     */
    private function servesColorAndBadge(): array
    {
        $schema = $this->subject
            ->read()
            ->schema;

        return [
            $schema->getAttributeType('acmeColor') !== null,
            $schema->getAttributeType('acmeBadge') !== null,
        ];
    }
}
