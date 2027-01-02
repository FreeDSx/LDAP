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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprint;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SchemaFingerprintInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    private TransactionalWriteInterface&MockObject $transaction;

    private SchemaFingerprintInitializer $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->transaction = $this->createMock(TransactionalWriteInterface::class);
        $this->transaction
            ->method('atomic')
            ->willReturnCallback($this->storage->atomic(...));
        $sets = $this->createStub(InitialEntryInitializer::class);
        $sets
            ->method('isYetToStore')
            ->willReturnCallback($this->isYetToStore(...));
        $sets
            ->method('initialize')
            ->willReturnCallback($this->storeConfigured(...));

        $this->subject = $this->initializerOf($sets);
    }

    public function test_the_first_start_records_the_configured_sets_it_stores(): void
    {
        $this->subject->initialize();

        self::assertSame(
            SchemaFingerprint::of([SchemaSetFixture::set('configured')]),
            $this->storage->holdSchemaFingerprint(),
        );
    }

    public function test_a_start_that_finds_the_recorded_sets_waits_for_no_other_server(): void
    {
        $this->transaction
            ->expects(self::once())
            ->method('atomic');

        $this->subject->initialize();
        $this->subject->initialize();
    }

    public function test_a_start_corrects_a_fingerprint_that_is_not_of_the_stored_sets(): void
    {
        $this->storeConfigured();
        $this->storage->recordSchemaFingerprint('stale');

        $this->subject->initialize();

        self::assertSame(
            SchemaFingerprint::of([SchemaSetFixture::set('configured')]),
            $this->storage->holdSchemaFingerprint(),
        );
    }

    public function test_a_server_that_gets_its_sets_from_another_records_those_it_holds(): void
    {
        $this
            ->initializerOf(null)
            ->initialize();

        self::assertSame(
            SchemaFingerprint::of([]),
            $this->storage->holdSchemaFingerprint(),
        );
    }

    private function initializerOf(?InitialEntryInitializer $sets): SchemaFingerprintInitializer
    {
        return new SchemaFingerprintInitializer(
            new SchemaFingerprintRecorder(
                new StoredSchemas(
                    $this->storage,
                    $this->storage,
                ),
                $this->storage,
            ),
            $this->transaction,
            $sets,
        );
    }

    private function isYetToStore(): bool
    {
        return $this->storage->find(ConfigDn::Schemas->dn()->normalize()) === null;
    }

    private function storeConfigured(): void
    {
        $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
            ConfigDn::Schemas->value,
            [
                'cn' => ['schema'],
                SeededEntryInitializer::SEEDED_SETTING => [SchemaEntry::OBJECT_CLASS],
            ],
        )));
        $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry('configured')));
    }
}
