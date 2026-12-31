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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\AnySchemaAdoption;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaAdoptionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemaGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class StoredSchemaGuardTest extends TestCase
{
    private const SHADE = "( 1.3.6.1.4.1.99999.20.5 NAME 'acmeShade' SUP acmeColor )";

    private RowLockableInterface&MockObject $locks;

    private StoredSchemaGuard $subject;

    protected function setUp(): void
    {
        $this->locks = $this->createMock(RowLockableInterface::class);
        $this->subject = $this->guardOver([SchemaSetFixture::entry('acme')]);
    }

    #[DataProvider('addableProvider')]
    public function test_an_add_the_server_can_use_is_accepted(Entry $entry): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAddable($entry);
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function addableProvider(): iterable
    {
        yield 'a set that refers to a stored one' => [
            SchemaSetFixture::entry(
                'shades',
                [self::SHADE],
            ),
        ];
        yield 'an entry that is not a set' => [Entry::create('cn=shades,dc=foo,dc=bar')];
    }

    #[DataProvider('refusedAddProvider')]
    public function test_an_add_the_server_could_not_use_is_refused(Entry $entry): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertAddable($entry);
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function refusedAddProvider(): iterable
    {
        yield 'a set that defines a stored name differently' => [
            SchemaSetFixture::entry(
                'other',
                ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"],
            ),
        ];
        yield 'a set without the class of one' => [Entry::create(SchemaSetFixture::dn('shades'))];
    }

    public function test_an_add_the_storage_cannot_adopt_is_refused(): void
    {
        $storage = $this->createStub(SchemaAdoptionInterface::class);
        $storage
            ->method('assertAdoptable')
            ->willThrowException(new InvalidArgumentException('Not in this storage.'));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('Not in this storage.');

        $this
            ->guardOver(
                [],
                $storage,
            )
            ->assertAddable(SchemaSetFixture::entry('acme'));
    }

    public function test_only_the_add_of_a_set_locks_the_stored_ones(): void
    {
        $this->locks
            ->expects(self::once())
            ->method('lockForWrite')
            ->with([ConfigDn::Schemas->dn()->normalize()]);

        $this->subject->lockToAdd(new Dn(SchemaSetFixture::dn('shades')));
        $this->subject->lockToAdd(new Dn('cn=shades,dc=foo,dc=bar'));
    }

    public function test_a_set_the_server_uses_cannot_be_deleted(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertDeletable(new Dn(SchemaSetFixture::dn('acme')));
    }

    public function test_a_set_can_be_deleted_when_the_stored_ones_are_unusable(): void
    {
        $this->expectNotToPerformAssertions();

        $this
            ->guardOver([SchemaSetFixture::entry(
                'acme',
                ['( broken'],
            )])
            ->assertDeletable(new Dn(SchemaSetFixture::dn('acme')));
    }

    public function test_an_entry_that_is_not_a_set_can_be_deleted(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertDeletable(new Dn('cn=acme,dc=foo,dc=bar'));
    }

    /**
     * @param list<Entry> $stored
     */
    private function guardOver(
        array $stored,
        SchemaAdoptionInterface $adoption = new AnySchemaAdoption(),
    ): StoredSchemaGuard {
        $storage = EntryFixture::inMemoryStorage(...$stored);

        return new StoredSchemaGuard(
            new StoredSchemas(
                $storage,
                $storage,
            ),
            SchemaSetFixture::assembly(),
            $adoption,
            $this->locks,
        );
    }
}
