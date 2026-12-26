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
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class StoredAccessSettingsTest extends TestCase
{
    private InMemoryStorage $storage;

    private StoredAccessSettings $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = $this->readingFrom($this->storage);
    }

    public function test_the_stored_settings_are_read_on_every_call(): void
    {
        $this->store('cn=admin,dc=foo,dc=bar');
        $first = $this->subject->current()->getAdministrators();
        $this->store('cn=other,dc=foo,dc=bar');

        self::assertSame(
            [
                ['cn=admin,dc=foo,dc=bar'],
                ['cn=other,dc=foo,dc=bar'],
            ],
            [
                $first,
                $this->subject->current()->getAdministrators(),
            ],
        );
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

    private function readingFrom(ReadEntryInterface $storage): StoredAccessSettings
    {
        return new StoredAccessSettings(
            $storage,
            new DirectReads(),
            new AccessSection(),
        );
    }

    private function store(string $administrator): void
    {
        $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
            ConfigDn::Access->value,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxAccess'],
                'cn' => ['access'],
                AccessSection::ADMINISTRATOR => [$administrator],
            ],
        )));
    }
}
