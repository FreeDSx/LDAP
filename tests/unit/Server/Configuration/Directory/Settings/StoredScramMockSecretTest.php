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

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SaslEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredScramMockSecret;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class StoredScramMockSecretTest extends TestCase
{
    private InMemoryStorage $storage;

    private StoredScramMockSecret $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new StoredScramMockSecret($this->storage);
    }

    public function test_the_stored_secret_is_read(): void
    {
        $seeded = $this->seed();

        self::assertSame(
            $seeded,
            $this->subject->secret(),
        );
    }

    public function test_the_secret_is_kept_once_read(): void
    {
        $seeded = $this->seed();
        $this->subject->secret();
        $this->seed();

        self::assertSame(
            $seeded,
            $this->subject->secret(),
        );
    }

    public function test_no_stored_secret_is_answered_as_unavailable(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->subject->secret();
    }

    public function test_a_storage_that_cannot_be_read_is_answered_as_unavailable_and_kept_as_the_cause(): void
    {
        $failure = new RuntimeException('the database went away');
        $storage = $this->createStub(ReadEntryInterface::class);
        $storage->method('find')
            ->willThrowException($failure);

        try {
            (new StoredScramMockSecret($storage))->secret();
            self::fail('The secret should not have been read.');
        } catch (OperationException $e) {
            self::assertSame(
                [ResultCode::UNAVAILABLE, $failure],
                [$e->getCode(), $e->getPrevious()],
            );
        }
    }

    private function seed(): string
    {
        $entry = (new SaslEntry())->seed(TestServerOptions::defaults())->set(
            'entryUUID',
            'f81d4fae-7dec-11d0-a765-00a0c91e6bf6',
        );
        $this->storage->store($entry);

        return (string) $entry->get(SaslEntry::SECRET)?->firstValue();
    }
}
