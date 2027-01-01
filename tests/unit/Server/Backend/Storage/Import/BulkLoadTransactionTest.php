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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Import;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Import\BulkLoadTransaction;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class BulkLoadTransactionTest extends TestCase
{
    private InMemoryStorage $storage;

    private ChangeRecorderInterface&Stub $recorder;

    private BulkLoadTransaction $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->recorder = self::createStub(ChangeRecorderInterface::class);
        $this->subject = new BulkLoadTransaction(
            $this->storage,
            $this->recorder,
        );
    }

    public function test_a_load_that_cannot_be_journaled_is_not_stored(): void
    {
        $this->recorder
            ->method('appendHeldAdds')
            ->willThrowException(new StorageIoException('The disk is full.'));

        try {
            $this->subject->atomic(fn() => $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
                'dc=example,dc=com',
                ['dc' => ['example']],
            ))));
            self::fail('The load was journaled.');
        } catch (StorageIoException) {
        }

        self::assertNull($this->storage->find(new Dn('dc=example,dc=com')));
    }
}
