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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class DataSyncMarkerTest extends TestCase
{
    use ServerContainerTrait;

    private ReadEntryInterface $reader;

    private DataSyncMarker $subject;

    protected function setUp(): void
    {
        $this->reader = $this->fromContainer(ReadEntryInterface::class);
        $this->subject = new DataSyncMarker(
            $this->reader,
            $this->fromContainer(WriteEntryInterface::class),
        );
    }

    public function test_nothing_is_read_before_anything_is_written(): void
    {
        self::assertNull($this->subject->read());
    }

    #[DataProvider('baseProvider')]
    public function test_a_written_scope_is_read_back(string $base): void
    {
        $this->subject->write(new DataSyncScope(
            new Dn($base),
            '(objectClass=*)',
        ));

        self::assertSame(
            [$base, '(objectClass=*)'],
            [
                $this->subject->read()?->base->toString(),
                $this->subject->read()?->filter,
            ],
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function baseProvider(): array
    {
        return [
            'a naming context' => ['dc=foo,dc=bar'],
            'the root' => [''],
        ];
    }

    public function test_a_later_write_replaces_the_scope_in_the_same_entry(): void
    {
        $this->subject->write(new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(objectClass=*)',
        ));
        $uuid = $this->stored()?->getUuid();

        $this->subject->write(new DataSyncScope(
            new Dn('dc=baz'),
            '(cn=*)',
        ));

        self::assertSame(
            ['dc=baz', '(cn=*)', $uuid],
            [
                $this->subject->read()?->base->toString(),
                $this->subject->read()?->filter,
                $this->stored()?->getUuid(),
            ],
        );
    }

    public function test_the_schema_is_kept_when_the_scope_is_written_again(): void
    {
        $this->subject->write(new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(objectClass=*)',
        ));
        $this->subject->writeSchema('fingerprint');
        $this->subject->write(new DataSyncScope(
            new Dn('dc=baz'),
            '(cn=*)',
        ));

        self::assertSame(
            ['fingerprint', 'dc=baz'],
            [
                $this->subject->schema(),
                $this->subject->read()?->base->toString(),
            ],
        );
    }

    public function test_clear_removes_the_entry(): void
    {
        $this->subject->write(new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(objectClass=*)',
        ));

        $this->subject->clear();

        self::assertNull($this->stored());
    }

    public function test_clear_before_anything_is_written_stores_nothing(): void
    {
        $this->subject->clear();

        self::assertNull($this->stored());
    }

    private function stored(): ?Entry
    {
        return $this->reader->find(ConfigDn::DataSync->dn()->normalize());
    }
}
