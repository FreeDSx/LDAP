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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprint;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SchemaFingerprintRecorderTest extends TestCase
{
    private InMemoryStorage $storage;

    private SchemaFingerprintRecorder $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->subject = new SchemaFingerprintRecorder(
            new StoredSchemas(
                $this->storage,
                $this->storage,
            ),
            $this->storage,
        );
    }

    /**
     * @param list<string> $targets
     */
    #[DataProvider('targetProvider')]
    public function test_only_a_change_to_a_set_is_recorded(
        array $targets,
        ?string $recorded,
    ): void {
        $this->subject->around(
            array_map(
                static fn(string $dn): Dn => new Dn($dn),
                $targets,
            ),
            fn() => $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry('acme'))),
        );

        self::assertSame(
            $recorded,
            $this->storage->holdSchemaFingerprint(),
        );
    }

    /**
     * @return array<string, array{list<string>, ?string}>
     */
    public static function targetProvider(): array
    {
        $recorded = SchemaFingerprint::of([SchemaSetFixture::set('acme')]);

        return [
            'a set' => [
                [SchemaSetFixture::dn('acme')],
                $recorded,
            ],
            'a set after another entry' => [
                [
                    ConfigDn::Limits->value,
                    SchemaSetFixture::dn('acme'),
                ],
                $recorded,
            ],
            'other settings' => [
                [ConfigDn::Limits->value],
                null,
            ],
        ];
    }

    public function test_sets_that_cannot_be_read_are_recorded_as_such(): void
    {
        $this->subject->recordAfter(fn() => $this->storage->store(EntryFixture::withUuid(SchemaSetFixture::entry(
            'broken',
            ['( broken'],
        ))));

        self::assertSame(
            [
                SchemaFingerprint::UNREADABLE,
                true,
            ],
            [
                $this->storage->holdSchemaFingerprint(),
                $this->subject->isRecorded(),
            ],
        );
    }
}
