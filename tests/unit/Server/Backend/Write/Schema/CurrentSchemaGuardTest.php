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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Schema;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprint;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\RecordingReloadRequester;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class CurrentSchemaGuardTest extends TestCase
{
    private const SERVED = 'served';

    private const USER = 'cn=user,dc=foo,dc=bar';

    private InMemoryStorage $storage;

    private RecordingReloadRequester $reloads;

    private CurrentSchemaGuard $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage(SchemaSetFixture::entry('acme'));
        $this->reloads = new RecordingReloadRequester();
        $this->subject = new CurrentSchemaGuard(
            $this->storage,
            new SchemaFingerprintRecorder(
                new StoredSchemas(
                    $this->storage,
                    $this->storage,
                ),
                $this->storage,
            ),
            new ResolvedSchema(
                new Schema(),
                new DateTimeImmutable('2026-10-12T10:00:00Z'),
                fingerprint: self::SERVED,
            ),
            $this->reloads,
        );
    }

    public function test_a_write_under_another_schema_is_refused_and_a_reload_requested(): void
    {
        $this->storage->recordSchemaFingerprint('another');
        $writes = 0;

        try {
            $this->subject->write(
                new Dn(self::USER),
                static function () use (&$writes): void {
                    $writes++;
                },
            );
            self::fail('The write was expected to be refused.');
        } catch (OutdatedSchemaException) {
            self::assertSame(
                [0, 1],
                [$writes, $this->reloads->requests],
            );
        }
    }

    #[DataProvider('allowedProvider')]
    public function test_a_write_is_made(
        string $dn,
        ?string $stored,
        bool $isChecked,
    ): void {
        if ($stored !== null) {
            $this->storage->recordSchemaFingerprint($stored);
        }

        self::assertSame(
            ['written', 0],
            [
                $this->subject->write(
                    new Dn($dn),
                    static fn(): string => 'written',
                    isChecked: $isChecked,
                ),
                $this->reloads->requests,
            ],
        );
    }

    /**
     * @return array<string, array{string, ?string, bool}>
     */
    public static function allowedProvider(): array
    {
        return [
            'under the stored schema' => [
                self::USER,
                self::SERVED,
                false,
            ],
            'before any server started' => [
                self::USER,
                null,
                false,
            ],
            'in a transaction already checked' => [
                self::USER,
                'another',
                true,
            ],
            'to the settings of the server' => [
                ConfigDn::Root->value,
                'another',
                false,
            ],
            'to the shared settings' => [
                ConfigDn::Limits->value,
                'another',
                false,
            ],
        ];
    }

    public function test_a_write_records_the_sets_among_the_entries_it_also_writes(): void
    {
        $this->subject->write(
            ConfigDn::Shared->dn(),
            static fn(): null => null,
            [new Dn(SchemaSetFixture::dn('acme'))],
        );

        self::assertSame(
            SchemaFingerprint::of([SchemaSetFixture::set('acme')]),
            $this->storage->holdSchemaFingerprint(),
        );
    }
}
