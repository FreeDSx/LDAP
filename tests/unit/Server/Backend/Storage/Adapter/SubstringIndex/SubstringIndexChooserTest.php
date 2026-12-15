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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnusableSubstringIndexException;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;

final class SubstringIndexChooserTest extends TestCase
{
    #[DataProvider('configuredProvider')]
    public function test_the_configured_mode_names_an_index_for_a_new_database(
        SubstringIndexMode $mode,
        PdoDriver $driver,
        bool $fts5Supported,
        string $expected,
    ): void {
        self::assertSame(
            $expected,
            $this->chooser(
                $mode,
                $driver,
                fts5Supported: $fts5Supported,
            )->configured()->name(),
        );
    }

    /**
     * @return iterable<string, array{SubstringIndexMode, PdoDriver, bool, string}>
     */
    public static function configuredProvider(): iterable
    {
        yield 'auto on sqlite with fts5' => [
            SubstringIndexMode::Auto,
            PdoDriver::Sqlite,
            true,
            'fts5',
        ];
        yield 'auto on sqlite without fts5' => [
            SubstringIndexMode::Auto,
            PdoDriver::Sqlite,
            false,
            'trigram',
        ];
        yield 'auto on mysql' => [
            SubstringIndexMode::Auto,
            PdoDriver::Mysql,
            false,
            'trigram',
        ];
        yield 'fts5 on sqlite with fts5' => [
            SubstringIndexMode::Fts5,
            PdoDriver::Sqlite,
            true,
            'fts5',
        ];
        yield 'trigram' => [
            SubstringIndexMode::Trigram,
            PdoDriver::Mysql,
            false,
            'trigram',
        ];
        yield 'none' => [
            SubstringIndexMode::None,
            PdoDriver::Sqlite,
            true,
            'none',
        ];
    }

    public function test_fts5_on_mysql_is_refused(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('only available on SQLite');

        $this->chooser(
            SubstringIndexMode::Fts5,
            PdoDriver::Mysql,
        )->configured();
    }

    public function test_fts5_on_a_build_without_the_trigram_tokenizer_is_refused(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('trigram tokenizer');

        $this->chooser(
            SubstringIndexMode::Fts5,
            fts5Supported: false,
        )->configured();
    }

    public function test_an_empty_database_recording_nothing_takes_the_configured_index(): void
    {
        self::assertSame(
            'trigram',
            $this->chooser(SubstringIndexMode::Trigram)->choose(
                null,
                false,
                false,
            )->name(),
        );
    }

    public function test_a_database_holding_entries_but_recording_nothing_is_refused(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('does not record its substring index');

        $this->chooser(SubstringIndexMode::Trigram)->choose(
            null,
            true,
            false,
        );
    }

    public function test_a_rebuild_of_a_database_holding_entries_but_recording_nothing_takes_the_configured_index(): void
    {
        self::assertSame(
            'trigram',
            $this->chooser(SubstringIndexMode::Trigram)->choose(
                null,
                true,
                true,
            )->name(),
        );
    }

    public function test_without_schema_initialization_a_database_recording_nothing_takes_the_configured_index(): void
    {
        self::assertSame(
            'trigram',
            $this->chooser(
                SubstringIndexMode::Trigram,
                initializesSchema: false,
            )->choose(
                null,
                true,
                false,
            )->name(),
        );
    }

    public function test_auto_takes_the_recorded_index_over_the_best_the_build_offers(): void
    {
        self::assertSame(
            'none',
            $this->chooser(SubstringIndexMode::Auto)->choose(
                'none',
                true,
                false,
            )->name(),
        );
    }

    public function test_auto_takes_the_recorded_index_during_a_rebuild(): void
    {
        self::assertSame(
            'trigram',
            $this->chooser(SubstringIndexMode::Auto)->choose(
                'trigram',
                true,
                true,
            )->name(),
        );
    }

    public function test_an_explicit_mode_matching_the_record_takes_it(): void
    {
        self::assertSame(
            'fts5',
            $this->chooser(SubstringIndexMode::Fts5)->choose(
                'fts5',
                true,
                false,
            )->name(),
        );
    }

    public function test_an_explicit_mode_other_than_the_recorded_one_is_refused(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('The database uses the "trigram" substring index, not the configured "none".');

        $this->chooser(SubstringIndexMode::None)->choose(
            'trigram',
            true,
            false,
        );
    }

    public function test_a_rebuild_switches_to_an_explicit_mode_other_than_the_recorded_one(): void
    {
        self::assertSame(
            'none',
            $this->chooser(SubstringIndexMode::None)->choose(
                'trigram',
                true,
                true,
            )->name(),
        );
    }

    public function test_a_rebuild_without_schema_initialization_cannot_switch(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('needs schema initialization');

        $this->chooser(
            SubstringIndexMode::None,
            initializesSchema: false,
        )->choose(
            'trigram',
            true,
            true,
        );
    }

    public function test_auto_refuses_a_recorded_index_the_build_cannot_maintain(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('The database uses the "fts5" substring index, which this server cannot maintain.');

        $this->chooser(
            SubstringIndexMode::Auto,
            fts5Supported: false,
        )->choose(
            'fts5',
            true,
            false,
        );
    }

    public function test_auto_refuses_a_recorded_index_the_build_cannot_maintain_during_a_rebuild(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);

        $this->chooser(
            SubstringIndexMode::Auto,
            fts5Supported: false,
        )->choose(
            'fts5',
            true,
            true,
        );
    }

    public function test_auto_refuses_a_recorded_index_it_does_not_know(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);

        $this->chooser(SubstringIndexMode::Auto)->choose(
            'retired',
            true,
            false,
        );
    }

    public function test_an_explicit_mode_refuses_a_recorded_index_the_build_cannot_maintain(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('The database uses the "fts5" substring index, which this server cannot maintain.');

        $this->chooser(
            SubstringIndexMode::Trigram,
            fts5Supported: false,
        )->choose(
            'fts5',
            true,
            false,
        );
    }

    public function test_an_explicit_mode_refuses_a_recorded_index_it_does_not_know(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);
        $this->expectExceptionMessage('The database uses the "retired" substring index, which this server cannot maintain.');

        $this->chooser(SubstringIndexMode::Trigram)->choose(
            'retired',
            true,
            false,
        );
    }

    public function test_auto_refuses_fts5_recorded_on_mysql(): void
    {
        $this->expectException(UnusableSubstringIndexException::class);

        $this->chooser(
            SubstringIndexMode::Auto,
            PdoDriver::Mysql,
        )->choose(
            'fts5',
            true,
            false,
        );
    }

    public function test_a_rebuild_moves_off_a_recorded_index_the_build_cannot_maintain_to_an_explicit_mode(): void
    {
        self::assertSame(
            'trigram',
            $this->chooser(
                SubstringIndexMode::Trigram,
                fts5Supported: false,
            )->choose(
                'fts5',
                true,
                true,
            )->name(),
        );
    }

    public function test_the_others_on_sqlite_are_every_index_but_the_chosen_one(): void
    {
        self::assertSame(
            ['none', 'fts5'],
            $this->names($this->chooser(SubstringIndexMode::Auto)->others(new TrigramSubstringIndex())),
        );
    }

    public function test_the_others_on_sqlite_include_fts5_on_a_build_that_cannot_maintain_it(): void
    {
        self::assertSame(
            ['trigram', 'fts5'],
            $this->names($this->chooser(
                SubstringIndexMode::Auto,
                fts5Supported: false,
            )->others(new NoSubstringIndex())),
        );
    }

    public function test_the_others_on_mysql_leave_out_fts5(): void
    {
        self::assertSame(
            ['none'],
            $this->names($this->chooser(
                SubstringIndexMode::Auto,
                PdoDriver::Mysql,
            )->others(new TrigramSubstringIndex())),
        );
    }

    private function chooser(
        SubstringIndexMode $mode,
        PdoDriver $driver = PdoDriver::Sqlite,
        bool $initializesSchema = true,
        bool $fts5Supported = true,
    ): SubstringIndexChooser {
        return new SubstringIndexChooser(
            $mode,
            $driver,
            $initializesSchema,
            $fts5Supported,
        );
    }

    /**
     * @param list<SubstringIndexInterface> $indexes
     *
     * @return list<string>
     */
    private function names(array $indexes): array
    {
        return array_map(
            static fn(SubstringIndexInterface $index): string => $index->name(),
            $indexes,
        );
    }
}
