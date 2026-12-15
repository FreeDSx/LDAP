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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionLoss;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTransactor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoStatementPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryIndexWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\SidecarRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;
use Tests\Support\FreeDSx\Ldap\Pdo\SqliteSidecarTrait;

final class EntryIndexWriterTest extends TestCase
{
    use SqliteSidecarTrait;

    private const DN = 'cn=u1,dc=example,dc=com';

    private RecordingPdo $pdo;

    private EntryIndexWriter $subject;

    protected function setUp(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        [$this->pdo, $this->subject] = $this->openWriter();
    }

    public function test_updating_a_long_value_past_char_255_refreshes_fts5(): void
    {
        $prefix = $this->longPrefix();
        $this->updateCn(
            [$prefix . ' oldtail'],
            [$prefix . ' newtail'],
        );

        self::assertSame(
            [[$prefix . ' newtail'], 0, 1],
            [
                $this->sidecarOriginals(
                    $this->pdo,
                    'cn',
                ),
                $this->ftsMatchCount(
                    $this->pdo,
                    'oldtail',
                ),
                $this->ftsMatchCount(
                    $this->pdo,
                    'newtail',
                ),
            ],
        );
    }

    public function test_deleting_one_of_two_colliding_values_removes_only_the_deleted_row(): void
    {
        $prefix = $this->longPrefix();
        $this->updateCn(
            [$prefix . ' alpha', $prefix . ' beta'],
            [$prefix . ' beta'],
        );

        self::assertSame(
            [[$prefix . ' beta'], 0, 1],
            [
                $this->sidecarOriginals(
                    $this->pdo,
                    'cn',
                ),
                $this->ftsMatchCount(
                    $this->pdo,
                    'alpha',
                ),
                $this->ftsMatchCount(
                    $this->pdo,
                    'beta',
                ),
            ],
        );
    }

    public function test_reordering_colliding_values_leaves_their_bucket_untouched(): void
    {
        $prefix = $this->longPrefix();
        $before = $this->entry(['cn' => [$prefix . ' Alpha', $prefix . ' beta']]);
        $after = $this->entry(['cn' => [$prefix . ' alpha', $prefix . ' Beta', 'short']]);
        $this->subject->writeNew(
            1,
            $before,
            1,
        );

        $this->subject->update(
            1,
            $after,
            $before,
            1,
        );
        $inserts = $this->pdo->bindingsMatching('INSERT INTO entry_attribute_values');

        self::assertSame(
            [[], 2, 5, ['short', PDO::PARAM_STR]],
            [
                $this->pdo->runsMatching('DELETE FROM entry_attribute_values'),
                count($inserts),
                count($inserts[1]),
                $inserts[1][3],
            ],
        );
    }

    public function test_updating_a_non_fts5_attribute_past_char_255_issues_no_sidecar_writes(): void
    {
        $prefix = $this->longPrefix();
        $before = $this->entry(['description' => $prefix . ' oldtail']);
        $after = $this->entry(['description' => $prefix . ' newtail']);
        $this->subject->writeNew(
            1,
            $before,
            1,
        );

        $this->subject->update(
            1,
            $after,
            $before,
            1,
        );

        self::assertSame(
            [[], 1],
            [
                $this->pdo->runsMatching('DELETE FROM entry_attribute_values'),
                count($this->pdo->runsMatching('INSERT INTO entry_attribute_values')),
            ],
        );
    }

    public function test_deleting_numeric_string_values_on_an_fts5_attribute_binds_them_as_strings(): void
    {
        $this->updateCn(
            ['0', '1000', '01000'],
            ['01000'],
        );
        $deletes = $this->pdo->bindingsMatching('DELETE FROM entry_attribute_values');

        self::assertSame(
            [['0', PDO::PARAM_STR], ['1000', PDO::PARAM_STR], ['01000']],
            [
                $deletes[0][3],
                $deletes[0][5],
                $this->sidecarOriginals(
                    $this->pdo,
                    'cn',
                ),
            ],
        );
    }

    public function test_updating_a_changed_bucket_repairs_a_stale_original_row(): void
    {
        $prefix = $this->longPrefix();
        $this->subject->writeNew(
            1,
            $this->entry(['cn' => $prefix . ' stale']),
            1,
        );
        $this->subject->update(
            1,
            $this->entry(['cn' => $prefix . ' fresh']),
            $this->entry(['cn' => $prefix . ' missed']),
            1,
        );

        self::assertSame(
            [[$prefix . ' fresh'], 0, 1],
            [
                $this->sidecarOriginals(
                    $this->pdo,
                    'cn',
                ),
                $this->ftsMatchCount(
                    $this->pdo,
                    'stale',
                ),
                $this->ftsMatchCount(
                    $this->pdo,
                    'fresh',
                ),
            ],
        );
    }

    /**
     * @param list<string> $before
     * @param list<string> $after
     */
    private function updateCn(
        array $before,
        array $after,
    ): void {
        $initial = $this->entry(['cn' => $before]);
        $this->subject->writeNew(
            1,
            $initial,
            1,
        );
        $this->subject->update(
            1,
            $this->entry(['cn' => $after]),
            $initial,
            1,
        );
    }

    /**
     * @param array<string, string|list<string>> $attributes
     */
    private function entry(array $attributes): Entry
    {
        $list = [];
        foreach ($attributes as $name => $values) {
            $list[] = new Attribute(
                $name,
                ...(is_array($values) ? $values : [$values]),
            );
        }

        return new Entry(
            new Dn(self::DN),
            ...$list,
        );
    }

    private function longPrefix(): string
    {
        return str_repeat(
            'a',
            260,
        );
    }

    /**
     * @return array{RecordingPdo, EntryIndexWriter}
     */
    private function openWriter(): array
    {
        $pdo = new RecordingPdo('sqlite::memory:');
        $pdo->exec('PRAGMA foreign_keys = ON');
        $dialect = new SqliteDialect();
        $errors = new PdoErrorFactory(PdoDriver::Sqlite);
        $index = new Fts5SubstringIndex(['cn']);
        (new PdoSchema(
            $dialect,
            $errors,
        ))->apply(
            $pdo,
            $index,
        );
        $pdo->exec("INSERT INTO naming_contexts (lc_suffix, suffix) VALUES ('dc=example,dc=com', 'dc=example,dc=com')");
        $pdo->exec(
            "INSERT INTO entries (entry_id, entry_uuid, lc_dn, dn, lc_parent_dn, naming_context_id, attributes) "
            . "VALUES (1, '00000000-0000-0000-0000-000000000001', 'cn=u1,dc=example,dc=com', "
            . "'cn=u1,dc=example,dc=com', 'dc=example,dc=com', 1, 'a:0:{}')",
        );

        $schema = SchemaResource::Core->load();
        $indexForms = new AttributeIndexForms(
            $schema,
            new EqualityComparatorResolver($schema),
        );
        $provider = new SharedPdoConnectionProvider($pdo);
        $loss = new ConnectionLoss(
            $provider,
            $errors,
        );
        $connection = new PdoConnection(
            $provider,
            new PdoStatementPool(
                $provider,
                $errors,
                $loss,
            ),
            new PdoTransactor(
                $provider,
                $dialect,
                $errors,
                $loss,
            ),
        );

        return [
            $pdo,
            new EntryIndexWriter(
                $dialect,
                $connection,
                new SidecarRows(
                    $indexForms,
                    new LinkedAttributes($schema),
                    $index,
                ),
                $indexForms,
                $index,
            ),
        ];
    }
}
