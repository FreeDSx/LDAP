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

namespace Tests\Integration\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;
use function array_values;
use function count;
use function file_exists;
use function implode;
use function iterator_to_array;
use function sort;
use function strtolower;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

final class SubstringIndexChangeTest extends TestCase
{
    private const SEED = <<<LDIF
        dn: dc=example,dc=com
        objectClass: domain
        dc: example

        dn: cn=keep,dc=example,dc=com
        objectClass: person
        cn: keep
        sn: Keepsmith

        dn: cn=gone1,dc=example,dc=com
        objectClass: person
        cn: gone1
        sn: Goldsmith

        dn: cn=gone2,dc=example,dc=com
        objectClass: person
        cn: gone2
        sn: Goldsmith

        dn: cn=changed1,dc=example,dc=com
        objectClass: person
        cn: changed1
        sn: Tinsmith

        dn: cn=changed2,dc=example,dc=com
        objectClass: person
        cn: changed2
        sn: Tinsmith

        LDIF;

    private string $path;

    protected function setUp(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_substring_change_',
        );
        self::assertIsString($path);
        $this->path = $path;
        unlink($path);
    }

    protected function tearDown(): void
    {
        if (!isset($this->path)) {
            return;
        }

        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }

    /**
     * @param list<SubstringIndexMode> $restarts
     */
    #[DataProvider('modeChangeProvider')]
    public function test_entries_stay_writable_and_a_reindex_finds_them_after_the_substring_index_changes(
        SubstringIndexMode $initial,
        array $restarts,
    ): void {
        $this->server($initial)->seed(new StringLdifLoader(self::SEED));

        foreach ($restarts as $index => $mode) {
            $this->server($mode)->applyChanges(new StringLdifLoader($this->changes($index + 1)));
        }

        $container = $this->container(SubstringIndexMode::Auto);
        (new LdapServer(
            $container->get(ServerOptions::class),
            $container,
        ))->reindex();

        self::assertSame(
            $this->expectedAfter(count($restarts)),
            $this->smiths($container),
        );
        self::assertSame(
            $this->indexedValueIds(),
            $this->ftsRowIds(),
        );
    }

    /**
     * @return iterable<string, array{SubstringIndexMode, list<SubstringIndexMode>}>
     */
    public static function modeChangeProvider(): iterable
    {
        yield 'none to fts5' => [
            SubstringIndexMode::None,
            [SubstringIndexMode::Auto],
        ];
        yield 'trigram to fts5' => [
            SubstringIndexMode::Trigram,
            [SubstringIndexMode::Auto],
        ];
        yield 'fts5 to trigram and back' => [
            SubstringIndexMode::Auto,
            [
                SubstringIndexMode::Trigram,
                SubstringIndexMode::Auto,
            ],
        ];
        yield 'fts5 to none and back' => [
            SubstringIndexMode::Auto,
            [
                SubstringIndexMode::None,
                SubstringIndexMode::Auto,
            ],
        ];
    }

    /**
     * An add, then a delete and a modify of entries the current index may never have received.
     */
    private function changes(int $leg): string
    {
        return implode(
            "\n",
            [
                "dn: cn=new$leg,dc=example,dc=com",
                'changetype: add',
                'objectClass: person',
                "cn: new$leg",
                'sn: Newsmith',
                '',
                "dn: cn=gone$leg,dc=example,dc=com",
                'changetype: delete',
                '',
                "dn: cn=changed$leg,dc=example,dc=com",
                'changetype: modify',
                'replace: sn',
                'sn: Whitesmith',
                '-',
                '',
            ],
        );
    }

    /**
     * @return list<string>
     */
    private function expectedAfter(int $legs): array
    {
        $dns = [
            'cn=changed1,dc=example,dc=com',
            'cn=changed2,dc=example,dc=com',
            'cn=keep,dc=example,dc=com',
        ];
        for ($leg = 1; $leg <= 2; $leg++) {
            $dns[] = $leg <= $legs
                ? "cn=new$leg,dc=example,dc=com"
                : "cn=gone$leg,dc=example,dc=com";
        }
        sort($dns);

        return $dns;
    }

    /**
     * @return list<string>
     */
    private function smiths(Container $container): array
    {
        $entries = $container
            ->get(ListEntryInterface::class)
            ->list(new StorageListOptions(
                new ListScope(
                    new Dn('dc=example,dc=com'),
                    subtree: true,
                ),
                Filters::contains(
                    'sn',
                    'smith',
                ),
            ))
            ->entries();

        $dns = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array(
                $entries,
                false,
            ),
        );
        sort($dns);

        return $dns;
    }

    /**
     * @return list<mixed>
     */
    private function indexedValueIds(): array
    {
        $indexed = implode(
            ', ',
            array_map(
                static fn(string $attribute): string => "'" . strtolower($attribute) . "'",
                Fts5SubstringIndex::DEFAULT_ATTRIBUTES,
            ),
        );

        return $this->column(
            "SELECT value_id FROM entry_attribute_values WHERE attr_name_lower IN ($indexed) ORDER BY value_id",
        );
    }

    /**
     * Runs the index's own integrity check first, which throws on an index that no longer matches what it holds.
     *
     * @return list<mixed>
     */
    private function ftsRowIds(): array
    {
        $this->sqlite()->exec("INSERT INTO entry_attribute_fts(entry_attribute_fts) VALUES ('integrity-check')");

        return $this->column('SELECT rowid FROM entry_attribute_fts ORDER BY rowid');
    }

    /**
     * @return list<mixed>
     */
    private function column(string $sql): array
    {
        $statement = $this->sqlite()->query($sql);
        self::assertNotFalse($statement);

        return array_values($statement->fetchAll(PDO::FETCH_COLUMN));
    }

    private function sqlite(): PDO
    {
        $pdo = new PDO('sqlite:' . $this->path);
        $pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );

        return $pdo;
    }

    private function server(SubstringIndexMode $mode): LdapServer
    {
        return new LdapServer($this->options($mode));
    }

    private function container(SubstringIndexMode $mode): Container
    {
        return Container::forServer($this->options($mode));
    }

    private function options(SubstringIndexMode $mode): ServerOptions
    {
        return new ServerOptions(new DatabaseConfig(
            PdoConfig::forSqlite($this->path)->setSubstringIndexMode($mode),
            ['dc=example,dc=com'],
        ));
    }
}
