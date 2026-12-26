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
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_filter;
use function array_map;
use function array_values;
use function file_exists;
use function is_string;
use function iterator_to_array;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

final class NamingContextChangeTest extends TestCase
{
    private const EXAMPLE_LDIF = <<<LDIF
        dn: dc=example,dc=com
        objectClass: domain
        dc: example

        dn: ou=people,dc=example,dc=com
        objectClass: organizationalUnit
        ou: people

        LDIF;

    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_nc_change_',
        );
        self::assertIsString($path);
        $this->path = $path;
    }

    protected function tearDown(): void
    {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }

    public function test_writing_after_a_context_is_widened_is_refused_until_a_reindex(): void
    {
        $this->server(['dc=example,dc=com'])->seed(new StringLdifLoader(self::EXAMPLE_LDIF));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'Entries are stored under the naming context "dc=example,dc=com" that is no longer declared.',
        );

        $this->server(['dc=com'])->seed(new StringLdifLoader(''));
    }

    public function test_a_reindex_moves_entries_into_the_context_that_widened_theirs(): void
    {
        $this->server(['dc=example,dc=com'])->seed(new StringLdifLoader(self::EXAMPLE_LDIF));
        $container = $this->container(['dc=com']);
        $widened = new LdapServer(
            $container->get(ServerOptions::class),
            $container,
        );

        $widened->reindex();
        $widened->seed(new StringLdifLoader(''));

        self::assertSame(
            [
                [
                    'dc=example,dc=com',
                    'ou=people,dc=example,dc=com',
                ],
                [
                    ConfigDn::Root->value,
                    ConfigDn::Shared->value,
                    'dc=com',
                ],
            ],
            [
                $this->entryDNsUnder(
                    $container,
                    'dc=example,dc=com',
                ),
                $this->recordedSuffixes(),
            ],
        );
    }

    public function test_a_replicas_reindex_moves_entries_into_the_context_that_widened_theirs(): void
    {
        $this->server(['dc=example,dc=com'])->seed(new StringLdifLoader(self::EXAMPLE_LDIF));
        $options = $this->options(['dc=com'])->setReplicationConfig(TestServerOptions::replicaRole());
        $container = Container::forServer($options);

        (new LdapServer(
            $options,
            $container,
        ))->reindex();

        self::assertSame(
            [
                [
                    'dc=example,dc=com',
                    'ou=people,dc=example,dc=com',
                ],
                [
                    ConfigDn::Root->value,
                    ConfigDn::Shared->value,
                    'dc=com',
                ],
            ],
            [
                $this->entryDNsUnder(
                    $container,
                    'dc=example,dc=com',
                ),
                $this->recordedSuffixes(),
            ],
        );
    }

    public function test_a_reindex_refuses_an_entry_a_narrowed_context_leaves_out(): void
    {
        $this->server(['dc=com'])->seed(new StringLdifLoader(<<<LDIF
            dn: dc=com
            objectClass: domain
            dc: com

            LDIF . self::EXAMPLE_LDIF));

        $this->expectException(OutsideNamingContextException::class);
        $this->expectExceptionMessage('The entry "dc=com" lies outside every declared naming context.');

        $this->server(['dc=example,dc=com'])->reindex();
    }

    /**
     * @param list<string> $contexts
     */
    private function server(array $contexts): LdapServer
    {
        return new LdapServer($this->options($contexts));
    }

    /**
     * @param list<string> $contexts
     */
    private function container(array $contexts): Container
    {
        return Container::forServer($this->options($contexts));
    }

    /**
     * @param list<string> $contexts
     */
    private function options(array $contexts): ServerOptions
    {
        return new ServerOptions(DatabaseConfig::forSqlite(
            $this->path,
            $contexts,
        ));
    }

    /**
     * Filtered, as only a filtered subtree search is narrowed to the base's naming-context key.
     *
     * @return list<string>
     */
    private function entryDNsUnder(
        Container $container,
        string $base,
    ): array {
        $entries = $container
            ->get(ListEntryInterface::class)
            ->list(new StorageListOptions(
                new ListScope(
                    new Dn($base),
                    subtree: true,
                ),
                Filters::present('objectClass'),
            ))
            ->entries();

        return array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array(
                $entries,
                false,
            ),
        );
    }

    /**
     * @return list<string>
     */
    private function recordedSuffixes(): array
    {
        $statement = (new PDO('sqlite:' . $this->path))
            ->query('SELECT lc_suffix FROM naming_contexts ORDER BY lc_suffix');
        self::assertNotFalse($statement);

        return array_values(array_filter(
            $statement->fetchAll(PDO::FETCH_COLUMN),
            is_string(...),
        ));
    }
}
