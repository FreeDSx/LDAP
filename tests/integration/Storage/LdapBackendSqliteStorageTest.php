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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\BrokenDatabaseTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedReferenceTestsTrait;

/**
 * Runs the full LdapBackendStorageTestCase suite against the SQLite-backed PDO storage,
 * and adds a test that verifies writes persist across separate client connections.
 *
 * Uses the same ldap-backend-storage.php bootstrap script with the 'sqlite' handler,
 * which seeds a SQLite-backed PDO storage and recreates the database file on each startup.
 */
#[Group('runner-twin-pcntl')]
final class LdapBackendSqliteStorageTest extends LdapBackendStorageTestCase
{
    use BrokenDatabaseTestsTrait;
    use LinkedReferenceTestsTrait;
    use PcntlRunnerTrait;

    public static function setUpBeforeClass(): void
    {
        // Intentionally skip LdapBackendStorageTestCase::setUpBeforeClass() to
        // avoid starting the InMemory server. Start the SQLite-storage server.
        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            static::storageExtraArgs(),
        );
    }

    public static function tearDownAfterClass(): void
    {
        LdapBackendSqliteStorageTest::tearDownSharedServer();
    }

    public function testWritesPersistAcrossConnections(): void
    {
        $this->authenticateAdmin();

        $this->ldapClient()->create(Entry::fromArray(
            'cn=persistent,dc=foo,dc=bar',
            ['cn' => 'persistent', 'sn' => 'Persistent', 'objectClass' => 'inetOrgPerson'],
        ));

        $this->ldapClient()->unbind();

        $secondClient = $this->buildClient('tcp');
        $secondClient->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $entries = $secondClient->search(
            Operations::search(Filters::equal('cn', 'persistent'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        $secondClient->bind(
            'cn=admin,dc=foo,dc=bar',
            '12345',
        );
        $secondClient->delete('cn=persistent,dc=foo,dc=bar');
        $secondClient->unbind();

        self::assertCount(
            1,
            $entries,
        );
        self::assertSame(
            'cn=persistent,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    public function testApproximateWithAsciiValueMatches(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(new ApproximateFilter('cn', 'Alice'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=alice,ou=people,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    /**
     * Canary: if translateGte is wrongly marked exact for a digit value, SQL byte-compare ("99">"100") returns alice.
     */
    public function testGteDigitFilterExcludesLowerNumericValueEvenThoughBytewiseCompareWouldMatch(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::greaterThanOrEqual('uidNumber', '100'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        // Only the entry holding 100 qualifies; bytewise, 99 would qualify too.
        self::assertCount(1, $entries);
    }

    public function testGteAsciiNonDigitValueMatchesLexicographically(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::greaterThanOrEqual('sn', 'Smith'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $entries);
        self::assertSame(
            'cn=alice,ou=people,dc=foo,dc=bar',
            $entries->first()?->getDn()->toString(),
        );
    }

    /**
     * Declared so a test that restarts the server gets this backend rather than the command's default.
     */
    protected static function storageExtraArgs(): array
    {
        return [...parent::storageExtraArgs(), '--storage=sqlite'];
    }

    protected static function sortsPastTheSigned64BitLimits(): bool
    {
        return false;
    }
}
