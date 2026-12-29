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

use FreeDSx\Ldap\Operation\ResultCode;
use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\BrokenDatabaseTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedReferenceTestsTrait;

/**
 * Runs the storage suite against SQLite on the fiber runner.
 */
#[Group('runner-twin-fiber')]
final class LdapBackendSqliteFiberStorageTest extends LdapBackendStorageTestCase
{
    use BrokenDatabaseTestsTrait;
    use LinkedReferenceTestsTrait;

    private const OPEN_FILE_LIMIT = 64;

    private const MORE_CLIENTS_THAN_FIT = 100;

    public static function setUpBeforeClass(): void
    {
        // Intentionally skips the parent to not start its in-memory PCNTL server.
        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            static::storageExtraArgs(),
        );
    }

    public static function tearDownAfterClass(): void
    {
        static::tearDownSharedServer();
    }

    public function testARequestFailedByABrokenDatabaseIsLoggedWhileNoFileCanBeOpened(): void
    {
        $this->requireLinux('Other systems may turn a client away unreported once no file can be opened.');
        $this->createServerProcess(
            'tcp',
            [...static::storageExtraArgs(), '--allow-anonymous-writes', '--log'],
            self::OPEN_FILE_LIMIT,
        );
        $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');
        $this->dropTheEntries();

        $clients = $this->openRawClients(self::MORE_CLIENTS_THAN_FIT);
        $this->waitForServerOutput('Failed to accept incoming connection.');
        $resultCode = $this->resultCodeOf(fn() => $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar'));
        $output = $this->waitForServerOutput("event='ldap.operation.failed'");
        $this->closeRawClients($clients);

        self::assertSame(
            ResultCode::OTHER,
            $resultCode,
        );
        self::assertStringContainsString(
            'no such table: entries',
            $output,
        );
    }

    protected static function storageExtraArgs(): array
    {
        return [...parent::storageExtraArgs(), '--storage=sqlite', '--runner=fiber'];
    }

    protected static function sortsPastTheSigned64BitLimits(): bool
    {
        return false;
    }
}
