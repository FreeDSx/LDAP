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

namespace Tests\Integration\FreeDSx\Ldap\Journal;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * A journal kept purely for auditing, which must not also turn the server into a sync provider.
 */
abstract class LdapAuditJournalTestCase extends ServerTestCase
{
    private static string $auditLog;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        self::$auditLog = TestWorker::path('audit.jsonl');
        self::removeAuditLog();

        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            [
                '--journal=audit',
                ...static::serverArgs(),
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
        self::removeAuditLog();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function test_a_write_is_recorded_to_the_audit_log(): void
    {
        $this->authenticateAdmin();

        $this->ldapClient()->create(Entry::fromArray(
            'cn=audited,dc=foo,dc=bar',
            [
                'cn' => 'audited',
                'sn' => 'Audited',
                'objectClass' => 'person',
            ],
        ));

        self::assertStringContainsString(
            'cn=audited,dc=foo,dc=bar',
            $this->readAuditLog(),
        );
    }

    public function test_sync_is_not_served_while_only_auditing(): void
    {
        $this->authenticateAdmin();

        $syncRepl = $this->ldapClient()->syncRepl();
        $syncRepl->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION);

        $syncRepl->poll(static fn() => null);
    }

    /**
     * @return list<string>
     */
    abstract protected static function serverArgs(): array;

    private static function removeAuditLog(): void
    {
        if (file_exists(self::$auditLog)) {
            unlink(self::$auditLog);
        }
    }

    /**
     * The sink writes from the server process, so the record may not have landed the moment the write returns.
     */
    private function readAuditLog(): string
    {
        return self::pollFor(
            static function (): string {
                clearstatcache();

                return file_exists(self::$auditLog)
                    ? (string) file_get_contents(self::$auditLog)
                    : '';
            },
            static fn(string $contents): bool => $contents !== '',
            timeoutSeconds: 5.0,
        );
    }
}
