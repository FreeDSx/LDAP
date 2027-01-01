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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use PDO;

/**
 * How long a request waits for a database that holds a lock or does not answer.
 */
trait DatabaseWaitTestsTrait
{
    private const WAITING_DN = 'cn=waiting,dc=foo,dc=bar';

    public function testAWriteThatWaitsTooLongForALockIsAnsweredAsBusyAndTheNextOneSucceeds(): void
    {
        $this->serveWithAShortReadTimeout();
        $otherWrite = static::databaseConnection();
        $otherWrite->beginTransaction();
        $otherWrite->exec(
            "UPDATE entries SET attributes = attributes WHERE lc_dn_hash = UNHEX(SHA2('" . self::WAITING_DN . "', 256))",
        );

        try {
            $result = $this->resultOfAWrite();
        } finally {
            $otherWrite->rollBack();
        }

        self::assertSame(
            [ResultCode::BUSY, ResultCode::SUCCESS],
            [
                $result,
                $this->resultOfAWrite(),
            ],
        );
    }

    public function testAStatementTheDatabaseDoesNotAnswerInTimeIsUnavailableAndTheNextWriteSucceeds(): void
    {
        $this->serveWithAShortReadTimeout();
        $database = static::databaseConnection();
        $database->exec('CREATE TRIGGER slow_write BEFORE UPDATE ON entries FOR EACH ROW DO SLEEP(6)');

        try {
            $result = $this->resultOfAWrite();
        } finally {
            $database->exec('DROP TRIGGER slow_write');
        }

        self::assertSame(
            [ResultCode::UNAVAILABLE, ResultCode::SUCCESS],
            [
                $result,
                $this->resultOfAWrite(),
            ],
        );
    }

    abstract protected static function databaseConnection(): PDO;

    private function serveWithAShortReadTimeout(): void
    {
        $this->createServerProcess(
            'tcp',
            [...static::storageExtraArgs(), '--mysql-read-timeout=4'],
        );
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            self::WAITING_DN,
            [
                'cn' => 'waiting',
                'sn' => 'Waiting',
                'objectClass' => 'inetOrgPerson',
            ],
        )));
    }

    private function resultOfAWrite(): int
    {
        try {
            $this->asAdmin(fn(LdapClient $admin) => $admin->sendAndReceive(Operations::modify(
                self::WAITING_DN,
                Change::replace(
                    'sn',
                    'Changed',
                ),
            )));
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }
}
