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

use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\CramMD5Options;
use PDO;

use function substr_count;

/**
 * A database connection the server loses is answered as unavailable, and replaced for the request after.
 */
trait ConnectionLossTestsTrait
{
    public function testASearchOnALostDatabaseConnectionIsAnsweredAsUnavailableAndTheNextOneReconnects(): void
    {
        $this->authenticateUser();
        $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');

        $this->dropTheServersDatabaseConnections();

        try {
            $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');
            self::fail('Expected the lost database connection to be answered as unavailable.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE,
                $e->getCode(),
            );
        }

        self::assertSame(
            'cn=user,dc=foo,dc=bar',
            $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar')->getDn()->toString(),
        );
    }

    public function testABindOnALostDatabaseConnectionIsAnsweredAsUnavailableAndTheSessionStaysOpen(): void
    {
        $this->authenticateUser();
        $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');

        $this->dropTheServersDatabaseConnections();

        try {
            $this->authenticateUser();
            self::fail('Expected the lost database connection to be answered as unavailable.');
        } catch (BindException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE,
                $e->getCode(),
            );
        }
        $this->authenticateUser();

        self::assertTrue($this->ldapClient()->compare(
            'cn=user,dc=foo,dc=bar',
            'cn',
            'user',
        ));
    }

    public function testEachRequestFailedByALostDatabaseConnectionIsLoggedOnce(): void
    {
        $this->createServerProcess(
            'tcp',
            [...static::storageExtraArgs(), '--allow-anonymous-writes', '--sasl', '--log'],
        );

        self::assertSame(
            [ResultCode::UNAVAILABLE, ResultCode::UNAVAILABLE, ResultCode::UNAVAILABLE],
            [
                $this->resultOnALostConnection(
                    fn() => $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar'),
                ),
                $this->resultOnALostConnection(fn() => $this->ldapClient()->bindSasl(
                    (new CramMD5Options())->setUsername('user')->setPassword('12345'),
                    MechanismName::CRAM_MD5,
                )),
                $this->resultOnALostConnection(fn() => $this->authenticateUser()),
            ],
        );
        $this->ldapClient()->unbind();

        $output = $this->waitForServerOutputCount(
            "operation='bind'",
            2,
        );
        self::assertSame(
            [1, 3, 3, 0],
            [
                substr_count(
                    $output,
                    "operation='search'",
                ),
                substr_count(
                    $output,
                    "event='ldap.operation.failed'",
                ),
                substr_count(
                    $output,
                    "reason='storage_unavailable'",
                ),
                substr_count(
                    $output,
                    "event='ldap.bind.failure'",
                ),
            ],
        );
    }

    abstract protected static function databaseDsn(): string;

    /**
     * @param callable(): mixed $request
     */
    private function resultOnALostConnection(callable $request): int
    {
        // Opens the connection to lose when the request before left the server without one.
        $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');
        $this->dropTheServersDatabaseConnections();

        try {
            $request();
        } catch (OperationException|BindException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }

    private function dropTheServersDatabaseConnections(): void
    {
        $pdo = new PDO(
            static::databaseDsn(),
            getenv('MYSQL_USER') ?: 'root',
            getenv('MYSQL_PASSWORD') ?: 'root',
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
        );
        $statement = $pdo->query(
            'SELECT ID FROM information_schema.PROCESSLIST WHERE DB = DATABASE() AND ID <> CONNECTION_ID()',
        );
        $ids = $statement === false
            ? []
            : $statement->fetchAll(PDO::FETCH_COLUMN);

        self::assertNotEmpty(
            $ids,
            'The server holds no connection to the test database.',
        );

        foreach ($ids as $id) {
            self::assertIsNumeric($id);
            $pdo->exec(sprintf(
                'KILL CONNECTION %d',
                (int) $id,
            ));
        }
    }
}
