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
use FreeDSx\Sasl\Options\ScramOptions;
use PDO;
use Tests\Support\FreeDSx\Ldap\TestWorker;

use function substr_count;

/**
 * A SQLite database that breaks while the server runs fails each request, and is logged for each one.
 */
trait BrokenDatabaseTestsTrait
{
    public function testARequestFailedByABrokenDatabaseIsAnsweredAndLoggedOnce(): void
    {
        $this->createServerProcess(
            'tcp',
            [...static::storageExtraArgs(), '--allow-anonymous-writes', '--sasl', '--log'],
        );
        $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');
        $this->dropTheEntries();

        self::assertSame(
            [ResultCode::UNAVAILABLE, ResultCode::OTHER, ResultCode::OTHER],
            [
                $this->resultCodeOf(fn() => $this->ldapClient()->bindSasl(
                    (new ScramOptions())->setUsername('user')->setPassword('12345'),
                    MechanismName::SCRAM_SHA256,
                )),
                $this->resultCodeOf(fn() => $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar')),
                $this->resultCodeOf(fn() => $this->ldapClient()->compare(
                    'cn=user,dc=foo,dc=bar',
                    'cn',
                    'user',
                )),
            ],
        );

        $output = $this->waitForServerOutput("operation='compare'");
        self::assertSame(
            [1, 1, 1, 3, 3, 0],
            [
                substr_count(
                    $output,
                    "mechanism='SCRAM-SHA-256'",
                ),
                substr_count(
                    $output,
                    "operation='search'",
                ),
                substr_count(
                    $output,
                    "operation='compare'",
                ),
                substr_count(
                    $output,
                    "event='ldap.operation.failed'",
                ),
                substr_count(
                    $output,
                    "reason='unexpected_error'",
                ),
                substr_count(
                    $output,
                    "event='ldap.bind.failure'",
                ),
            ],
        );
        self::assertStringContainsString(
            'no such table: entries',
            $output,
        );
    }

    /**
     * @param callable(): mixed $request
     */
    private function resultCodeOf(callable $request): int
    {
        try {
            $request();
        } catch (OperationException|BindException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }

    private function dropTheEntries(): void
    {
        $pdo = new PDO(
            'sqlite:' . TestWorker::path('backend_storage.sqlite'),
            options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
        );
        $pdo->exec('DROP TABLE entries');
    }
}
