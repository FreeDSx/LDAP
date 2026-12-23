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

namespace Tests\Integration\FreeDSx\Ldap\Runner;

use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SharedRequestBudgetTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StraySignalTestsTrait;

use function extension_loaded;
use function fclose;
use function unlink;

/**
 * Runs the shared runner suite against the Swoole ServerRunner.
 */
final class ServerRunnerSwooleTest extends ServerRunnerTestCase
{
    use SharedRequestBudgetTestsTrait;
    use StraySignalTestsTrait;

    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    public function testConnectionsOpenedAcrossAReloadShareOneRequestBudget(): void
    {
        $this->requirePosix();
        $flagFile = $this->makeFlagFile();
        $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--reload-flag-file=' . $flagFile,
                '--max-held-request-size=550000',
            ],
        );
        $stalled = $this->stalledClient(60_000);
        $queue = null;

        try {
            $this->reloadServer();
            $queue = $this->boundRawQueue();
            $queue->sendMessage(new LdapMessageRequest(
                2,
                self::searchHoldingManyElements(),
            ));

            self::assertSame(
                [2 => ResultCode::BUSY],
                $this->resultCodesFor(
                    $queue,
                    2,
                ),
            );
        } finally {
            $queue?->close();
            fclose($stalled);
            @unlink($flagFile);
        }
    }

    public function testAReloadChangingTheBindNameAttributeIsRefusedWithInMemoryStorage(): void
    {
        $this->requirePosix();
        $flagFile = $this->makeFlagFile();
        $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--reload-flag-file=' . $flagFile,
                ...static::untranslatedStorageArgs(),
            ],
        );

        try {
            $before = $this->advertisedAltServer();
            file_put_contents(
                $flagFile,
                'bind-by-mail',
            );
            $this->sendServerSignal(SIGHUP);
            $this->waitForServerOutput('configuration reloaded...');

            self::assertSame(
                [null, null],
                [$before, $this->advertisedAltServer()],
            );
        } finally {
            @unlink($flagFile);
        }
    }

    public function testOneProcessRunsUnderAllOfTheServerMemoryLimit(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                '--log',
                '--server-memory-limit=120000000',
            ],
        );
        $this->authenticateUser();

        self::assertStringContainsString(
            "reason='memory_below_minimum' memory_limit=120000000",
            $output,
        );
    }

    protected static function runnerArgs(): array
    {
        return ['--runner=swoole'];
    }

    protected static function untranslatedStorageArgs(): array
    {
        return ['--storage=memory'];
    }

    protected static function isRunnerAvailable(): bool
    {
        return extension_loaded('swoole');
    }
}
