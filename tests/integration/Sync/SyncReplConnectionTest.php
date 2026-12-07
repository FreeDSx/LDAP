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

namespace Tests\Integration\FreeDSx\Ldap\Sync;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Sync\SyncRepl;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\EmptyCookieScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\PersistStateCookiesScenario;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * How a sync client's connection ends when it is closed, against a provider scripted to keep it open.
 */
final class SyncReplConnectionTest extends ServerTestCase
{
    public function setUp(): void
    {
        $this->setServerMode('ldap-sync-provider');

        parent::setUp();
    }

    public function test_a_listen_disconnected_from_its_handler_ends_instead_of_reading_on(): void
    {
        $this->startProvider(PersistStateCookiesScenario::class);
        $syncRepl = $this->syncRepl();

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('The connection was closed while waiting for a response.');

        $syncRepl->listen(static function () use ($syncRepl): void {
            $syncRepl->disconnect();
        });
    }

    public function test_a_closed_sync_refuses_a_later_request_instead_of_reconnecting(): void
    {
        $this->startProvider(EmptyCookieScenario::class);
        $syncRepl = $this->syncRepl();
        $syncRepl->poll();
        $syncRepl->close();

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('The connection was closed for good and is not reopened.');

        $syncRepl->poll();
    }

    /**
     * @param class-string $scenario
     */
    private function startProvider(string $scenario): void
    {
        $this->createServerProcess(
            'tcp',
            ['--scenario=' . $scenario],
        );
    }

    private function syncRepl(): SyncRepl
    {
        return $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port())
                ->setServers(['127.0.0.1'])
                ->setBaseDn('dc=foo,dc=bar'),
        )->syncRepl();
    }
}
