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
use FreeDSx\Ldap\Exception\CancelRequestException;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\SyncRepl;
use RuntimeException;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\DeletesInIdSetScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\EmptyCookieScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\PersistStateCookiesScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\RefreshRequiredScenario;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * The cookie a sync client saves, against a provider scripted to send what other directory servers send.
 */
final class SyncReplCookieTest extends ServerTestCase
{
    /**
     * @var list<string>
     */
    private array $events = [];

    private ?string $savedCookie = null;

    public function setUp(): void
    {
        $this->setServerMode('ldap-sync-provider');

        parent::setUp();
    }

    public function test_an_id_set_cookie_is_saved_only_once_its_handler_succeeds(): void
    {
        $this->startProvider(DeletesInIdSetScenario::class);
        $this->savedCookie = DeletesInIdSetScenario::SAVED_COOKIE;

        try {
            $this->listenFromSavedCookie(function (): void {
                $this->events[] = 'id-set';

                throw new RuntimeException('The deletes could not be applied.');
            });
        } catch (RuntimeException) {
        }
        $this->listenFromSavedCookie(function (SyncIdSetResult $result): void {
            $this->events[] = 'id-set:' . implode(
                ',',
                $result->getDecodedEntryUuids(),
            );
        });

        self::assertSame(
            [
                'id-set',
                'id-set:' . DeletesInIdSetScenario::DELETED_UUID,
                'cookie:' . DeletesInIdSetScenario::NEXT_COOKIE,
            ],
            $this->events,
        );
    }

    public function test_a_listen_saves_the_cookie_of_each_handled_change_and_none_past_a_cancel(): void
    {
        $this->startProvider(PersistStateCookiesScenario::class);

        $this->syncRepl()
            ->useCookieHandler($this->recordCookie(...))
            ->useRefreshDoneHandler(function (): void {
                $this->events[] = 'refresh-done';
            })
            ->listen(function (SyncEntryResult $result): void {
                $name = $result->getEntry()->getDn()->getRdn()->getValue();
                $this->events[] = 'entry:' . $name;
                if ($name === 'carol') {
                    throw new CancelRequestException();
                }
            });

        self::assertSame(
            [
                'entry:alice',
                'refresh-done',
                'cookie:' . PersistStateCookiesScenario::REFRESHED_COOKIE,
                'entry:alice',
                'cookie:' . PersistStateCookiesScenario::MODIFIED_COOKIE,
                'entry:carol',
            ],
            $this->events,
        );
    }

    public function test_a_poll_ending_with_an_empty_cookie_keeps_the_saved_cookie(): void
    {
        $this->startProvider(EmptyCookieScenario::class);

        $this->syncRepl()
            ->useCookie('saved')
            ->useCookieHandler($this->recordCookie(...))
            ->poll();

        self::assertSame(
            [],
            $this->events,
        );
    }

    public function test_a_refresh_required_with_an_empty_cookie_is_sent_again_without_a_cookie(): void
    {
        $this->startProvider(RefreshRequiredScenario::class);

        $this->syncRepl()
            ->useCookie(RefreshRequiredScenario::STALE_COOKIE)
            ->useCookieHandler($this->recordCookie(...))
            ->useRefreshRequiredHandler(function (?string $cookie): void {
                $this->events[] = 'refresh-required:' . var_export(
                    $cookie,
                    true,
                );
            })
            ->poll();

        self::assertSame(
            [
                'refresh-required:NULL',
                'cookie:' . RefreshRequiredScenario::REFRESHED_COOKIE,
            ],
            $this->events,
        );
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

    private function listenFromSavedCookie(callable $idSetHandler): void
    {
        $this->syncRepl()
            ->useCookie($this->savedCookie)
            ->useCookieHandler($this->recordCookie(...))
            ->useIdSetHandler($idSetHandler(...))
            ->listen();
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

    private function recordCookie(string $cookie): void
    {
        $this->savedCookie = $cookie;
        $this->events[] = 'cookie:' . $cookie;
    }
}
