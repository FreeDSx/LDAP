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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use Closure;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\FreeDSx\Ldap\Protocol\ValuelessAttributesRequest;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\RequestBudgetClientTrait;

use function array_fill;
use function array_map;
use function fclose;
use function fwrite;
use function microtime;
use function range;
use function str_repeat;
use function substr;
use function usleep;

/**
 * Connections served by one process share its request budget.
 */
trait SharedRequestBudgetTestsTrait
{
    use RawClientQueueTrait;
    use RequestBudgetClientTrait;

    private const MANY_CLIENTS = 20;

    public function testARequestIsAnsweredBusyWhileOtherConnectionsHoldWhatTheProcessMayHold(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--max-held-request-size=200000',
                ...static::untranslatedStorageArgs(),
            ],
        );
        $stalled = $this->stalledClient(60_000);
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                2,
                self::searchHoldingManyElements(),
            ));
            $queue->sendMessage(new LdapMessageRequest(
                3,
                Operations::read('dc=foo,dc=bar'),
            ));
            self::assertSame(
                [
                    2 => ResultCode::BUSY,
                    3 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    2,
                    3,
                ),
            );

            fclose($stalled);

            self::assertSame(
                ResultCode::SUCCESS,
                $this->resultOnceTheBudgetIsReleased($queue),
            );
        } finally {
            $queue->close();
        }
    }

    public function testAnIdentityHoldingItsWholeShareIsAnsweredBusyWhileAnotherIdentityIsAnswered(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--max-held-request-size=1000000',
                '--max-request-size=60000',
                '--max-request-elements=1000',
                ...static::untranslatedStorageArgs(),
            ],
        );
        $stalled = array_map(
            fn(int $ignored) => $this->stalledClient(48_000),
            range(
                1,
                5,
            ),
        );
        $anonymous = $this->rawQueue();
        $bound = $this->boundRawQueue();

        try {
            $anonymous->sendMessage(new LdapMessageRequest(
                2,
                self::searchHoldingManyElements(),
            ));
            $bound->sendMessage(new LdapMessageRequest(
                2,
                self::searchHoldingManyElements(),
            ));

            self::assertSame(
                [
                    [2 => ResultCode::BUSY],
                    [2 => ResultCode::SUCCESS],
                ],
                [
                    $this->resultCodesFor(
                        $anonymous,
                        2,
                    ),
                    $this->resultCodesFor(
                        $bound,
                        2,
                    ),
                ],
            );
        } finally {
            $anonymous->close();
            $bound->close();
            foreach ($stalled as $client) {
                fclose($client);
            }
        }
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function noResponseProvider(): iterable
    {
        yield 'abandon' => [Operations::abandon(1)];
        yield 'unbind' => [new UnbindRequest()];
    }

    #[DataProvider('noResponseProvider')]
    public function testARefusedRequestWithNoResponseIsDroppedAndTheSessionContinues(RequestInterface $request): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--max-held-request-size=200000',
                ...static::untranslatedStorageArgs(),
            ],
        );
        $stalled = $this->stalledClient(65_000);
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                2,
                $request,
                ...array_map(
                    static fn(int $i): Control => new Control(
                        '1.3.6.1.4.1.99999.' . $i,
                        false,
                        'value',
                    ),
                    range(
                        1,
                        60,
                    ),
                ),
            ));
            $queue->sendMessage(new LdapMessageRequest(
                3,
                Operations::read('dc=foo,dc=bar'),
            ));

            self::assertSame(
                [3 => ResultCode::SUCCESS],
                $this->resultCodesFor(
                    $queue,
                    3,
                ),
            );
        } finally {
            $queue->close();
            fclose($stalled);
        }
    }

    public function testRequestsThatEndTheirSessionsAreNotHeldWhileTheClientsAreYetToClose(): void
    {
        self::assertSame(
            array_fill(
                0,
                self::MANY_CLIENTS,
                ResultCode::PROTOCOL_ERROR,
            ),
            $this->resultsOfManyClientsSending(
                new ValuelessAttributesRequest(operationTag: 4),
                self::disconnectionCode(...),
            ),
        );
    }

    public function testRequestsThatAreRefusedAreNotHeldWhileTheyAreAnswered(): void
    {
        self::assertSame(
            array_fill(
                0,
                self::MANY_CLIENTS,
                [1 => ResultCode::PROTOCOL_ERROR],
            ),
            $this->resultsOfManyClientsSending(
                new ValuelessAttributesRequest(operationTag: 8),
                fn(ClientQueue $queue): array => $this->resultCodesFor(
                    $queue,
                    1,
                ),
            ),
        );
    }

    public function testReadingARequestWaitsUntilOtherConnectionsReleaseWhatTheProcessMayHold(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--max-held-request-size=420000',
                '--request-read-timeout=3',
                ...static::untranslatedStorageArgs(),
            ],
        );
        $stalled = $this->stalledClient(120_000);
        $queue = $this->boundRawQueue();

        try {
            $startedAt = microtime(true);
            $queue->sendMessage(new LdapMessageRequest(
                2,
                Operations::search(Filters::equal(
                    'jpegPhoto',
                    str_repeat(
                        'x',
                        100_000,
                    ),
                ))->base('dc=foo,dc=bar'),
            ));
            $resultCodes = $this->resultCodesFor(
                $queue,
                2,
            );
            $waited = microtime(true) - $startedAt;
        } finally {
            $queue->close();
            fclose($stalled);
        }

        self::assertSame(
            [2 => ResultCode::SUCCESS],
            $resultCodes,
        );
        self::assertGreaterThan(
            1.0,
            $waited,
        );
    }

    public function testRequestsArrivingTogetherPastWhatTheProcessMayHoldAreEachAnswered(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--max-held-request-size=130000',
                '--request-read-timeout=5',
                ...static::untranslatedStorageArgs(),
            ],
        );
        $requests = self::encodedRequest(new LdapMessageRequest(
            1,
            Operations::bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            ),
        )) . self::encodedRequest(new LdapMessageRequest(
            2,
            Operations::search(Filters::equal(
                'cn',
                str_repeat(
                    'x',
                    30_000,
                ),
            ))->base('dc=foo,dc=bar'),
        ));
        $clients = [
            $this->openClient(),
            $this->openClient(),
            $this->openClient(),
        ];

        try {
            foreach ($clients as $client) {
                fwrite(
                    $client,
                    substr(
                        $requests,
                        0,
                        15_000,
                    ),
                );
            }
            // Gives the server time to start reading every search before any of them can finish.
            usleep(500_000);
            foreach ($clients as $client) {
                fwrite(
                    $client,
                    substr(
                        $requests,
                        15_000,
                    ),
                );
            }

            self::assertSame(
                [ResultCode::SUCCESS, ResultCode::SUCCESS, ResultCode::SUCCESS],
                array_map(
                    fn($client): ?int => $this->resultCodeFor(
                        $client,
                        2,
                    ),
                    $clients,
                ),
            );
        } finally {
            foreach ($clients as $client) {
                fclose($client);
            }
        }
    }

    /**
     * The arguments that keep the server from translating filters, for a search to be held alike on every runner.
     *
     * @return list<string>
     */
    abstract protected static function untranslatedStorageArgs(): array;

    /**
     * Sends a request on each of many connections before reading what any of them was told.
     *
     * @template TResult
     * @param Closure(ClientQueue): TResult $readResult
     * @return list<TResult>
     */
    private function resultsOfManyClientsSending(
        RequestInterface $request,
        Closure $readResult,
    ): array {
        $this->createServerProcess(
            'tcp',
            ['--memory-limit=128M'],
            phpArgs: ['-dzend.exception_ignore_args=0'],
        );
        $queues = [];

        try {
            for ($i = 0; $i < self::MANY_CLIENTS; $i++) {
                $queues[] = $this->rawQueue();
            }
            foreach ($queues as $queue) {
                $queue->sendMessage(new LdapMessageRequest(
                    1,
                    $request,
                ));
            }

            return array_map(
                $readResult,
                $queues,
            );
        } finally {
            foreach ($queues as $queue) {
                $queue->close();
            }
        }
    }

    /**
     * The result code of the notice that ends the session, or null when another message arrives instead.
     */
    private static function disconnectionCode(ClientQueue $queue): ?int
    {
        try {
            $queue->getMessage();
        } catch (UnsolicitedNotificationException $e) {
            return $e->getCode();
        }

        return null;
    }

    /**
     * Retries until the server notices the stalled connection closed and stops answering busy.
     */
    private function resultOnceTheBudgetIsReleased(ClientQueue $queue): ?int
    {
        $resultCode = null;
        for ($messageId = 4; $messageId < 24; $messageId++) {
            $queue->sendMessage(new LdapMessageRequest(
                $messageId,
                self::searchHoldingManyElements(),
            ));
            $resultCode = $this->resultCodesFor(
                $queue,
                $messageId,
            )[$messageId] ?? null;
            if ($resultCode !== ResultCode::BUSY) {
                return $resultCode;
            }
            usleep(100_000);
        }

        return $resultCode;
    }
}
