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

namespace Tests\Integration\FreeDSx\Ldap;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Exception\CancelRequestException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Search\Result\EntryResult;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\FreeDSx\Ldap\Protocol\MalformedBindRequest;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;

final class LdapCancelServerTest extends ServerTestCase
{
    use RawClientQueueTrait;

    public function setUp(): void
    {
        parent::setUp();

        $this->createServerProcess(
            'tcp',
            ['--entries=5000'],
        );
        $this->authenticateUser();
    }

    public function testMidStreamCancelStopsSearchAndReturnsSuccess(): void
    {
        $entriesReceived = 0;

        $request = Operations::search(Filters::present('employeeNumber'))
            ->base('dc=foo,dc=bar')
            ->useEntryHandler(function (EntryResult $result) use (&$entriesReceived): void {
                $entriesReceived++;

                if ($entriesReceived >= 100) {
                    throw new CancelRequestException();
                }
            });

        $response = $this->ldapClient()->sendAndReceive($request);

        /** @var SearchResponse $searchResponse */
        $searchResponse = $response->getResponse();

        self::assertInstanceOf(
            SearchResponse::class,
            $searchResponse,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $searchResponse->getResultCode(),
        );
        self::assertLessThan(
            5000,
            $entriesReceived,
        );
    }

    public function testPostCompletionCancelReturnsNoSuchOperation(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OPERATION);

        $this->ldapClient()->sendAndReceive(Operations::cancel(999));
    }

    #[DataProvider('undecodableCancelValueProvider')]
    public function testACancelWhoseValueCannotBeDecodedIsAnsweredWithoutEndingTheSession(string $value): void
    {
        try {
            $this->ldapClient()->sendAndReceive(new ExtendedRequest(
                ExtendedRequest::OID_CANCEL,
                $value,
            ));
            $this->fail('A cancel value that cannot be decoded should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        }

        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function undecodableCancelValueProvider(): iterable
    {
        yield 'a value that is not BER' => ["\x01\x02\x03"];
        yield 'an empty value' => [''];
        yield 'a message ID wider than an integer' => ["\x30\x0b\x02\x09\x01" . str_repeat("\x00", 8)];
    }

    public function testACancelReadWithTheFinalMessageOfASearchIsAnswered(): void
    {
        $queue = $this->rawQueue(timeoutRead: 5);

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                Operations::bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                ),
            ));
            $queue->getMessage(1);

            // 49 entries and the done make 50 messages, so the only check for a signal follows the final one.
            $queue->sendMessage(
                new LdapMessageRequest(
                    2,
                    Operations::search(Filters::equal('objectClass', 'inetOrgPerson'))
                        ->base('dc=foo,dc=bar')
                        ->useSubtreeScope()
                        ->sizeLimit(49),
                ),
                new LdapMessageRequest(
                    3,
                    Operations::cancel(2),
                ),
            );

            self::assertSame(
                [3 => ResultCode::NO_SUCH_OPERATION],
                $this->resultCodesFor(
                    $queue,
                    3,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testACancelNamingItselfCannotBeCanceled(): void
    {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            Operations::bind('cn=user,dc=foo,dc=bar', '12345'),
        ));
        $queue->getMessage(1);
        $queue->sendMessage(new LdapMessageRequest(
            2,
            Operations::cancel(2),
        ));

        $response = $queue->getMessage(2)->getResponse();
        $queue->close();

        self::assertInstanceOf(
            ExtendedResponse::class,
            $response,
        );
        self::assertSame(
            ResultCode::CANNOT_CANCEL,
            $response->getResultCode(),
        );
    }

    public function testACancelBehindPipelinedRequestsStopsTheSearch(): void
    {
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(...[
                $this->searchOfEveryEntry(2),
                ...$this->whoAmIs(
                    3,
                    122,
                ),
                new LdapMessageRequest(
                    123,
                    Operations::cancel(2),
                ),
            ]);

            self::assertSame(
                [
                    2 => ResultCode::CANCELED,
                    3 => ResultCode::SUCCESS,
                    122 => ResultCode::SUCCESS,
                    123 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    2,
                    3,
                    122,
                    123,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testACancelBehindMoreRequestsThanTheServerReadsAheadStopsTheSearchAndTheExtraRequestsAreBusy(): void
    {
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(...[
                $this->searchOfEveryEntry(2),
                ...$this->whoAmIs(
                    3,
                    132,
                ),
                new LdapMessageRequest(
                    133,
                    Operations::cancel(2),
                ),
            ]);

            self::assertSame(
                [
                    2 => ResultCode::CANCELED,
                    130 => ResultCode::SUCCESS,
                    131 => ResultCode::BUSY,
                    132 => ResultCode::BUSY,
                    133 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    2,
                    130,
                    131,
                    132,
                    133,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testACancelSentDuringASearchWithACriticalControlItCannotTakeIsUnavailableAndLeavesTheSearchRunning(): void
    {
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(
                $this->searchOfEveryEntry(2),
                new LdapMessageRequest(
                    3,
                    Operations::cancel(2),
                    Controls::subtreeDelete(),
                ),
                new LdapMessageRequest(
                    4,
                    Operations::cancel(2),
                ),
            );

            self::assertSame(
                [
                    2 => ResultCode::CANCELED,
                    3 => ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                    4 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    2,
                    3,
                    4,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testACancelSentBeforeTheSearchItNamesBeganStopsItOnceItStarts(): void
    {
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(
                $this->searchOfEveryEntry(2),
                $this->searchOfEveryEntry(3),
                new LdapMessageRequest(
                    4,
                    Operations::cancel(3),
                ),
            );

            self::assertSame(
                [
                    3 => ResultCode::CANCELED,
                    4 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    3,
                    4,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    #[DataProvider('reusingCancelProvider')]
    public function testACancelReusingTheMessageIdOfTheSearchItNamesEndsTheSession(int $canceled): void
    {
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(...[
                ...array_map(
                    $this->searchOfEveryEntry(...),
                    range(
                        2,
                        $canceled,
                    ),
                ),
                new LdapMessageRequest(
                    $canceled,
                    Operations::cancel($canceled),
                ),
            ]);
            $this->resultCodesFor(
                $queue,
                $canceled,
            );
            self::fail('The session continued after the message ID was reused.');
        } catch (UnsolicitedNotificationException $e) {
            self::assertTrue($e->isNoticeOfDisconnection());
        } finally {
            $queue->close();
        }
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function reusingCancelProvider(): iterable
    {
        yield 'sent during the search' => [2];
        yield 'read ahead before the search began, behind another' => [3];
    }

    public function testABindRefusedForRoomDuringASearchLeavesTheRequestsAheadOfItUnderTheBoundIdentity(): void
    {
        $this->createServerHoldingLittle();
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(...[
                $this->searchOfEveryEntry(2),
                ...$this->comparesFillingTheIdentityShare(),
                new LdapMessageRequest(
                    90,
                    Operations::bind(
                        'cn=user,dc=foo,dc=bar',
                        '12345',
                    ),
                    ...$this->controlsTooManyForTheRoomLeft(),
                ),
            ]);

            self::assertSame(
                [
                    10 => ResultCode::COMPARE_FALSE,
                    90 => ResultCode::BUSY,
                ],
                $this->resultCodesFor(
                    $queue,
                    10,
                    90,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testAMalformedBindPastWhatTheServerReadsAheadLeavesTheRequestsAheadOfItUnderTheBoundIdentity(): void
    {
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(...[
                $this->searchOfEveryEntry(2),
                ...array_map(
                    static fn(int $messageId): LdapMessageRequest => new LdapMessageRequest(
                        $messageId,
                        Operations::compare(
                            'cn=user,dc=foo,dc=bar',
                            'cn',
                            'nomatch',
                        ),
                    ),
                    range(
                        3,
                        132,
                    ),
                ),
                new LdapMessageRequest(
                    133,
                    new MalformedBindRequest(),
                ),
            ]);

            self::assertSame(
                [
                    3 => ResultCode::COMPARE_FALSE,
                    133 => ResultCode::BUSY,
                ],
                $this->resultCodesFor(
                    $queue,
                    3,
                    133,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testACancelTooLargeForTheRoomLeftStillStopsTheSearch(): void
    {
        $this->createServerHoldingLittle();
        $queue = $this->boundRawQueue();

        try {
            $queue->sendMessage(...[
                $this->searchOfEveryEntry(2),
                ...$this->comparesFillingTheIdentityShare(),
                new LdapMessageRequest(
                    90,
                    Operations::cancel(2),
                    ...$this->controlsTooManyForTheRoomLeft(),
                ),
            ]);

            self::assertSame(
                [
                    2 => ResultCode::CANCELED,
                    90 => ResultCode::SUCCESS,
                ],
                $this->resultCodesFor(
                    $queue,
                    2,
                    90,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    private function createServerHoldingLittle(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--entries=5000',
                '--max-held-request-size=120000',
                '--max-request-size=16384',
                '--max-request-elements=200',
            ],
        );
    }

    /**
     * Compares that leave one identity too little room for a large request, without filling its share.
     *
     * @return list<LdapMessageRequest>
     */
    private function comparesFillingTheIdentityShare(): array
    {
        return array_map(
            static fn(int $messageId): LdapMessageRequest => new LdapMessageRequest(
                $messageId,
                Operations::compare(
                    'cn=user,dc=foo,dc=bar',
                    'description',
                    str_repeat(
                        'b',
                        3_500,
                    ),
                ),
            ),
            range(
                10,
                16,
            ),
        );
    }

    /**
     * Controls small enough to always arrive but holding more elements than the compares leave room for.
     *
     * @return list<Control>
     */
    private function controlsTooManyForTheRoomLeft(): array
    {
        return array_map(
            static fn(int $arc): Control => new Control(
                '1.3.6.1.4.1.99999.' . $arc,
                false,
                'v',
            ),
            range(
                1,
                30,
            ),
        );
    }

    private function searchOfEveryEntry(int $messageId): LdapMessageRequest
    {
        return new LdapMessageRequest(
            $messageId,
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
    }

    /**
     * @return list<LdapMessageRequest>
     */
    private function whoAmIs(
        int $firstMessageId,
        int $lastMessageId,
    ): array {
        return array_map(
            static fn(int $messageId): LdapMessageRequest => new LdapMessageRequest(
                $messageId,
                Operations::whoami(),
            ),
            range(
                $firstMessageId,
                $lastMessageId,
            ),
        );
    }
}
