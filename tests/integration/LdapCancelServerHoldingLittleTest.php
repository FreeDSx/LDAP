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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;

final class LdapCancelServerHoldingLittleTest extends ServerTestCase
{
    use RawClientQueueTrait;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-server',
            'tcp',
            [
                '--entries=5000',
                '--max-held-request-size=120000',
                '--max-request-size=16384',
                '--max-request-elements=200',
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function testABindRefusedForRoomDuringASearchLeavesTheRequestsAheadOfItUnderTheBoundIdentity(): void
    {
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

    public function testACancelTooLargeForTheRoomLeftStillStopsTheSearch(): void
    {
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
                19,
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
}
