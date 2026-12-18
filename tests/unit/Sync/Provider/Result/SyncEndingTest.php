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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Result;

use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Sync\Provider\Result\SyncEnding;
use Generator;
use PHPUnit\Framework\TestCase;

final class SyncEndingTest extends TestCase
{
    public function test_responses_are_passed_through_and_a_lapse_ends_them_with_refresh_required(): void
    {
        $responses = (static function (): Generator {
            yield new LdapMessageResponse(
                5,
                new SyncNewCookie('cookie'),
            );

            throw new JournalLapsedException(0);
        })();

        $sent = iterator_to_array(
            SyncEnding::endOnLapse(
                $responses,
                5,
            ),
            false,
        );

        self::assertSame(
            [
                SyncNewCookie::class,
                ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
            ],
            [
                $sent[0]->getResponse()::class,
                $this->resultCodeOf($sent[1]),
            ],
        );
    }

    public function test_a_refresh_required_ending_carries_no_cookie(): void
    {
        $done = SyncEnding::refreshRequired(5);

        self::assertSame(
            [
                5,
                ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED,
                true,
                null,
            ],
            [
                $done->getMessageId(),
                $this->resultCodeOf($done),
                $done->controls()->getByClass(SyncDoneControl::class)?->getRefreshDeletes(),
                $done->controls()->getByClass(SyncDoneControl::class)?->getCookie(),
            ],
        );
    }

    public function test_a_size_limited_refresh_ends_without_a_sync_done_control(): void
    {
        $done = SyncEnding::sizeLimited(5);

        self::assertSame(
            [
                5,
                ResultCode::SIZE_LIMIT_EXCEEDED,
                0,
            ],
            [
                $done->getMessageId(),
                $this->resultCodeOf($done),
                $done->controls()->count(),
            ],
        );
    }

    public function test_a_canceled_sync_ends_at_its_cookie_and_answers_the_cancel(): void
    {
        $sent = iterator_to_array(
            SyncEnding::canceled(
                5,
                9,
                'cookie',
                true,
            ),
            false,
        );

        self::assertSame(
            [
                5,
                ResultCode::CANCELED,
                'cookie',
                true,
                9,
                ExtendedResponse::class,
            ],
            [
                $sent[0]->getMessageId(),
                $this->resultCodeOf($sent[0]),
                $sent[0]->controls()->getByClass(SyncDoneControl::class)?->getCookie(),
                $sent[0]->controls()->getByClass(SyncDoneControl::class)?->getRefreshDeletes(),
                $sent[1]->getMessageId(),
                $sent[1]->getResponse()::class,
            ],
        );
    }

    public function test_a_sync_canceled_partway_through_a_refresh_ends_without_a_cookie(): void
    {
        $sent = iterator_to_array(
            SyncEnding::canceled(
                5,
                9,
                null,
                false,
            ),
            false,
        );
        $done = $sent[0]->controls()->getByClass(SyncDoneControl::class);

        self::assertSame(
            [
                ResultCode::CANCELED,
                null,
                false,
            ],
            [
                $this->resultCodeOf($sent[0]),
                $done?->getCookie(),
                $done?->getRefreshDeletes(),
            ],
        );
    }

    private function resultCodeOf(LdapMessageResponse $message): ?int
    {
        $response = $message->getResponse();

        return $response instanceof SearchResultDone
            ? $response->getResultCode()
            : null;
    }
}
