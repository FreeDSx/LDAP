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

namespace FreeDSx\Ldap\Sync\Provider\Result;

use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use Generator;

/**
 * The responses a sync ends with when the journal lapses beneath it, the consumer cancels it, or it reaches a limit.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SyncEnding
{
    /**
     * The responses as they are, ended by e-syncRefreshRequired if the journal no longer covers what they read.
     *
     * @param Generator<LdapMessageResponse> $responses
     * @return Generator<LdapMessageResponse>
     */
    public static function endOnLapse(
        Generator $responses,
        int $messageId,
    ): Generator {
        try {
            yield from $responses;
        } catch (JournalLapsedException) {
            yield self::refreshRequired($messageId);
        }
    }

    /**
     * The done message leaving out the cookie, which asks for the full refresh a pruned window needs (RFC 4533 §2.5).
     */
    public static function refreshRequired(int $messageId): LdapMessageResponse
    {
        return new LdapMessageResponse(
            $messageId,
            new SearchResultDone(ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED),
            new SyncDoneControl(
                null,
                true,
            ),
        );
    }

    /**
     * The refresh ended at the consumer's size limit, with no cookie for the entries it did not send (RFC 4533 §3.7).
     */
    public static function sizeLimited(int $messageId): LdapMessageResponse
    {
        return new LdapMessageResponse(
            $messageId,
            new SearchResultDone(ResultCode::SIZE_LIMIT_EXCEEDED),
        );
    }

    /**
     * The sync closed as canceled, at its cookie or with none partway through a refresh, then the cancel answered.
     *
     * @return Generator<LdapMessageResponse>
     */
    public static function canceled(
        int $messageId,
        int $cancelMessageId,
        ?string $cookie,
        bool $refreshDeletes,
    ): Generator {
        yield new LdapMessageResponse(
            $messageId,
            new SearchResultDone(ResultCode::CANCELED),
            new SyncDoneControl(
                $cookie,
                $refreshDeletes,
            ),
        );
        yield new LdapMessageResponse(
            $cancelMessageId,
            new ExtendedResponse(new LdapResult(ResultCode::SUCCESS)),
        );
    }
}
