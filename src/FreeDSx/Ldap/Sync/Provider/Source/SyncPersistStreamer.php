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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Server\Token\NoTokenRevocation;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use FreeDSx\Ldap\Sync\Provider\Result\SyncEnding;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultBatcher;
use Generator;

/**
 * Tails the change journal for a refreshAndPersist consumer, yielding changes until it cancels or disconnects.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SyncPersistStreamer
{
    public function __construct(
        private SyncChanges $changes,
        private SyncCheckpoints $checkpoints,
        private PollInterval $poll,
        private TokenRevocationInterface $revocation = new NoTokenRevocation(),
        private SyncResultBatcher $batcher = new SyncResultBatcher(),
    ) {}

    /**
     * The persist phase: yields each change as it lands, advancing the cookie, until cancel or disconnect.
     *
     * The writer polls the queue and offers any abandon/cancel into the shared token, which this loop reads.
     *
     * @return Generator<LdapMessageResponse>
     *
     * @throws OperationException when the identity the search runs as is revoked.
     */
    public function stream(
        int $startSeq,
        ChangeScope $scope,
        SearchRequest $request,
        TokenInterface $token,
        int $messageId,
        Cancellation $cancellation,
    ): Generator {
        $lastSeq = $startSeq;
        $contentKey = SyncCookie::contentKey($request);

        while (true) {
            if ($this->revocation->isRevoked($token)) {
                throw new OperationException(
                    'Insufficient access rights.',
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                );
            }
            $latestSeq = $this->checkpoints->latestSeq();

            // A trim past the consumer's position would silently drop changes: force a full re-sync instead.
            if ($latestSeq > $lastSeq && !$this->checkpoints->retainsSince($lastSeq)) {
                yield SyncEnding::refreshRequired($messageId);

                return;
            }

            if ($latestSeq > $lastSeq) {
                try {
                    yield from $this->batcher->batch(
                        $this->changes->since(
                            $lastSeq,
                            $latestSeq,
                            $scope,
                            $request,
                            $token,
                            refresh: false,
                        ),
                        $messageId,
                    );
                } catch (JournalLapsedException) {
                    yield SyncEnding::refreshRequired($messageId);

                    return;
                }
                $lastSeq = $latestSeq;
            }
            $cookie = $this->checkpoints->cookieAt(
                $lastSeq,
                $contentKey,
            );

            // Advances the client cookie, and doubles as a keepalive that surfaces a dead peer on the next poll.
            yield new LdapMessageResponse(
                $messageId,
                new SyncNewCookie($cookie),
            );

            $signal = $cancellation->signal();

            if ($signal !== null) {
                // Abandon carries no response (RFC 4511 §4.11); only a Cancel gets an acknowledged close.
                if ($cancellation->isCanceled()) {
                    yield from SyncEnding::canceled(
                        $messageId,
                        $signal->getMessageId(),
                        $cookie,
                    );
                }

                return;
            }

            $this->poll->wait();
        }
    }
}
