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
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Token\NoTokenRevocation;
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
        private SyncBaseLocator $bases,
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
        JournalPosition $start,
        SyncQuery $query,
        Cancellation $cancellation,
    ): Generator {
        $position = $start;
        $messageId = $query->messageId;
        $contentKey = SyncCookie::contentKey($query->request);

        while (true) {
            if ($this->revocation->isRevoked($query->token)) {
                throw new OperationException(
                    AccessControlInterface::ACCESS_DENIED,
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                );
            }
            $head = $this->checkpoints->head();

            if (!$head->equals($position)) {
                // A trim past the consumer's position, or a restore that took its history away, needs a full re-sync.
                if (!$this->checkpoints->canResumeFrom($position)) {
                    yield SyncEnding::refreshRequired($messageId);

                    return;
                }

                // A base that now names another entry, or none, ends the sync before changes judged by its old scope.
                if (!$this->bases->isUnchanged($query->base)) {
                    yield SyncEnding::refreshRequired($messageId);

                    return;
                }

                try {
                    yield from $this->batcher->batch(
                        $this->changes->since(
                            $position->seq,
                            $head->seq,
                            $query,
                            refresh: false,
                        ),
                        $messageId,
                    );
                } catch (JournalLapsedException) {
                    yield SyncEnding::refreshRequired($messageId);

                    return;
                }
                $position = $head;
            }
            $cookie = $this->checkpoints->cookieAt(
                $position,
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
                        true,
                    );
                }

                return;
            }

            $this->poll->wait();
        }
    }
}
