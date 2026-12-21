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
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Session\NoSessionStanding;
use FreeDSx\Ldap\Server\Session\SessionStandingInterface;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Result\SyncEnding;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultBatcher;
use Generator;

use function count;

/**
 * Tails the change journal for a refreshAndPersist consumer, yielding changes until it cancels or disconnects.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SyncPersistStreamer
{
    /**
     * Entries re-sent at most for a change in who is in the groups, past which a full refresh is cheaper.
     */
    private const RESENT_LIMIT = 1000;

    public function __construct(
        private SyncChanges $changes,
        private SyncCheckpoints $checkpoints,
        private PollInterval $poll,
        private SyncBaseLocator $bases,
        private SessionStandingInterface $standings = new NoSessionStanding(),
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
     * @throws SessionEndedException when the account the search runs as can no longer be used.
     */
    public function stream(
        JournalPosition $start,
        SyncQuery $query,
    ): Generator {
        $position = $start;
        $messageId = $query->messageId;

        while (true) {
            // Read first, as a change at or before it must not reach a revoked identity.
            $head = $this->checkpoints->head();

            $standing = $query->isProxied
                ? $this->standings->proxiedStandingOf($query->audience->token)
                : $this->standings->standingOf($query->audience->token);

            if ($standing->isRevoked) {
                throw new OperationException(
                    AccessControlInterface::ACCESS_DENIED,
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                );
            }
            if ($standing->endedBy !== null) {
                throw new SessionEndedException($standing->endedBy);
            }
            // Its audience was decided for the old DN, which only a new search decides afresh.
            if ($standing->movedTo !== null) {
                yield SyncEnding::refreshRequired($messageId);

                return;
            }
            $credentials = $query->audience->credentials;

            // A reload journals nothing, and the administrators it names may hold credentials the node already has.
            if ($credentials->isAccessReloaded()) {
                yield SyncEnding::refreshRequired($messageId);

                return;
            }

            if (!$head->equals($position)) {
                // A policy edit is journaled, which leaves the changes past it to be judged by the policy now in force.
                if ($credentials->isPolicyReplaced()) {
                    yield SyncEnding::refreshRequired($messageId);

                    return;
                }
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
                    // Group membership changes no member's own entry, and is read before the groups resolve.
                    $resent = $credentials->changedMembers(
                        $position->seq,
                        $head->seq,
                        $query->cancellation,
                    );
                    $isRefreshRequired = $credentials->isAccessReloaded()
                        || $credentials->isResolutionChanged()
                        || count($resent) > self::RESENT_LIMIT;

                    if ($isRefreshRequired) {
                        yield SyncEnding::refreshRequired($messageId);

                        return;
                    }

                    yield from $this->batcher->batch(
                        $this->changes->persisted(
                            $position->seq,
                            $head->seq,
                            $query,
                            $resent,
                        ),
                        $messageId,
                    );
                } catch (JournalLapsedException) {
                    yield SyncEnding::refreshRequired($messageId);

                    return;
                } catch (OperationSignalledException $e) {
                    if (!$query->cancellation->holdsSignal()) {
                        throw $e;
                    }
                    // Only the cookie the consumer was last sent is safe to give back after a burst cut short.
                    yield from $this->signalEnding(
                        $query,
                        $this->checkpoints->cookieAt(
                            $position,
                            $query->contentKey,
                        ),
                    );

                    return;
                }
                $position = $head;
            }
            $cookie = $this->checkpoints->cookieAt(
                $position,
                $query->contentKey,
            );

            // Advances the client cookie, and doubles as a keepalive that surfaces a dead peer on the next poll.
            yield new LdapMessageResponse(
                $messageId,
                new SyncNewCookie($cookie),
            );

            if ($query->cancellation->signal() !== null) {
                yield from $this->signalEnding(
                    $query,
                    $cookie,
                );

                return;
            }

            $this->poll->wait();
        }
    }

    /**
     * Abandon carries no response (RFC 4511 §4.11); only a Cancel gets an acknowledged close.
     *
     * @return iterable<LdapMessageResponse>
     */
    private function signalEnding(
        SyncQuery $query,
        string $cookie,
    ): iterable {
        $cancellation = $query->cancellation;
        $signal = $cancellation->signal();

        if ($signal === null || !$cancellation->isCanceled()) {
            return [];
        }

        return SyncEnding::canceled(
            $query->messageId,
            $signal->getMessageId(),
            $cookie,
            true,
        );
    }
}
