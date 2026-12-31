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

namespace FreeDSx\Ldap\Server\Middleware\Identity;

use DateTimeImmutable;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Session\SessionStandingInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

use function in_array;

/**
 * Ends a session whose bound account was deleted or can no longer bind, and follows one whose entry was renamed.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SessionStandingMiddleware implements MiddlewareInterface
{
    /**
     * Seconds a search or compare may go unchecked, the staleness group membership already tolerates.
     */
    private const READ_RECHECK_SECONDS = 5;

    /**
     * @var list<OperationType>
     */
    private const READ_OPERATIONS = [
        OperationType::Search,
        OperationType::Compare,
    ];

    private ?string $checkedTokenId = null;

    private ?DateTimeImmutable $checkedAt = null;

    public function __construct(
        private readonly SessionIdentity $identity,
        private readonly SessionStandingInterface $standings,
        private readonly EventLogger $events,
        private readonly ClockInterface $clock,
    ) {}

    /**
     * @throws OperationException
     * @throws SessionEndedException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $request = $context->message->getRequest();

        if ($request instanceof BindRequest) {
            return $this->bound(
                $context,
                $next,
            );
        }
        $token = $this->identity->getToken();
        $isChecked = $this->isChecked(
            $token,
            $request,
        );

        if (!$isChecked) {
            return $next->handle($context);
        }
        $isRecentlyChecked = $this->isRecentlyChecked(
            $token,
            $request,
        );

        if (!$isRecentlyChecked) {
            $this->verify($token);
        }

        return $next->handle($context);
    }

    /**
     * Nodes have their own check, and an abandon or unbind has no response to refuse.
     *
     * @phpstan-assert-if-true BindToken $token
     */
    private function isChecked(
        TokenInterface $token,
        RequestInterface $request,
    ): bool {
        return $token instanceof BindToken
            && !$token instanceof NodeToken
            && !$request instanceof AbandonRequest
            && !$request instanceof UnbindRequest;
    }

    /**
     * A write or extended operation is always checked, as one could act on another entry now at the session's DN.
     */
    private function isRecentlyChecked(
        BindToken $token,
        RequestInterface $request,
    ): bool {
        $isRead = in_array(
            OperationType::classify($request),
            self::READ_OPERATIONS,
            true,
        );

        return $isRead
            && $this->checkedTokenId === $token->getId()
            && $this->checkedAt !== null
            && $this->clock->now() < $this->checkedAt->modify('+' . self::READ_RECHECK_SECONDS . ' seconds');
    }

    /**
     * @throws OperationException
     * @throws SessionEndedException
     */
    private function verify(BindToken $token): void
    {
        $standing = $this->standings->standingOf($token);

        if ($standing->endedBy !== null) {
            throw new SessionEndedException($standing->endedBy);
        }
        if ($standing->movedTo !== null) {
            $moved = $token->movedTo($standing->movedTo);
            $this->identity->setToken($moved);
            $this->events->record(
                ServerEvent::SessionIdentityMoved,
                [
                    EventContext::DN => $token->getResolvedDn()->toString(),
                    EventContext::TARGET => $moved->getResolvedDn()->toString(),
                ],
                $moved,
            );
        }
        $this->checkedTokenId = $token->getId();
        $this->checkedAt = $this->clock->now();
    }

    /**
     * A bind replaces the identity instead of acting as it, and the new one is pinned to its entry.
     *
     * @throws OperationException
     * @throws SessionEndedException
     */
    private function bound(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $stream = $next->handle($context);

        try {
            $this->standings->pin($this->identity->getToken());
        } catch (AnswerableExceptionInterface) {
            // The bind was already answered, and an identity no check could follow must not stay.
            throw new SessionEndedException(SessionEndedReason::Unverified);
        }

        return $stream;
    }
}
