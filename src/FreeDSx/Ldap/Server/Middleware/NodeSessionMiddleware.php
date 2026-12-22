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

namespace FreeDSx\Ldap\Server\Middleware;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;

use function in_array;

/**
 * Refuses a node whose registration has changed since it bound, and any write it sends but a password change.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeSessionMiddleware implements MiddlewareInterface
{
    /**
     * Without the password modify, which is refused where its target is authorized.
     *
     * @var list<OperationType>
     */
    private const WRITE_OPERATIONS = [
        OperationType::Add,
        OperationType::Modify,
        OperationType::Delete,
        OperationType::ModifyDn,
    ];

    public function __construct(
        private ServerAuthorization $authorization,
        private TokenRevocationInterface $revocation,
    ) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $token = $this->authorization->getToken();
        $request = $context->message->getRequest();

        // Neither has a response that a refusal could be delivered in.
        if (!$token instanceof NodeToken || $request instanceof AbandonRequest || $request instanceof UnbindRequest) {
            return $next->handle($context);
        }
        if ($this->revocation->isRevoked($token) || $this->isWrite($context)) {
            throw new OperationException(
                AccessControlInterface::ACCESS_DENIED,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            );
        }

        return $next->handle($context);
    }

    private function isWrite(ServerRequestContext $context): bool
    {
        return in_array(
            OperationType::classify($context->message->getRequest()),
            self::WRITE_OPERATIONS,
            true,
        );
    }
}
