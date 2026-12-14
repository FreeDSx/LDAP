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
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NodeElevation;
use FreeDSx\Ldap\Server\Configuration\Directory\SharedConfigAdoption;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;

use function in_array;

/**
 * Answers unavailable on a replica that has not adopted the shared configuration, except to observe or administer it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SharedConfigGateMiddleware implements MiddlewareInterface
{
    /**
     * @param ?SharedConfigAdoption $adoption How the served options adopted the shared configuration, null when never.
     */
    public function __construct(
        private ?SharedConfigAdoption $adoption,
        private ManagerElevation $manager,
        private NodeElevation $nodes,
    ) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $request = $context->message->getRequest();

        if ($this->isServing() || $this->isExempt($request)) {
            return $next->handle($context);
        }

        throw new OperationException(
            'The replica has not adopted the shared configuration.',
            ResultCode::UNAVAILABLE,
        );
    }

    private function isServing(): bool
    {
        return $this->adoption?->isComplete() === true;
    }

    private function isExempt(RequestInterface $request): bool
    {
        return $request instanceof UnbindRequest
            || $request instanceof AbandonRequest
            || self::isExemptExtended($request)
            || self::readsGeneratedEntry($request)
            || $this->bindsConfigIdentity($request);
    }

    /**
     * StartTLS protects the manager's bind, and WhoAmI reports the identity it bound as.
     */
    private static function isExemptExtended(RequestInterface $request): bool
    {
        return $request instanceof ExtendedRequest
            && in_array(
                $request->getName(),
                [
                    ExtendedRequest::OID_START_TLS,
                    ExtendedRequest::OID_WHOAMI,
                ],
                true,
            );
    }

    /**
     * The rootDSE, the subschema entry and cn=monitor report on the server without serving the directory's entries.
     */
    private static function readsGeneratedEntry(RequestInterface $request): bool
    {
        return $request instanceof SearchRequest
            && $request->getScope() === SearchRequest::SCOPE_BASE_OBJECT
            && GeneratedEntry::at($request->getBaseDn()) !== null;
    }

    /**
     * The manager and nodes bind under this server's own system policies, which the shared configuration never sets.
     */
    private function bindsConfigIdentity(RequestInterface $request): bool
    {
        return $request instanceof SimpleBindRequest
            && $this->isConfigName($request->getUsername());
    }

    private function isConfigName(string $name): bool
    {
        return $this->manager->isManagerName($name)
            || $this->nodes->isNodeName($name);
    }
}
