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

namespace FreeDSx\Ldap\Server\Middleware\Gate;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\AnonBindRequest;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;

/**
 * Answers unavailable to a bind or an assumed identity on a replica whose data sync has yet to complete a refresh.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DataSyncGateMiddleware implements MiddlewareInterface
{
    public function __construct(
        private DataSyncReadiness $readiness,
        private ManagerElevation $manager,
    ) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $isGated = $this->isGated($context->message);

        if (!$isGated || $this->readiness->isReady()) {
            return $next->handle($context);
        }

        throw new OperationException(
            'The replica has not completed a sync of its data.',
            ResultCode::UNAVAILABLE,
        );
    }

    /**
     * An unbind or abandon only ends work, whatever identity it carries.
     */
    private function isGated(LdapMessageRequest $message): bool
    {
        $request = $message->getRequest();

        if ($request instanceof UnbindRequest || $request instanceof AbandonRequest) {
            return false;
        }

        return $message->controls()->has(Control::OID_PROXY_AUTHORIZATION) || $this->authenticatesAccount($request);
    }

    /**
     * An anonymous bind checks no credential, and the manager binds under this server's own system policy.
     */
    private function authenticatesAccount(RequestInterface $request): bool
    {
        if (!$request instanceof BindRequest || $request instanceof AnonBindRequest) {
            return false;
        }
        if ($request instanceof SimpleBindRequest) {
            return !$this->manager->isManagerName($request->getUsername());
        }

        return true;
    }
}
