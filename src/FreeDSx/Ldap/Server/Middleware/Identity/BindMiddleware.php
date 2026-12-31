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

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AnonBindRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authenticator;
use FreeDSx\Ldap\Protocol\Bind\VersionValidatorTrait;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\Token\AnonToken;

/**
 * Routes bind requests to the authenticator and stores the resulting token as the connection's identity.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class BindMiddleware implements MiddlewareInterface
{
    use VersionValidatorTrait;

    public function __construct(
        private ServerAuthorization $authorization,
        private SessionIdentity $identity,
        private Authenticator $authenticator,
        private CriticalControlValidator $criticalControls,
    ) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $request = $context->message->getRequest();

        if (!$this->authorization->isAuthenticationRequest($request)) {
            return $next->handle($context);
        }

        // RFC 4511 §4.2.1: a bind discards any prior authentication; a failed bind leaves the session anonymous.
        $this->identity->setToken(new AnonToken());
        // RFC 4511 §4.2: the version belongs to the message layer, so it is settled before anything the bind asks for.
        self::validateVersion($request);
        // Checked here because the authenticator writes the response itself.
        // RFC 4511 §4.1.11 refuses the operation before it is performed.
        $this->criticalControls->assertSupportedForBind($context->message->controls());

        if (!$this->authorization->isAuthenticationTypeSupported($request)) {
            throw $this->unsupportedBind($request);
        }
        $this->identity->setToken($this->authenticator->bind($context->message));

        return ResponseStream::resolved(OperationOutcomeResult::succeeded());
    }

    /**
     * The refusal for a bind whose method is not enabled, so an anonymous bind reaching it means anonymous access is off.
     */
    private function unsupportedBind(RequestInterface $request): OperationException
    {
        // RFC 4513 5.1.2 names unwillingToPerform for a bind carrying a name but no password.
        if ($this->authorization->isUnauthenticatedBind($request)) {
            return new OperationException(
                'Unauthenticated bind is not supported.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }

        // RFC 4511 A.2 defines inappropriateAuthentication as the refusal of an anonymous bind.
        if ($request instanceof AnonBindRequest) {
            return new OperationException(
                'Anonymous bind is not allowed.',
                ResultCode::INAPPROPRIATE_AUTHENTICATION,
            );
        }

        return new OperationException(
            'The requested authentication type is not supported.',
            ResultCode::AUTH_METHOD_UNSUPPORTED,
        );
    }
}
