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

namespace FreeDSx\Ldap\Container\Provider\Connection;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Protocol\Authenticator;
use FreeDSx\Ldap\Protocol\Bind\AnonymousBind;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\DisconnectSender;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\Queue\RequestArrival;
use FreeDSx\Ldap\Protocol\Queue\RequestLimits;
use FreeDSx\Ldap\Protocol\Queue\Response\OutOfSequenceResponder;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Protocol\Session\SessionEnding;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Protocol\Session\SessionTeardownInterface;
use FreeDSx\Ldap\Protocol\Session\SwitchableDispatcher;
use FreeDSx\Ldap\Protocol\SessionCloser;
use FreeDSx\Ldap\Protocol\SessionEndPolicy;
use FreeDSx\Ldap\Server\Config\ConnectionProtection;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\Middleware\Gate\ConfidentialityMiddleware;
use FreeDSx\Ldap\Server\Middleware\Identity\BindMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareChain;
use FreeDSx\Ldap\Server\Middleware\Request\RequestValidationMiddleware;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * Registers the connection services both servers share, except each one's queue, authenticator, pipeline and teardown.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ConnectionScaffoldingContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            SessionIdentity::class => static fn(): SessionIdentity => new SessionIdentity(),
            ServerAuthorization::class => $this->makeServerAuthorization(...),
            RequestLimits::class => $this->makeRequestLimits(...),
            IdentityShare::class => $this->makeIdentityShare(...),
            HeldRequests::class => $this->makeHeldRequests(...),
            HeldResponses::class => $this->makeHeldResponses(...),
            RequestArrival::class => $this->makeRequestArrival(...),
            EventLogger::class => $this->makeEventLogger(...),
            OperationAuditor::class => static fn(Container $container): OperationAuditor => new OperationAuditor(
                $container->get(EventLogger::class),
            ),
            DecodeFailureResponder::class => $this->makeDecodeFailureResponder(...),
            SessionEndPolicy::class => $this->makeSessionEndPolicy(...),
            AnonymousBind::class => $this->makeAnonymousBind(...),
            ResponseWriter::class => $this->makeResponseWriter(...),
            SignalPoller::class => $this->makeSignalPoller(...),
            RequestValidationMiddleware::class => static fn(): RequestValidationMiddleware => new RequestValidationMiddleware(),
            ConnectionProtection::class => $this->makeConnectionProtection(...),
            ConfidentialityMiddleware::class => $this->makeConfidentialityMiddleware(...),
            BindMiddleware::class => $this->makeBindMiddleware(...),
            RequestDispatcher::class => $this->makeRequestDispatcher(...),
            SessionEnding::class => static fn(): SessionEnding => new SessionEnding(),
            SessionCloser::class => $this->makeSessionCloser(...),
            ServerProtocolHandler::class => $this->makeServerProtocolHandler(...),
        ];
    }

    private function makeServerAuthorization(Container $container): ServerAuthorization
    {
        return new ServerAuthorization(
            $container->get(AuthSettings::class),
            $container->get(SessionIdentity::class),
            $container->get(OfferedSaslMechanisms::class),
        );
    }

    private function makeRequestLimits(Container $container): RequestLimits
    {
        $networkConfig = $container->get(ServerListenerOptionsInterface::class)->getNetworkConfig();

        return new RequestLimits(
            identity: $container->get(SessionIdentity::class),
            maxSize: $networkConfig->getMaxRequestSize(),
            maxAnonymousSize: $networkConfig->getMaxAnonymousRequestSize(),
            maxElements: $networkConfig->getMaxRequestElements(),
            readTimeout: $networkConfig->getRequestReadTimeout(),
            idleTimeout: $networkConfig->getIdleTimeout(),
        );
    }

    private function makeIdentityShare(Container $container): IdentityShare
    {
        $networkConfig = $container->get(ServerListenerOptionsInterface::class)->getNetworkConfig();

        return new IdentityShare(
            $container->get(SessionIdentity::class),
            IdentityShare::limitOf(
                $this->heldRequestLimit($container),
                $container->get(HeldRequestSize::class)->largestHeld(
                    $networkConfig->getMaxRequestSize(),
                    $networkConfig->getMaxRequestElements(),
                ),
            ),
        );
    }

    private function makeHeldRequests(Container $container): HeldRequests
    {
        return new HeldRequests(
            $container->get(RequestBudget::class),
            $this->heldRequestLimit($container),
            $container->get(IdentityShare::class),
            $container->get(HeldRequestSize::class),
        );
    }

    private function makeHeldResponses(Container $container): HeldResponses
    {
        return new HeldResponses(
            $container->get(RequestBudget::class),
            $this->heldRequestLimit($container),
            $container->get(IdentityShare::class),
            $container->get(HeldRequests::class),
        );
    }

    private function makeRequestArrival(Container $container): RequestArrival
    {
        return new RequestArrival(
            $container->get(RequestLimits::class),
            $container->get(HeldRequests::class),
            $container->get(MetricsFlushInterface::class),
        );
    }

    /**
     * The bytes the requests of this process may hold at once, or 0 for no limit.
     */
    private function heldRequestLimit(Container $container): int
    {
        return $container->get(ConnectionCapacity::class)->maxHeldRequestSize(
            $container->get(ServerListenerOptionsInterface::class)->getNetworkConfig(),
        );
    }

    private function makeEventLogger(Container $container): EventLogger
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        return new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
            $container->get(ConnectionContext::class)->toLogContext(),
        );
    }

    private function makeDecodeFailureResponder(Container $container): DecodeFailureResponder
    {
        return new DecodeFailureResponder(
            $container->get(ServerQueue::class),
            $container->get(SessionIdentity::class),
            $container->get(EventLogger::class),
        );
    }

    private function makeSessionEndPolicy(Container $container): SessionEndPolicy
    {
        $eventLogger = $container->get(EventLogger::class);

        return new SessionEndPolicy(
            new DisconnectSender(
                $container->get(ServerQueue::class),
                $eventLogger,
            ),
            $eventLogger,
        );
    }

    private function makeAnonymousBind(Container $container): AnonymousBind
    {
        return new AnonymousBind(
            $container->get(ServerQueue::class),
            $container->get(EventLogger::class),
        );
    }

    private function makeResponseWriter(Container $container): ResponseWriter
    {
        return new ResponseWriter(
            $container->get(ServerQueue::class),
            $container->get(SignalPoller::class),
        );
    }

    private function makeSignalPoller(Container $container): SignalPoller
    {
        return new SignalPoller(
            $container->get(DecodeFailureResponder::class),
            new OutOfSequenceResponder(
                $container->get(ServerQueue::class),
                $container->get(SessionIdentity::class),
                $container->get(EventLogger::class),
                $container->get(OperationAuditor::class),
                criticalControls: $container->get(CriticalControlValidator::class),
            ),
        );
    }

    private function makeConnectionProtection(Container $container): ConnectionProtection
    {
        return new ConnectionProtection(
            $container->get(ServerQueue::class),
            $container->get(ServerListenerOptionsInterface::class)->getNetworkConfig()->isUnixSocket(),
        );
    }

    private function makeConfidentialityMiddleware(Container $container): ConfidentialityMiddleware
    {
        return new ConfidentialityMiddleware(
            $container->get(AuthSettings::class),
            $container->get(ConnectionProtection::class),
        );
    }

    private function makeBindMiddleware(Container $container): BindMiddleware
    {
        return new BindMiddleware(
            $container->get(ServerAuthorization::class),
            $container->get(SessionIdentity::class),
            $container->get(Authenticator::class),
            $container->get(CriticalControlValidator::class),
        );
    }

    private function makeRequestDispatcher(Container $container): RequestDispatcher
    {
        return new RequestDispatcher(
            queue: $container->get(ServerQueue::class),
            requestPipeline: $container->get(MiddlewareChain::class),
            identity: $container->get(SessionIdentity::class),
            auditor: $container->get(OperationAuditor::class),
            connectionContext: $container->get(ConnectionContext::class),
        );
    }

    private function makeSessionCloser(Container $container): SessionCloser
    {
        return new SessionCloser(
            queue: $container->get(ServerQueue::class),
            sessionEndPolicy: $container->get(SessionEndPolicy::class),
            ending: $container->get(SessionEnding::class),
        );
    }

    private function makeServerProtocolHandler(Container $container): ServerProtocolHandler
    {
        return new ServerProtocolHandler(
            queue: $container->get(ServerQueue::class),
            dispatcher: new SwitchableDispatcher(
                $container->get(RequestDispatcher::class),
                $container->get(OpenedSession::class),
            ),
            closer: $container->get(SessionCloser::class),
            decodeFailures: $container->get(DecodeFailureResponder::class),
            teardown: $container->get(SessionTeardownInterface::class),
        );
    }
}
