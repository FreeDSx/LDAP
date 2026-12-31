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

use Closure;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Protocol\Authenticator;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdResolver;
use FreeDSx\Ldap\Protocol\Authorization\DispatchAuthorizer;
use FreeDSx\Ldap\Protocol\Authorization\ProxiedAuthorizationResolver;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Protocol\Authorization\ProxyTargetPolicy;
use FreeDSx\Ldap\Protocol\Bind\AnonymousBind;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\ExternalMechanismOptionsBuilder;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\MechanismOptionsBuilderFactory;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\MechanismOptionsBuilderInterface;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslAuthorizer;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslExchange;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramCredentialChooser;
use FreeDSx\Ldap\Protocol\Bind\SaslBind;
use FreeDSx\Ldap\Protocol\Bind\SimpleBind;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\Decoder\RequestMessageDecoder;
use FreeDSx\Ldap\Protocol\Factory\HandlerContext;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerFactoryMap;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerProvider;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Protocol\Factory\ServerProtocolHandlerFactory;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\ReadAheadBuffer;
use FreeDSx\Ldap\Protocol\Queue\RequestArrival;
use FreeDSx\Ldap\Protocol\Queue\Response\MetricsResponseInterceptor;
use FreeDSx\Ldap\Protocol\Queue\Response\PasswordPolicyResponseInterceptor;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseInterceptor;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Protocol\Session\SessionTeardownInterface;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\MatchedDnFilter;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\ConfigIdentityAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\CustomEntryAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\EntryAuthenticatorInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\AttributeCredentialMapper;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateEnrollment;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateMappingGuard;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateRefusals;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\GuardedCredentialMapper;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\SubjectDnCredentialMapper;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\CredentialGatedBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\HeldPasswordBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\MatchingEntrySearch;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeAdmission;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordPolicyAwareAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\SaslBindPolicyEnforcer;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionLeaseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionReleasingSleeper;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Write\AccountLockWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\PasswordPolicyWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Config\ConnectionProtection;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeTokenRevocation;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\Middleware\Request\AliasDereferenceMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\AssertionMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\AttributeTypeCanonicalizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Identity\AuthorizationResolutionMiddleware;
use FreeDSx\Ldap\Server\Middleware\Identity\BindMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\ConfidentialityMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\ConfigChangeReloadMiddleware;
use FreeDSx\Ldap\Server\Middleware\RequestState\CredentialPolicyRequestMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\Middleware\Gate\DataSyncGateMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\MetricsMiddleware;
use FreeDSx\Ldap\Server\Middleware\Identity\NodeSessionMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\OperationAuditMiddleware;
use FreeDSx\Ldap\Server\Middleware\Access\OperationAuthorizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Identity\SessionStandingMiddleware;
use FreeDSx\Ldap\Server\Middleware\RequestState\PasswordPolicyRequestMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\HandlerInvoker;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareChain;
use FreeDSx\Ldap\Server\Middleware\Gate\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\ReplicationConfidentialityMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\RequestValidationMiddleware;
use FreeDSx\Ldap\Server\Middleware\RequestState\ResourceLimitMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\ResponseWriterMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\SharedConfigGateMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\TargetDnSyntaxMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\ValueSizeMiddleware;
use FreeDSx\Ldap\Server\Middleware\Access\WithheldAttributeMiddleware;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\EntryBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\ReplicaBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\Paging\PagingSessions;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordResetGate;
use FreeDSx\Ldap\Server\Session\SessionStandingInterface;
use FreeDSx\Ldap\Server\Session\SessionStandingVerifier;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\SaslOptions;
use FreeDSx\Sasl\Sasl;
use FreeDSx\Socket\SocketInterface;

use function array_map;

/**
 * Registers the connection-scoped services that compose a directory server's protocol handler.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class DirectoryConnectionContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            OpenedSession::class => $this->makeOpenedSession(...),
            ServerQueue::class => $this->makeServerQueue(...),
            PagingSessions::class => static fn(): PagingSessions => new PagingSessions(),
            SessionTeardownInterface::class => static fn(Container $container): PagingSessions => $container->get(
                PagingSessions::class,
            ),
            PasswordPolicyContext::class => static fn(): PasswordPolicyContext => new PasswordPolicyContext(),
            PasswordPolicyBindStrategyInterface::class => $this->makeBindStrategy(...),
            AccountChangeReporter::class => static fn(Container $container): AccountChangeReporter => new AccountChangeReporter(
                $container->get(EventLogger::class),
            ),
            BindOutcomeReporter::class => $this->makeBindOutcomeReporter(...),
            PasswordPolicyBindGuard::class => $this->makePasswordPolicyBindGuard(...),
            PasswordPolicyChangeGuard::class => $this->makePasswordPolicyChangeGuard(...),
            AccountLockWriteHandler::class => $this->makeAccountLockWriteHandler(...),
            PasswordPolicyWriteHandler::class => $this->makePasswordPolicyWriteHandler(...),
            PasswordPolicyAwareAuthenticator::class => $this->makePasswordPolicyAwareAuthenticator(...),
            ManagerElevation::class => static fn(): ManagerElevation => new ManagerElevation(),
            CredentialPolicyGateInterface::class => $this->makeCredentialPolicyGateFor(...),
            CredentialPolicyGate::class => $this->makeCredentialPolicyGate(...),
            NoCredentialPolicyGate::class => static fn(): NoCredentialPolicyGate => new NoCredentialPolicyGate(),
            CredentialGatedBindNameResolver::class => $this->makeCredentialGatedBindNameResolver(...),
            HeldPasswordBindNameResolver::class => static fn(
                Container $container,
            ): HeldPasswordBindNameResolver => new HeldPasswordBindNameResolver(
                $container->get(CredentialGatedBindNameResolver::class),
            ),
            CredentialPolicyRequestMiddleware::class => $this->makeCredentialPolicyRequestMiddleware(...),
            PasswordAuthenticator::class => $this->makePasswordAuthenticator(...),
            EntryAuthenticatorInterface::class => $this->makeEntryAuthenticator(...),
            ReplicationConfidentiality::class => $this->makeReplicationConfidentiality(...),
            NodeAdmission::class => static fn(Container $container): NodeAdmission => new NodeAdmission(
                $container->get(ReplicationConfidentiality::class),
                $container->get(ServerOptions::class)->getReplicationConfig()->isConsumer(),
            ),
            NodeElevation::class => static fn(Container $container): NodeElevation => new NodeElevation(
                $container->get(NodeIdentities::class),
                $container->get(AttributeTypeSpelling::class),
                $container->get(NodeAdmission::class),
                $container->get(NodeBindMechanismRecorder::class),
                $container->get(EventLogger::class),
            ),
            ReplicationConfidentialityMiddleware::class => static fn(
                Container $container,
            ): ReplicationConfidentialityMiddleware => new ReplicationConfidentialityMiddleware(
                $container->get(ReplicationConfidentiality::class),
                $container->get(NodeElevation::class),
                $container->get(SessionIdentity::class),
            ),
            TokenRevocationInterface::class => $this->makeTokenRevocation(...),
            ConfigIdentityAuthenticator::class => $this->makeConfigIdentityAuthenticator(...),
            AuthzIdResolver::class => $this->makeAuthzIdResolver(...),
            ProxyTargetPolicy::class => static fn(Container $container): ProxyTargetPolicy => new ProxyTargetPolicy(
                $container->get(AccountStateEvaluator::class),
                $container->get(ManagerElevation::class),
            ),
            CertificateEnrollment::class => static fn(Container $container): CertificateEnrollment => new CertificateEnrollment(
                $container->get(AuthSettings::class),
                $container->get(CertificateRefusals::class),
            ),
            CertificateRefusals::class => static fn(Container $container): CertificateRefusals => new CertificateRefusals(
                $container->get(EventLogger::class),
            ),
            ExternalCredentialMapperInterface::class => $this->makeExternalCredentialMapper(...),
            SimpleBind::class => $this->makeSimpleBind(...),
            SaslBindPolicyEnforcer::class => $this->makeSaslBindPolicyEnforcer(...),
            MechanismOptionsBuilderFactory::class => $this->makeMechanismOptionsBuilderFactory(...),
            SaslExchange::class => $this->makeSaslExchange(...),
            SaslAuthorizer::class => static fn(Container $container): SaslAuthorizer => new SaslAuthorizer(
                $container->get(AuthzIdResolver::class),
                $container->get(NodeElevation::class),
                $container->get(ManagerElevation::class),
            ),
            SaslBind::class => $this->makeSaslBind(...),
            Authenticator::class => $this->makeAuthenticator(...),
            DispatchAuthorizer::class => $this->makeDispatchAuthorizer(...),
            HandlerContext::class => $this->makeHandlerContext(...),
            ProtocolHandlerProvider::class => $this->makeProtocolHandlerProvider(...),
            PasswordPolicyRequestMiddleware::class => static fn(Container $container): PasswordPolicyRequestMiddleware => new PasswordPolicyRequestMiddleware(
                $container->get(PasswordPolicyContext::class),
            ),
            AuthorizationResolutionMiddleware::class => $this->makeAuthorizationResolutionMiddleware(...),
            OperationAuthorizationMiddleware::class => $this->makeOperationAuthorizationMiddleware(...),
            OperationAuditMiddleware::class => static fn(Container $container): OperationAuditMiddleware => new OperationAuditMiddleware(
                $container->get(OperationAuditor::class),
            ),
            ConfigChangeReloadMiddleware::class => $this->makeConfigChangeReloadMiddleware(...),
            SharedConfigGateMiddleware::class => $this->makeSharedConfigGateMiddleware(...),
            DataSyncGateMiddleware::class => $this->makeDataSyncGateMiddleware(...),
            ResponseWriterMiddleware::class => $this->makeResponseWriterMiddleware(...),
            NodeSessionMiddleware::class => $this->makeNodeSessionMiddleware(...),
            SessionStandingInterface::class => $this->makeSessionStanding(...),
            SessionStandingMiddleware::class => $this->makeSessionStandingMiddleware(...),
            MiddlewareChain::class => $this->makeMiddlewareChain(...),
        ];
    }

    private function makeReplicationConfidentiality(Container $container): ReplicationConfidentiality
    {
        return new ReplicationConfidentiality(
            $container->get(ConnectionProtection::class),
            $container->get(ServerOptions::class)->getReplicationConfig()->isProvider()
                && $container->get(ServedSettings::class)->replication->isRequireConfidentiality(),
        );
    }

    /**
     * Whatever a session remembers between two requests belongs here, or a schema change makes it forget.
     */
    private function makeOpenedSession(Container $container): OpenedSession
    {
        return new OpenedSession([
            SocketInterface::class => $container->get(SocketInterface::class),
            ConnectionContext::class => $container->get(ConnectionContext::class),
            ServerQueue::class => $container->get(ServerQueue::class),
            HeldResponses::class => $container->get(HeldResponses::class),
            SessionIdentity::class => $container->get(SessionIdentity::class),
            PasswordPolicyContext::class => $container->get(PasswordPolicyContext::class),
            PagingSessions::class => $container->get(PagingSessions::class),
        ]);
    }

    private function makeServerQueue(Container $container): ServerQueue
    {
        $metricsRecorder = $container->get(MetricsRecorderInterface::class);

        return new ServerQueue(
            socket: $container->get(SocketInterface::class),
            messageDecoder: $container->get(RequestMessageDecoder::class),
            arrival: $container->get(RequestArrival::class),
            interceptors: $this->makeResponseInterceptors(
                $container,
                $metricsRecorder,
            ),
            metricsRecorder: $metricsRecorder,
            readAhead: new ReadAheadBuffer(),
            storageConnection: $container->get(ConnectionLeaseInterface::class),
        );
    }

    /**
     * @return ResponseInterceptor[] applied to every outgoing response, in order.
     */
    private function makeResponseInterceptors(
        Container $container,
        MetricsRecorderInterface $metricsRecorder,
    ): array {
        // Always composed: policy may come from a DIT entry that appears after the server starts.
        $interceptors = [new PasswordPolicyResponseInterceptor($container->get(PasswordPolicyContext::class))];

        if (!$metricsRecorder instanceof NullMetricsRecorder) {
            $interceptors[] = $container->get(MetricsResponseInterceptor::class);
        }

        return $interceptors;
    }

    /**
     * The pre-bind strategy: replica-local worst-outcome state on a read-only replica, authoritative entry state otherwise.
     */
    private function makeBindStrategy(Container $container): PasswordPolicyBindStrategyInterface
    {
        $accountStates = $container->get(AccountStateEvaluator::class);

        if ($container->get(ServerOptions::class)->isReadOnly()) {
            return new ReplicaBindStrategy(
                $accountStates,
                $container->get(ForwardedStateMerger::class),
                $container->get(ReplicaPasswordStateStoreInterface::class),
                $container->get(ReadBackendInterface::class),
                $container->get(ClockInterface::class),
            );
        }

        return new EntryBindStrategy(
            $accountStates,
            $container->get(WriteOperationDispatcher::class),
            $container->get(EventLogger::class),
        );
    }

    private function makeBindOutcomeReporter(Container $container): BindOutcomeReporter
    {
        return new BindOutcomeReporter(
            $container->get(PasswordPolicyContext::class),
            $container->get(EventLogger::class),
            $container->get(AccountChangeReporter::class),
            $container->get(ServedSettings::class)->passwords->isReportAccountLock(),
        );
    }

    private function makePasswordPolicyBindGuard(Container $container): PasswordPolicyBindGuard
    {
        return new PasswordPolicyBindGuard(
            $container->get(BindFailureRecorder::class),
            $container->get(BindSuccessRecorder::class),
            $container->get(PasswordPolicyBindStrategyInterface::class),
            $container->get(BindOutcomeReporter::class),
            $container->get(ConnectionReleasingSleeper::class),
            $container->get(AccountStateEvaluator::class),
        );
    }

    private function makePasswordPolicyChangeGuard(Container $container): PasswordPolicyChangeGuard
    {
        return new PasswordPolicyChangeGuard(
            $container->get(PasswordChangeConstraintChain::class),
            $container->get(PasswordChangeRecorder::class),
            $container->get(PasswordPolicyResolver::class),
            $container->get(PasswordPolicyContext::class),
            $container->get(EventLogger::class),
            $container->get(PasswordStorageService::class),
            $container->get(PasswordPolicyBindGuard::class),
        );
    }

    private function makeAccountLockWriteHandler(Container $container): AccountLockWriteHandler
    {
        return new AccountLockWriteHandler(
            $container->get(WriteOperationDispatcher::class),
            $container->get(Schema::class),
            $container->get(ClockInterface::class),
            $container->get(AccountChangeReporter::class),
        );
    }

    /**
     * The entry point for a connection's client writes, with the password policy enforced on them.
     */
    private function makePasswordPolicyWriteHandler(Container $container): PasswordPolicyWriteHandler
    {
        return new PasswordPolicyWriteHandler(
            $container->get(ReadBackendInterface::class),
            $container->get(AccountLockWriteHandler::class),
            $container->get(PasswordPolicyChangeGuard::class),
            $container->get(PasswordStorageService::class),
        );
    }

    /**
     * Built per connection, as each one decides its own requests and a replica refuses on every path it takes.
     */
    private function makeCredentialPolicyGateFor(Container $container): CredentialPolicyGateInterface
    {
        return $container->get(ServerOptions::class)->getConsumerConfig() === null
            ? $container->get(NoCredentialPolicyGate::class)
            : $container->get(CredentialPolicyGate::class);
    }

    private function makeCredentialPolicyGate(Container $container): CredentialPolicyGate
    {
        return new CredentialPolicyGate(
            $container->get(CredentialPolicyEvaluator::class),
            $container->get(NodeCredentialPolicies::class),
            $container->get(ServerOptions::class)->getReplicationConfig()->getId()
                ?? throw new RuntimeException('Only a node with an id has a credential policy of its own.'),
            $container->get(DataSyncReadiness::class),
            $container->get(ManagerElevation::class),
            $container->get(AttributeTypeSpelling::class),
            $container->get(EventLogger::class),
        );
    }

    private function makeCredentialGatedBindNameResolver(Container $container): CredentialGatedBindNameResolver
    {
        return new CredentialGatedBindNameResolver(
            $container->get(BindNameResolverInterface::class),
            $container->get(CredentialPolicyGateInterface::class),
        );
    }

    /**
     * The resolver a password is checked through, which on a replica finds no entry that holds no password.
     */
    private function bindNameResolverFor(Container $container): BindNameResolverInterface
    {
        $options = $container->get(ServerOptions::class);

        return $options->getConsumerConfig() !== null && $options->getPasswordAuthenticator() === null
            ? $container->get(HeldPasswordBindNameResolver::class)
            : $container->get(CredentialGatedBindNameResolver::class);
    }

    private function makeCredentialPolicyRequestMiddleware(Container $container): CredentialPolicyRequestMiddleware
    {
        return new CredentialPolicyRequestMiddleware($container->get(CredentialPolicyGateInterface::class));
    }

    /**
     * Reads userPassword from the entries the backend returns, the only authenticator the manager is checked by.
     */
    private function makePasswordAuthenticator(Container $container): PasswordAuthenticator
    {
        return new PasswordAuthenticator(
            $this->bindNameResolverFor($container),
            $container->get(ReadBackendInterface::class),
            $container->get(PasswordStorageService::class),
            $container->get(PasswordStorageSelector::class),
        );
    }

    private function makeEntryAuthenticator(Container $container): EntryAuthenticatorInterface
    {
        $custom = $container->get(ServerOptions::class)->getPasswordAuthenticator();

        return $custom === null
            ? $container->get(PasswordAuthenticator::class)
            : new CustomEntryAuthenticator($custom);
    }

    private function makePasswordPolicyAwareAuthenticator(Container $container): PasswordPolicyAwareAuthenticator
    {
        return $this->policyAware(
            $container,
            $container->get(EntryAuthenticatorInterface::class),
        );
    }

    /**
     * The authenticator a bind checks a password against, with the manager and nodes checked against their entries.
     */
    private function makeConfigIdentityAuthenticator(Container $container): ConfigIdentityAuthenticator
    {
        $hasCustom = $container->get(ServerOptions::class)->getPasswordAuthenticator() !== null;

        return new ConfigIdentityAuthenticator(
            $this->policyAware(
                $container,
                $container->get(PasswordAuthenticator::class),
            ),
            $hasCustom
                ? $container->get(PasswordPolicyAwareAuthenticator::class)
                : null,
            $container->get(ManagerElevation::class),
            $container->get(NodeElevation::class),
        );
    }

    private function policyAware(
        Container $container,
        EntryAuthenticatorInterface $authenticator,
    ): PasswordPolicyAwareAuthenticator {
        return new PasswordPolicyAwareAuthenticator(
            $authenticator,
            $this->bindNameResolverFor($container),
            $container->get(ReadBackendInterface::class),
            $container->get(PasswordPolicyResolver::class),
            $container->get(PasswordPolicyBindGuard::class),
            $container->get(CredentialPolicyGateInterface::class),
        );
    }

    private function makeTokenRevocation(Container $container): NodeTokenRevocation
    {
        return new NodeTokenRevocation(
            $container->get(NodeIdentities::class),
            $container->get(EventLogger::class),
        );
    }

    private function makeSessionStanding(Container $container): SessionStandingVerifier
    {
        return new SessionStandingVerifier(
            $container->get(ReadEntryInterface::class),
            $container->get(AccountStateEvaluator::class),
            $container->get(TokenRevocationInterface::class),
            $container->get(EventLogger::class),
            $container->get(ProxyGrant::class),
        );
    }

    private function makeSessionStandingMiddleware(Container $container): SessionStandingMiddleware
    {
        return new SessionStandingMiddleware(
            $container->get(SessionIdentity::class),
            $container->get(SessionStandingInterface::class),
            $container->get(EventLogger::class),
            $container->get(ClockInterface::class),
        );
    }

    private function makeNodeSessionMiddleware(Container $container): NodeSessionMiddleware
    {
        return new NodeSessionMiddleware(
            $container->get(SessionIdentity::class),
            $container->get(TokenRevocationInterface::class),
        );
    }

    private function makeAuthzIdResolver(Container $container): AuthzIdResolver
    {
        return new AuthzIdResolver(
            $container->get(ProxyGrant::class),
            $container->get(ReadBackendInterface::class),
            $container->get(BindNameResolverInterface::class),
            $container->get(AttributeTypeSpelling::class),
            $container->get(EventLogger::class),
            $container->get(CredentialPolicyGateInterface::class),
            $container->get(ProxyTargetPolicy::class),
        );
    }

    private function makeSimpleBind(Container $container): SimpleBind
    {
        return new SimpleBind(
            queue: $container->get(ServerQueue::class),
            authenticator: $container->get(ConfigIdentityAuthenticator::class),
            auditor: $container->get(OperationAuditor::class),
        );
    }

    private function makeSaslBindPolicyEnforcer(Container $container): SaslBindPolicyEnforcer
    {
        return new SaslBindPolicyEnforcer(
            $this->bindNameResolverFor($container),
            $container->get(ReadBackendInterface::class),
            $container->get(PasswordPolicyResolver::class),
            $container->get(PasswordPolicyBindGuard::class),
            $container->get(PasswordPolicyContext::class),
        );
    }

    private function makeMechanismOptionsBuilderFactory(Container $container): MechanismOptionsBuilderFactory
    {
        $authenticator = $container->get(ConfigIdentityAuthenticator::class);
        $passwordStorage = $container->get(PasswordStorageService::class);
        $scramChooser = $container->get(ScramCredentialChooser::class);

        if (!$container->get(OfferedSaslMechanisms::class)->has(SaslMechanism::External->value)) {
            return new MechanismOptionsBuilderFactory(
                $authenticator,
                $passwordStorage,
                $scramChooser,
            );
        }

        return new MechanismOptionsBuilderFactory(
            $authenticator,
            $passwordStorage,
            $scramChooser,
            $this->makeExternalOptionsBuilderFactory($container),
        );
    }

    /**
     * @return Closure(): MechanismOptionsBuilderInterface
     */
    private function makeExternalOptionsBuilderFactory(Container $container): Closure
    {
        $options = $container->get(ServerOptions::class);
        $queue = $container->get(ServerQueue::class);
        $mapper = new GuardedCredentialMapper(
            $container->get(ExternalCredentialMapperInterface::class),
            $container->get(CertificateRefusals::class),
        );
        $authzIdResolver = $container->get(AuthzIdResolver::class);
        $enrollment = $container->get(CertificateEnrollment::class);

        return static fn(): MechanismOptionsBuilderInterface => new ExternalMechanismOptionsBuilder(
            $queue,
            $options,
            $mapper,
            $authzIdResolver,
            $enrollment,
        );
    }

    /**
     * A mapper given in PHP wins over the stored mapping.
     */
    private function makeExternalCredentialMapper(Container $container): ExternalCredentialMapperInterface
    {
        $custom = $container->get(ServerOptions::class)->getExternalCredentialMapper();
        $mapping = $container->get(AuthSettings::class)->getCertificateMapping();

        return match (true) {
            $custom !== null => $custom,
            $mapping === null => new SubjectDnCredentialMapper(),
            default => new AttributeCredentialMapper(
                $mapping,
                $container->get(CertificateMappingGuard::class),
                new MatchingEntrySearch($container->get(ReadBackendInterface::class)),
                $container->get(AttributeTypeSpelling::class),
                $container->get(CertificateRefusals::class),
            ),
        };
    }

    private function makeSaslExchange(Container $container): SaslExchange
    {
        return new SaslExchange(
            $container->get(ServerQueue::class),
            $container->get(DecodeFailureResponder::class),
            new ResponseFactory(),
            $container->get(MechanismOptionsBuilderFactory::class),
            $container->get(CriticalControlValidator::class),
            $container->get(PasswordPolicyContext::class),
        );
    }

    private function makeSaslBind(Container $container): SaslBind
    {
        $mechanisms = $container->get(OfferedSaslMechanisms::class);

        return new SaslBind(
            queue: $container->get(ServerQueue::class),
            exchange: $container->get(SaslExchange::class),
            authorizer: $container->get(SaslAuthorizer::class),
            credentialPolicy: $container->get(CredentialPolicyGateInterface::class),
            sasl: new Sasl(new SaslOptions(supported: array_map(
                MechanismName::from(...),
                $mechanisms->names(),
            ))),
            mechanisms: $mechanisms,
            auditor: $container->get(OperationAuditor::class),
            policyEnforcer: $container->get(SaslBindPolicyEnforcer::class),
        );
    }

    private function makeAuthenticator(Container $container): Authenticator
    {
        $authenticators = [
            $container->get(SimpleBind::class),
            $container->get(AnonymousBind::class),
        ];

        if (!$container->get(OfferedSaslMechanisms::class)->isEmpty()) {
            $authenticators[] = $container->get(SaslBind::class);
        }

        return new Authenticator(
            $authenticators,
            $container->get(ServerQueue::class),
        );
    }

    private function makeDispatchAuthorizer(Container $container): DispatchAuthorizer
    {
        return new DispatchAuthorizer(
            $container->get(ServerAuthorization::class),
            $container->get(SessionIdentity::class),
            new PasswordResetGate(),
            new ProxiedAuthorizationResolver($container->get(AuthzIdResolver::class)),
        );
    }

    private function makeHandlerContext(Container $container): HandlerContext
    {
        return new HandlerContext(
            connection: $container->get(ServerQueue::class),
            eventLogger: $container->get(EventLogger::class),
            pagingSessions: $container->get(PagingSessions::class),
            heldResponses: $container->get(HeldResponses::class),
            writeHandler: $container->get(PasswordPolicyWriteHandler::class),
            accountChanges: $container->get(AccountChangeReporter::class),
            changeGuard: $container->get(PasswordPolicyChangeGuard::class),
            replicationConfidentiality: $container->get(ReplicationConfidentiality::class),
        );
    }

    private function makeProtocolHandlerProvider(Container $container): ProtocolHandlerProvider
    {
        return new ProtocolHandlerProvider(
            routeResolver: $container->get(ServerProtocolHandlerFactory::class),
            factories: $container->get(ProtocolHandlerFactoryMap::class),
            context: $container->get(HandlerContext::class),
        );
    }

    private function makeAuthorizationResolutionMiddleware(Container $container): AuthorizationResolutionMiddleware
    {
        return new AuthorizationResolutionMiddleware(
            $container->get(DispatchAuthorizer::class),
            $container->get(PasswordPolicyContext::class),
        );
    }

    private function makeOperationAuthorizationMiddleware(Container $container): OperationAuthorizationMiddleware
    {
        return new OperationAuthorizationMiddleware(
            $container->get(ServerProtocolHandlerFactory::class),
            $container->get(AccessControlInterface::class),
            $container->get(CriticalControlValidator::class),
            $container->get(EventLogger::class),
            $container->get(ServerOptions::class)->getReplicationConfig()->isProvider(),
        );
    }

    private function makeSharedConfigGateMiddleware(Container $container): SharedConfigGateMiddleware
    {
        return new SharedConfigGateMiddleware(
            $container->get(ServedSettings::class)->adoption,
            $container->get(ManagerElevation::class),
        );
    }

    private function makeDataSyncGateMiddleware(Container $container): DataSyncGateMiddleware
    {
        return new DataSyncGateMiddleware(
            $container->get(DataSyncReadiness::class),
            $container->get(ManagerElevation::class),
        );
    }

    private function makeConfigChangeReloadMiddleware(Container $container): ConfigChangeReloadMiddleware
    {
        return new ConfigChangeReloadMiddleware(
            $container->get(ConfigSections::class),
            $container->get(ReloadRequesterInterface::class),
        );
    }

    private function makeResponseWriterMiddleware(Container $container): ResponseWriterMiddleware
    {
        return new ResponseWriterMiddleware(
            $container->get(ResponseWriter::class),
            $container->get(MatchedDnFilter::class),
        );
    }

    private function makeMiddlewareChain(Container $container): MiddlewareChain
    {
        $isReplica = $container->get(ServerOptions::class)->getConsumerConfig() !== null;

        return new MiddlewareChain(
            [
                // Outermost: times and records every message, binds included, whatever the outcome.
                $container->get(MetricsMiddleware::class),
                $container->get(RequestValidationMiddleware::class),
                // Ahead of every step that prepares a value, some of which run before anything checks the identity.
                $container->get(ValueSizeMiddleware::class),
                // Settles each type's spelling and each asserted DN's form before any later step reads them.
                $container->get(AttributeTypeCanonicalizationMiddleware::class),
                // Refuses a credential sent without confidentiality before the bind reads it.
                $container->get(ConfidentialityMiddleware::class),
                $container->get(ReplicationConfidentialityMiddleware::class),
                // Replica only: ahead of the bind, which must not run under settings the topology did not choose.
                ...($isReplica
                    ? [$container->get(SharedConfigGateMiddleware::class)]
                    : []),
                // Replica only: ahead of the bind, which must not be decided against a tree still being filled.
                ...($isReplica
                    ? [
                        $container->get(DataSyncGateMiddleware::class),
                        $container->get(CredentialPolicyRequestMiddleware::class),
                    ]
                    : []),
                // Bind and password-change refusals answer outside this pipeline and are checked ahead of the bind.
                $container->get(PasswordPolicyRequestMiddleware::class),
                // Ahead of the bind it pins, and of every step that reads the identity.
                $container->get(SessionStandingMiddleware::class),
                $container->get(BindMiddleware::class),
                // Resolves the token that every middleware below this one relies on.
                $container->get(AuthorizationResolutionMiddleware::class),
                // Attaches the per-identity limits once the token is resolved.
                $container->get(ResourceLimitMiddleware::class),
                // Audits from above the writer, where a streamed result's count is final.
                $container->get(OperationAuditMiddleware::class),
                // Above the writer: a stored setting's change is answered and committed before the reload it asks for.
                $container->get(ConfigChangeReloadMiddleware::class),
                // The single sink: drains every operation response and renders any thrown failure.
                $container->get(ResponseWriterMiddleware::class),
                $container->get(NodeSessionMiddleware::class),
                // Ahead of the access check to give every identity the same answer for a DN the grammar rejects.
                $container->get(TargetDnSyntaxMiddleware::class),
                // Replica only: drains its referral through the writer and refuses a write before the access checks.
                ...($isReplica
                    ? [$container->get(ReadOnlyMiddleware::class)]
                    : []),
                $container->get(CriticalControlMiddleware::class),
                // Above the access check to authorize a base reached through an alias as the entry it resolves to.
                $container->get(AliasDereferenceMiddleware::class),
                $container->get(OperationAuthorizationMiddleware::class),
                // Below the access check to keep an assertion the identity cannot satisfy away from storage.
                $container->get(WithheldAttributeMiddleware::class),
                $container->get(AssertionMiddleware::class),
            ],
            new HandlerInvoker($container->get(ProtocolHandlerProvider::class)),
        );
    }
}
