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

namespace FreeDSx\Ldap\Container\Provider;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Protocol\Decoder\Control\AssertionControlDecoder;
use FreeDSx\Ldap\Protocol\Factory\ServerProtocolHandlerFactory;
use FreeDSx\Ldap\Protocol\Queue\Response\MetricsResponseInterceptor;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AssertionEvaluator;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Rollup\OperationRollupCoordinator;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\AccessControl\WithheldFilterRewriter;
use FreeDSx\Ldap\Server\AccessControl\WithheldSortKeyFilter;
use FreeDSx\Ldap\Server\AccessControl\WithheldValueModifyGuard;
use FreeDSx\Ldap\Server\Middleware\AliasDereferenceMiddleware;
use FreeDSx\Ldap\Server\Middleware\AssertionMiddleware;
use FreeDSx\Ldap\Server\Middleware\AttributeTypeCanonicalizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\WithheldAttributeMiddleware;
use FreeDSx\Ldap\Server\Middleware\CriticalControlMiddleware;
use FreeDSx\Ldap\Server\Middleware\CriticalControlValidator;
use FreeDSx\Ldap\Server\Middleware\MetricsMiddleware;
use FreeDSx\Ldap\Server\Middleware\OperationAuthorizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Middleware\ResourceLimitMiddleware;
use FreeDSx\Ldap\Server\Middleware\TargetDnSyntaxMiddleware;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\EntryBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\ReplicaBindStrategy;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitResolver;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRule;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRules;
use FreeDSx\Ldap\ServerOptions;

use function array_map;

/**
 * Registers the connection-independent collaborators the per-connection graph composes: stateless middleware,
 * response interceptors, the bind strategy, and search-limit resolution.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ConnectionGraphContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            PasswordPolicyBindStrategyInterface::class => $this->makeBindStrategy(...),
            SearchLimitResolver::class => $this->makeSearchLimitResolver(...),
            AssertionEvaluator::class => $this->makeAssertionEvaluator(...),
            MetricsResponseInterceptor::class => $this->makeMetricsResponseInterceptor(...),
            MetricsMiddleware::class => $this->makeMetricsMiddleware(...),
            CriticalControlValidator::class => $this->makeCriticalControlValidator(...),
            CriticalControlMiddleware::class => $this->makeCriticalControlMiddleware(...),
            OperationAuthorizationMiddleware::class => $this->makeOperationAuthorizationMiddleware(...),
            AttributeTypeCanonicalizationMiddleware::class => static fn(Container $container): AttributeTypeCanonicalizationMiddleware => new AttributeTypeCanonicalizationMiddleware(
                $container->get(AttributeTypeSpelling::class),
            ),
            AliasDereferenceMiddleware::class => $this->makeAliasDereferenceMiddleware(...),
            WithheldAttributeMiddleware::class => $this->makeWithheldAttributeMiddleware(...),
            AssertionMiddleware::class => $this->makeAssertionMiddleware(...),
            ResourceLimitMiddleware::class => $this->makeResourceLimitMiddleware(...),
            TargetDnSyntaxMiddleware::class => static fn(): TargetDnSyntaxMiddleware => new TargetDnSyntaxMiddleware(),
            ReadOnlyMiddleware::class => static fn(Container $container): ReadOnlyMiddleware => new ReadOnlyMiddleware(
                $container->get(ServerOptions::class)->getConsumerConfig()
                    ?? throw new RuntimeException('The read-only middleware requires a consumer config.'),
            ),
        ];
    }

    /**
     * The pre-bind strategy: replica-local worst-outcome state on a read-only replica, authoritative entry state otherwise.
     */
    private function makeBindStrategy(Container $container): PasswordPolicyBindStrategyInterface
    {
        $accountStates = $container->get(AccountStateEvaluator::class);
        $options = $container->get(ServerOptions::class);

        if ($options->isReadOnly()) {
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
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    private function makeSearchLimitResolver(Container $container): SearchLimitResolver
    {
        $options = $container->get(ServerOptions::class);
        $names = $container->get(AclRuleNames::class);
        $resolver = new SearchLimitResolver(
            new SearchLimitRules(array_map(
                static fn(SearchLimitRule $rule): SearchLimitRule => SearchLimitRule::for(
                    $names->subject($rule->subject),
                    $rule->limits,
                ),
                $options->getSearchLimitRules()->rules,
            )),
            $options->makeSearchLimits(),
        );
        $resolver->setBackend($container->get(ReadBackendInterface::class));

        return $resolver;
    }

    private function makeAssertionEvaluator(Container $container): AssertionEvaluator
    {
        return new AssertionEvaluator(
            $container->get(FilterEvaluatorInterface::class),
            $container->get(ReadBackendInterface::class),
            $container->get(AccessControlInterface::class),
            $container->get(LinkedLeafWitness::class),
            $container->get(AssertionControlDecoder::class),
        );
    }

    private function makeMetricsResponseInterceptor(Container $container): MetricsResponseInterceptor
    {
        return new MetricsResponseInterceptor($container->get(MetricsRecorderInterface::class));
    }

    private function makeMetricsMiddleware(Container $container): MetricsMiddleware
    {
        $options = $container->get(ServerOptions::class);

        return new MetricsMiddleware(
            $container->get(MetricsRecorderInterface::class),
            $options->isMonitorEnabled()
                ? $container->get(OperationRollupCoordinator::class)
                : null,
        );
    }

    private function makeCriticalControlMiddleware(Container $container): CriticalControlMiddleware
    {
        return new CriticalControlMiddleware(
            $container->get(ServerProtocolHandlerFactory::class),
            $container->get(CriticalControlValidator::class),
        );
    }

    private function makeCriticalControlValidator(Container $container): CriticalControlValidator
    {
        return new CriticalControlValidator();
    }

    private function makeOperationAuthorizationMiddleware(Container $container): OperationAuthorizationMiddleware
    {
        return new OperationAuthorizationMiddleware(
            $container->get(ServerProtocolHandlerFactory::class),
            $container->get(AccessControlInterface::class),
        );
    }

    private function makeAliasDereferenceMiddleware(Container $container): AliasDereferenceMiddleware
    {
        return new AliasDereferenceMiddleware(
            new AliasResolver($container->get(ReadEntryInterface::class)),
            $container->get(AccessControlInterface::class),
        );
    }

    private function makeWithheldAttributeMiddleware(Container $container): WithheldAttributeMiddleware
    {
        $policy = new WithheldAttributePolicy(
            $container->get(AccessControlInterface::class),
            $container->get(ServerOptions::class)->getSchema(),
        );

        return new WithheldAttributeMiddleware(
            new WithheldFilterRewriter($policy),
            new WithheldSortKeyFilter($policy),
            new WithheldValueModifyGuard($policy),
        );
    }

    private function makeAssertionMiddleware(Container $container): AssertionMiddleware
    {
        return new AssertionMiddleware(
            $container->get(AssertionEvaluator::class),
            $container->get(ServerProtocolHandlerFactory::class),
        );
    }

    private function makeResourceLimitMiddleware(Container $container): ResourceLimitMiddleware
    {
        return new ResourceLimitMiddleware($container->get(SearchLimitResolver::class));
    }
}
