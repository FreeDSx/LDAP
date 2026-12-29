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
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\InstalledAdministratorsSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatchers;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjectKind;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldFilterRewriter;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldValueModifyGuard;
use FreeDSx\Ldap\Server\Middleware\Request\AliasDereferenceMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\AssertionMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\AttributeTypeCanonicalizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Access\WithheldAttributeMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\Middleware\Outcome\MetricsMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Middleware\RequestState\ResourceLimitMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\TargetDnSyntaxMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\ValueSizeMiddleware;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyRequestReader;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetLookup;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitResolver;
use FreeDSx\Ldap\Server\SearchLimit\SubjectLimits;
use FreeDSx\Ldap\ServerOptions;

/**
 * Registers the connection-independent collaborators the per-connection graph composes: stateless middleware,
 * response interceptors, and search-limit resolution.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ConnectionGraphContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            SearchLimitResolver::class => $this->makeSearchLimitResolver(...),
            AssertionEvaluator::class => $this->makeAssertionEvaluator(...),
            MetricsResponseInterceptor::class => $this->makeMetricsResponseInterceptor(...),
            MetricsMiddleware::class => $this->makeMetricsMiddleware(...),
            CriticalControlValidator::class => $this->makeCriticalControlValidator(...),
            CriticalControlMiddleware::class => $this->makeCriticalControlMiddleware(...),
            AttributeTypeCanonicalizationMiddleware::class => static fn(Container $container): AttributeTypeCanonicalizationMiddleware => new AttributeTypeCanonicalizationMiddleware(
                $container->get(AttributeTypeSpelling::class),
            ),
            ValueSizeMiddleware::class => $this->makeValueSizeMiddleware(...),
            AliasDereferenceMiddleware::class => $this->makeAliasDereferenceMiddleware(...),
            WithheldAttributeMiddleware::class => $this->makeWithheldAttributeMiddleware(...),
            AssertionMiddleware::class => $this->makeAssertionMiddleware(...),
            ResourceLimitMiddleware::class => $this->makeResourceLimitMiddleware(...),
            TargetDnSyntaxMiddleware::class => static fn(): TargetDnSyntaxMiddleware => new TargetDnSyntaxMiddleware(),
            ReadOnlyMiddleware::class => $this->makeReadOnlyMiddleware(...),
        ];
    }

    private function makeValueSizeMiddleware(Container $container): ValueSizeMiddleware
    {
        return new ValueSizeMiddleware($container->get(ValueSizeLimits::class));
    }

    private function makeReadOnlyMiddleware(Container $container): ReadOnlyMiddleware
    {
        return new ReadOnlyMiddleware(
            $container->get(ServerOptions::class)->getConsumerConfig()
                ?? throw new RuntimeException('The read-only middleware requires a consumer config.'),
            $container->get(SeededEntries::class),
            $container->get(PasswordModifyRequestReader::class),
            $container->get(TargetLookup::class),
        );
    }

    private function makeSearchLimitResolver(Container $container): SearchLimitResolver
    {
        $settings = $container->get(ServedSettings::class)->searchLimits;
        $matchers = new SubjectMatchers();
        $rules = [];

        foreach ($settings->getRules() as $rule) {
            foreach ($rule->subjects as $subject) {
                $rules[] = new SubjectLimits(
                    $this->limitedSubject(
                        $container,
                        $matchers,
                        $subject,
                    ),
                    $rule->limits,
                );
            }
        }

        $resolver = new SearchLimitResolver(
            $rules,
            $settings->toSearchLimits(),
        );
        $resolver->setBackend($container->get(ReadBackendInterface::class));

        return $resolver;
    }

    private function limitedSubject(
        Container $container,
        SubjectMatchers $matchers,
        RuleSubject $subject,
    ): SubjectMatcherInterface {
        if ($subject->getKind() === RuleSubjectKind::Administrators) {
            // The access policy can change while the connection is open.
            return new InstalledAdministratorsSubjectMatcher($container->get(ReloadableAccessControl::class));
        }

        return $container->get(AclRuleNames::class)
            ->subject($matchers->for($subject));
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

        // Clients that share a process record straight into the store cn=monitor reads.
        return new MetricsMiddleware(
            $container->get(MetricsRecorderInterface::class),
            $options->isMonitorEnabled() && !$options->getRunnerConfig()->sharesProcess()
                ? $container->get(MetricsRollupCoordinator::class)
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

    private function makeAliasDereferenceMiddleware(Container $container): AliasDereferenceMiddleware
    {
        return new AliasDereferenceMiddleware(
            $container->get(AliasResolver::class),
            $container->get(AccessControlInterface::class),
        );
    }

    private function makeWithheldAttributeMiddleware(Container $container): WithheldAttributeMiddleware
    {
        $policy = $container->get(WithheldAttributePolicy::class);

        return new WithheldAttributeMiddleware(
            new WithheldFilterRewriter($policy),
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
