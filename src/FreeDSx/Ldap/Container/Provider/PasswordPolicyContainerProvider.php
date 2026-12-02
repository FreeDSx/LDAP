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
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\HashCostCeiling;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordHashService;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Backend\Write\AccountUnlockWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyTargetResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\PreBindEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\AllowUserChangeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\HistoryConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\MinAgeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\QualityConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\SafeModifyConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyComponentFactory;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\SerializingReplicaPasswordStateStore;
use FreeDSx\Ldap\Server\PasswordPolicy\UniquePolicyTimeFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Subentry\GoverningSubentryResolver;
use FreeDSx\Ldap\Server\Subentry\SubtreeSpecificationEvaluator;
use FreeDSx\Ldap\ServerOptions;

/**
 * Registers the password-policy bind, change and replica decisions and their write collaborators.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PasswordPolicyContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            PasswordChangeConstraintChain::class => $this->makePasswordChangeConstraints(...),
            PasswordChangeRecorder::class => $this->makePasswordChangeRecorder(...),
            FailureLockout::class => static fn(Container $container): FailureLockout => new FailureLockout(
                $container->get(ClockInterface::class),
            ),
            PreBindEvaluator::class => static fn(Container $container): PreBindEvaluator => new PreBindEvaluator(
                $container->get(ClockInterface::class),
                $container->get(FailureLockout::class),
            ),
            BindFailureRecorder::class => $this->makeBindFailureRecorder(...),
            BindSuccessRecorder::class => $this->makeBindSuccessRecorder(...),
            UniquePolicyTimeFactory::class => $this->makeUniquePolicyTimeFactory(...),
            ForwardedStateMerger::class => $this->makeForwardedStateMerger(...),
            ReplicaPasswordStateStoreInterface::class => $this->makeReplicaPasswordStateStore(...),
            PasswordModifyTargetResolver::class => $this->makePasswordModifyTargetResolver(...),
            PasswordHashService::class => $this->makePasswordHashService(...),
            PasswordPolicyResolver::class => $this->makePasswordPolicyResolver(...),
            PasswordPolicyComponentFactory::class => $this->makePasswordPolicyComponentFactory(...),
            AccountUnlockWriteHandler::class => $this->makeAccountUnlockWriteHandler(...),
        ];
    }

    private function makePasswordChangeConstraints(Container $container): PasswordChangeConstraintChain
    {
        $options = $container->get(ServerOptions::class);
        $clock = $container->get(ClockInterface::class);

        // The first check to refuse decides the error a client sees.
        return new PasswordChangeConstraintChain([
            new AllowUserChangeConstraint(),
            new SafeModifyConstraint(),
            new MinAgeConstraint($clock),
            new QualityConstraint($options->getPasswordConfig()->getQualityChecker()),
            new HistoryConstraint($container->get(PasswordHashService::class)),
        ]);
    }

    private function makePasswordChangeRecorder(Container $container): PasswordChangeRecorder
    {
        return new PasswordChangeRecorder($container->get(ClockInterface::class));
    }

    private function makeBindFailureRecorder(Container $container): BindFailureRecorder
    {
        return new BindFailureRecorder(
            $container->get(ClockInterface::class),
            $container->get(FailureLockout::class),
            $container->get(UniquePolicyTimeFactory::class),
        );
    }

    private function makeBindSuccessRecorder(Container $container): BindSuccessRecorder
    {
        return new BindSuccessRecorder(
            $container->get(ClockInterface::class),
            $container->get(UniquePolicyTimeFactory::class),
        );
    }

    private function makeUniquePolicyTimeFactory(Container $container): UniquePolicyTimeFactory
    {
        $clock = $container->get(ClockInterface::class);

        // A replica's entries carry other servers' stamps, so it stamps at its own clock rather than after theirs.
        return $container->get(ServerOptions::class)->isReadOnly()
            ? UniquePolicyTimeFactory::atClock($clock)
            : UniquePolicyTimeFactory::afterNewest($clock);
    }

    private function makeForwardedStateMerger(Container $container): ForwardedStateMerger
    {
        return new ForwardedStateMerger(
            $container->get(ClockInterface::class),
            $container->get(FailureLockout::class),
        );
    }

    /**
     * The replica-local password-policy state store, persisted alongside the entries on the storage connection.
     */
    private function makeReplicaPasswordStateStore(Container $container): ReplicaPasswordStateStoreInterface
    {
        $storageConfig = $container->get(ServerOptions::class)->getStorageConfig();

        if (!$storageConfig instanceof PdoConfig) {
            throw new RuntimeException(sprintf(
                'The replica password-policy state store requires PDO storage, but "%s" is configured.',
                $storageConfig::class,
            ));
        }

        return $container->get(SerializingReplicaPasswordStateStore::class);
    }

    private function makePasswordModifyTargetResolver(Container $container): PasswordModifyTargetResolver
    {
        return new PasswordModifyTargetResolver(
            $container->get(ReadBackendInterface::class),
            $container->get(BindNameResolverInterface::class),
        );
    }

    /**
     * The ceiling is built from the service's own hashing; it never refuses a hash the service made.
     */
    private function makePasswordHashService(Container $container): PasswordHashService
    {
        $options = $container->get(ServerOptions::class);
        $config = $options->getPasswordConfig();
        $hashing = $config->getHashing();

        return new PasswordHashService(
            $hashing,
            new HashCostCeiling(
                $config->getHashLimits(),
                $hashing,
            ),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    private function makePasswordPolicyResolver(Container $container): PasswordPolicyResolver
    {
        $options = $container->get(ServerOptions::class);
        $backend = $container->get(ReadBackendInterface::class);
        $defaultPolicyDn = $options->getPasswordConfig()->getDefaultPolicyDn();

        return new PasswordPolicyResolver(
            $backend,
            $defaultPolicyDn === null
                ? null
                : $container->get(AttributeTypeSpelling::class)->dn($defaultPolicyDn),
            $options->getPasswordConfig()->getPolicy(),
            new GoverningSubentryResolver(
                $backend,
                new SubtreeSpecificationEvaluator($container->get(FilterEvaluatorInterface::class)),
            ),
        );
    }

    private function makeAccountUnlockWriteHandler(Container $container): AccountUnlockWriteHandler
    {
        return new AccountUnlockWriteHandler(
            $container->get(WriteOperationDispatcher::class),
            $container->get(ServerOptions::class)->getSchema(),
            $container->get(ClockInterface::class),
        );
    }

    private function makePasswordPolicyComponentFactory(Container $container): PasswordPolicyComponentFactory
    {
        return new PasswordPolicyComponentFactory(
            backend: $container->get(ReadBackendInterface::class),
            writeDispatcher: $container->get(AccountUnlockWriteHandler::class),
            changeConstraints: $container->get(PasswordChangeConstraintChain::class),
            changeRecorder: $container->get(PasswordChangeRecorder::class),
            policyResolver: $container->get(PasswordPolicyResolver::class),
            hashService: $container->get(PasswordHashService::class),
        );
    }
}
