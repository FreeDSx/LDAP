<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\Replication\ProviderConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * Serving as a content synchronization provider, and what the sync identity cn=user may see.
 */
final class SyncOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public const SYNC_IDENTITY = 'cn=user,dc=foo,dc=bar';

    public const SYNC_PASSWORD = '12345';

    public const PROVIDER_ID = 'provider';

    /**
     * Tests assert on replicated state, so they should not wait a production poll for it.
     */
    private const SYNC_POLL_INTERVAL = 0.05;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'allow-sync',
                null,
                InputOption::VALUE_NONE,
                'Grant cn=user the (privileged) content-sync control over dc=foo,dc=bar, dc=other,dc=test and the '
                . 'root, and registered read-only nodes over dc=foo,dc=bar',
            )
            ->addOption(
                'no-provider',
                null,
                InputOption::VALUE_NONE,
                'Serve without acting as a content synchronization provider',
            )
            ->addOption(
                'hide-from-sync',
                null,
                InputOption::VALUE_REQUIRED,
                'A subtree cn=user, the sync identity, may not search or compare',
            );
    }

    public static function provider(): ReplicationConfig
    {
        return ReplicationConfig::forProvider(
            new NodeId(self::PROVIDER_ID),
            (new ProviderConfig())->setPollInterval(self::SYNC_POLL_INTERVAL),
        );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        if ($input->getOption('no-provider') !== true) {
            $options->setReplicationConfig(self::provider());
        }
        if ($input->getOption('allow-sync') === true) {
            $options->setAclRules($options->getAclRules()->appendControlRules(
                $this->syncControlRule(Target::subtree('dc=foo,dc=bar')),
                $this->syncControlRule(Target::subtree('dc=other,dc=test')),
                $this->syncControlRule(Target::dn('')),
                ControlRule::allow(
                    Subject::replicaNodes(),
                    Target::subtree('dc=foo,dc=bar'),
                    Control::OID_SYNC_REQUEST,
                ),
            ));
        }

        $hiddenFromSync = $this->getStringOption(
            $input,
            'hide-from-sync',
        );
        if ($hiddenFromSync !== '') {
            $options->setAclRules($options->getAclRules()->prependOperationRules(OperationRule::deny(
                Subject::dn(self::SYNC_IDENTITY),
                Target::subtree($hiddenFromSync),
                OperationType::Search,
                OperationType::Compare,
            )));
        }
    }

    private function syncControlRule(TargetMatcherInterface $target): ControlRule
    {
        return ControlRule::allow(
            Subject::dn(self::SYNC_IDENTITY),
            $target,
            Control::OID_SYNC_REQUEST,
        );
    }
}
