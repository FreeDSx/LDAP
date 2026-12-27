<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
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

    public const PROVIDER_ID = 'provider';

    public const REPLICA_ID = 'replica';

    public const REPLICA_DN = 'cn=' . self::REPLICA_ID . ',' . ConfigDn::Nodes->value;

    public const REPLICA_PASSWORD = 'a-replica-secret-long-enough-for-a-node';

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
                'Grant cn=user the (privileged) content-sync control over dc=foo,dc=bar, dc=other,dc=test and the root',
            )
            ->addOption(
                'allow-people-sync',
                null,
                InputOption::VALUE_NONE,
                'Grant the identities under ou=people,dc=foo,dc=bar the content-sync control over dc=foo,dc=bar',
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
                InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY,
                'A subtree cn=user, the sync identity, and registered read-only nodes may not search or compare',
            )
            ->addOption(
                'hide-from-anyone',
                null,
                InputOption::VALUE_REQUIRED,
                'A subtree no user may search or compare, which leaves registered nodes to receive it',
            )
            ->addOption(
                'unreadable-to-sync',
                null,
                InputOption::VALUE_REQUIRED,
                'An attribute cn=user, the sync identity, may not read',
            )
            ->addOption(
                'deny-replica-forward',
                null,
                InputOption::VALUE_REQUIRED,
                'A subtree registered read-only nodes may not forward password policy state for',
            )
            ->addOption(
                'require-sync-confidentiality',
                null,
                InputOption::VALUE_NONE,
                'Refuse a sync, a forward or a node secret over a connection that is not TLS or a unix socket',
            );
    }

    /**
     * Makes the server a provider polling fast, which tests reach over plain TCP unless they ask for confidentiality.
     */
    public static function serveAsProvider(
        ServerOptions $options,
        bool $requireConfidentiality = false,
    ): void {
        $options->setReplicationConfig(ReplicationConfig::forProvider(new NodeId(self::PROVIDER_ID)));
        $options->getInitialSettings()->setReplication(new ReplicationSettings(
            requireConfidentiality: $requireConfidentiality,
            pollInterval: self::SYNC_POLL_INTERVAL,
        ));
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        if ($input->getOption('no-provider') !== true) {
            self::serveAsProvider(
                $options,
                requireConfidentiality: $input->getOption('require-sync-confidentiality') === true,
            );
        }
        if ($input->getOption('allow-sync') === true) {
            $options->setAclRules($options->getAclRules()->append(
                $this->syncControlRule(Target::subtree('dc=foo,dc=bar')),
                $this->syncControlRule(Target::subtree('dc=other,dc=test')),
                $this->syncControlRule(Target::dn('')),
            ));
        }
        if ($input->getOption('allow-people-sync') === true) {
            $options->setAclRules($options->getAclRules()->append(ControlRule::allow(
                Subject::dnSubtree('ou=people,dc=foo,dc=bar'),
                Target::subtree('dc=foo,dc=bar'),
                Control::OID_SYNC_REQUEST,
            )));
        }
        $this->denyReadToSync(
            $input,
            $options,
        );

        /** @var list<string> $allHiddenFromSync */
        $allHiddenFromSync = $input->getOption('hide-from-sync');
        foreach ($allHiddenFromSync as $hiddenFromSync) {
            $options->setAclRules($options->getAclRules()->prepend(
                $this->hiddenFrom(
                    Subject::dn(self::SYNC_IDENTITY),
                    $hiddenFromSync,
                ),
                $this->hiddenFrom(
                    Subject::replicaNodes(),
                    $hiddenFromSync,
                ),
            ));
        }

        $hiddenFromAnyone = $this->getStringOption(
            $input,
            'hide-from-anyone',
        );
        if ($hiddenFromAnyone !== '') {
            $options->setAclRules($options->getAclRules()->prepend($this->hiddenFrom(
                Subject::anyone(),
                $hiddenFromAnyone,
            )));
        }

        $deniedForward = $this->getStringOption(
            $input,
            'deny-replica-forward',
        );
        if ($deniedForward !== '') {
            $options->setAclRules($options->getAclRules()->prepend(AttributeRule::deny(
                Subject::replicaNodes(),
                Target::subtree($deniedForward),
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            )->forWrite()));
        }
    }

    private function denyReadToSync(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $unreadable = $this->getStringOption(
            $input,
            'unreadable-to-sync',
        );

        if ($unreadable === '') {
            return;
        }

        $options->setAclRules($options->getAclRules()->prepend(AttributeRule::deny(
            Subject::dn(self::SYNC_IDENTITY),
            Target::any(),
            $unreadable,
        )));
    }

    private function hiddenFrom(
        SubjectMatcherInterface $subject,
        string $subtree,
    ): OperationRule {
        return OperationRule::deny(
            $subject,
            Target::subtree($subtree),
            OperationType::Search,
            OperationType::Compare,
        );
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
