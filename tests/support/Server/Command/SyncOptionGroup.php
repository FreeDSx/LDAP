<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_map;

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

    private const DEFAULT_FORWARD_INTERVAL = 5.0;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'allow-sync',
                null,
                InputOption::VALUE_NONE,
                'Grant cn=user the (privileged) content-sync control over every entry',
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
            )
            ->addOption(
                'forward-interval',
                null,
                InputOption::VALUE_REQUIRED,
                'The seconds between ppolicy-state forwarding polls, which a replica adopts',
                (string) self::DEFAULT_FORWARD_INTERVAL,
            );
    }

    /**
     * Makes the server a provider polling fast, which tests reach over plain TCP unless they ask for confidentiality.
     */
    public static function serveAsProvider(
        ServerOptions $options,
        bool $requireConfidentiality = false,
        float $forwardInterval = self::DEFAULT_FORWARD_INTERVAL,
    ): void {
        $options->setReplicationConfig(ReplicationConfig::forProvider(new NodeId(self::PROVIDER_ID)));
        $options->getInitialSettings()->setReplication(new ReplicationSettings(
            requireConfidentiality: $requireConfidentiality,
            pollInterval: self::SYNC_POLL_INTERVAL,
            forwardInterval: $forwardInterval,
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
                forwardInterval: (float) $this->getStringOption(
                    $input,
                    'forward-interval',
                ),
            );
        }
        TestServerOptions::addRules(
            $options,
            ...$this->syncGrants($input),
            ...$this->hiddenEntries($input),
            ...$this->attributeDenials($input),
        );
    }

    /**
     * @return list<AccessRule>
     */
    private function syncGrants(InputInterface $input): array
    {
        $rules = [];

        if ($input->getOption('allow-sync') === true) {
            // A rule cannot name the root a sync may start from.
            $rules[] = self::syncing(
                'syncing everything',
                RuleSubject::user(self::SYNC_IDENTITY),
                AccessTarget::everyEntry(),
            );
        }
        if ($input->getOption('allow-people-sync') === true) {
            $rules[] = self::syncing(
                'people syncing',
                RuleSubject::userSubtree('ou=people,dc=foo,dc=bar'),
                AccessTarget::subtree('dc=foo,dc=bar'),
            );
        }

        return $rules;
    }

    /**
     * @return list<AccessRule>
     */
    private function hiddenEntries(InputInterface $input): array
    {
        /** @var list<string> $hiddenFromSync */
        $hiddenFromSync = $input->getOption('hide-from-sync');
        $hiddenFromAnyone = $this->getStringOption(
            $input,
            'hide-from-anyone',
        );
        $rules = [];

        if ($hiddenFromSync !== []) {
            $rules[] = self::hiding('hidden from a sync')
                ->to(
                    RuleSubject::user(self::SYNC_IDENTITY),
                    RuleSubject::replicas(),
                )
                ->on(...array_map(
                    AccessTarget::subtree(...),
                    $hiddenFromSync,
                ));
        }
        if ($hiddenFromAnyone !== '') {
            $rules[] = self::hiding('hidden from anyone')
                ->to(RuleSubject::anyone())
                ->on(AccessTarget::subtree($hiddenFromAnyone));
        }

        return $rules;
    }

    /**
     * @return list<AccessRule>
     */
    private function attributeDenials(InputInterface $input): array
    {
        $unreadable = $this->getStringOption(
            $input,
            'unreadable-to-sync',
        );
        $deniedForward = $this->getStringOption(
            $input,
            'deny-replica-forward',
        );
        $rules = [];

        if ($unreadable !== '') {
            // Covering every entry would deny filtering on it as well.
            $rules[] = AccessRule::deny(
                'unreadable to a sync',
                10,
                [AccessRight::Read],
            )
                ->to(RuleSubject::user(self::SYNC_IDENTITY))
                ->on(
                    AccessTarget::subtree('dc=foo,dc=bar'),
                    AccessTarget::subtree('dc=other,dc=test'),
                )
                ->forAttributes($unreadable);
        }
        if ($deniedForward !== '') {
            $rules[] = AccessRule::deny(
                'no forwarded policy state',
                10,
                [AccessRight::Modify],
            )
                ->to(RuleSubject::replicas())
                ->on(AccessTarget::subtree($deniedForward))
                ->forAttributes(
                    PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                    PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                );
        }

        return $rules;
    }

    private static function syncing(
        string $name,
        RuleSubject $subject,
        AccessTarget $target,
    ): AccessRule {
        return AccessRule::allow(
            $name,
            10,
            [AccessRight::Control],
        )
            ->to($subject)
            ->on($target)
            ->forOids(Control::OID_SYNC_REQUEST);
    }

    private static function hiding(string $name): AccessRule
    {
        return AccessRule::deny(
            $name,
            10,
            [
                AccessRight::Search,
                AccessRight::Compare,
            ],
        );
    }
}
