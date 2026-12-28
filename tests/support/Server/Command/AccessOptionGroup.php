<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * The controls and entries the access rules open or close for a test.
 */
final class AccessOptionGroup implements ServerOptionGroupInterface
{
    /**
     * The identity cn=user may not act as.
     */
    public const UNPROXIED_DN = 'cn=unproxied,ou=people,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const SUBSCHEMA_DN = 'cn=Subschema';

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'allow-relax',
                null,
                InputOption::VALUE_NONE,
                'Grant the Relax Rules control to authenticated identities',
            )
            ->addOption(
                'allow-proxy',
                null,
                InputOption::VALUE_NONE,
                'Grant cn=user the Proxied Authorization control for identities under ou=people, but one',
            )
            ->addOption(
                'open-monitor',
                null,
                InputOption::VALUE_NONE,
                'Loosen cn=monitor from the administrators-only default to any authenticated identity',
            )
            ->addOption(
                'hide-rootdse-vendor',
                null,
                InputOption::VALUE_NONE,
                'Deny reads of the vendorName attribute the Root DSE holds, to exercise per-attribute policy on it',
            )
            ->addOption(
                'admin-only-subschema',
                null,
                InputOption::VALUE_NONE,
                'Tighten cn=Subschema from the authenticated default to the administrators',
            )
            ->addOption(
                'slow-hidden-entries',
                null,
                InputOption::VALUE_REQUIRED,
                'Withhold the generated entries from searches, taking this many milliseconds over each one',
                '0',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        foreach (self::rulesByOption() as $option => $rules) {
            if ($input->getOption($option) !== true) {
                continue;
            }

            TestServerOptions::addRules(
                $options,
                ...$rules,
            );
        }

        $options->setAclRules($this->withholdSlowly(
            $input,
            $options->getAclRules(),
        ));
    }

    /**
     * Keeps a scan over the generated entries reading without sending anything, for as long as the delay makes it.
     */
    private function withholdSlowly(
        InputInterface $input,
        AclRules $rules,
    ): AclRules {
        $delay = $input->getOption('slow-hidden-entries');
        $milliseconds = is_numeric($delay)
            ? (int) $delay
            : 0;

        if ($milliseconds <= 0) {
            return $rules;
        }
        $slowly = static fn(
            mixed $token,
            mixed $dn,
        ): bool => self::isWithheldAfter(
            $dn,
            $milliseconds,
        );

        // Prepended rather than appended, since a deny only takes effect if it is matched first.
        return $rules->prepend(OperationRule::deny(
            Subject::callback($slowly),
            Target::any(),
            OperationType::Search,
        ));
    }

    private static function isWithheldAfter(
        mixed $dn,
        int $milliseconds,
    ): bool {
        $isGenerated = $dn instanceof Dn && str_starts_with(
            $dn->normalizedString(),
            'cn=entry-',
        );

        if (!$isGenerated) {
            return false;
        }
        usleep($milliseconds * 1000);

        return true;
    }

    /**
     * @return array<string, list<AccessRule>>
     */
    private static function rulesByOption(): array
    {
        return [
            'allow-relax' => [self::relaxedWrites()],
            'allow-proxy' => self::proxiedPeople(),
            'open-monitor' => [self::openMonitor()],
            'hide-rootdse-vendor' => [self::hiddenVendor()],
            'admin-only-subschema' => self::administratorsSubschema(),
        ];
    }

    private static function relaxedWrites(): AccessRule
    {
        return AccessRule::allow(
            'relaxed writes',
            10,
            [AccessRight::Control],
        )
            ->to(AccessSubject::authenticated())
            ->on(AccessTarget::everyEntry())
            ->forOids(Control::OID_RELAX_RULES);
    }

    /**
     * @return list<AccessRule>
     */
    private static function proxiedPeople(): array
    {
        return [
            AccessRule::deny(
                'no acting as the unproxied person',
                10,
                [AccessRight::Control],
            )
                ->to(AccessSubject::user(self::USER_DN))
                ->on(AccessTarget::entry(self::UNPROXIED_DN))
                ->forOids(Control::OID_PROXY_AUTHORIZATION),
            AccessRule::allow(
                'acting as people',
                20,
                [AccessRight::Control],
            )
                ->to(AccessSubject::user(self::USER_DN))
                ->on(AccessTarget::subtree('ou=people,dc=foo,dc=bar'))
                ->forOids(Control::OID_PROXY_AUTHORIZATION),
        ];
    }

    private static function openMonitor(): AccessRule
    {
        return AccessRule::allow(
            'monitor for everyone bound',
            10,
            [AccessRight::Search],
        )
            ->to(AccessSubject::authenticated())
            ->on(AccessTarget::entry('cn=monitor'));
    }

    private static function hiddenVendor(): AccessRule
    {
        // A rule cannot name the Root DSE.
        return AccessRule::deny(
            'hidden vendor name',
            10,
            [AccessRight::Read],
        )
            ->to(AccessSubject::anyone())
            ->on(AccessTarget::everyEntry())
            ->forAttributes('vendorName');
    }

    /**
     * @return list<AccessRule>
     */
    private static function administratorsSubschema(): array
    {
        return [
            AccessRule::allow(
                'subschema for administrators',
                10,
                [AccessRight::Search],
            )
                ->to(AccessSubject::administrators())
                ->on(AccessTarget::entry(self::SUBSCHEMA_DN)),
            AccessRule::deny(
                'subschema for no one else',
                20,
                [AccessRight::Search],
            )
                ->to(AccessSubject::anyone())
                ->on(AccessTarget::entry(self::SUBSCHEMA_DN)),
        ];
    }
}
