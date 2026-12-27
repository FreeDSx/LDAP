<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;

/**
 * The controls and entries the access rules open or close for a test.
 */
final class AccessOptionGroup implements ServerOptionGroupInterface
{
    /**
     * The identity cn=user may not act as.
     */
    public const UNPROXIED_DN = 'cn=unproxied,ou=people,dc=foo,dc=bar';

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
                'Deny reads of the Root DSE vendorName attribute, to exercise per-attribute policy on it',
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
        $rules = $this->grantControls(
            $input,
            $options->getAclRules(),
        );
        $rules = $this->adjustEntryAccess(
            $input,
            $rules,
        );

        $options->setAclRules($this->withholdSlowly(
            $input,
            $rules,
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

    private function grantControls(
        InputInterface $input,
        AclRules $rules,
    ): AclRules {
        if ($input->getOption('allow-relax') === true) {
            $rules = $rules->append(ControlRule::allow(
                Subject::authenticated(),
                Target::any(),
                Control::OID_RELAX_RULES,
            ));
        }
        if ($input->getOption('allow-proxy') !== true) {
            return $rules;
        }

        return $rules
            ->append(ControlRule::deny(
                Subject::dn('cn=user,dc=foo,dc=bar'),
                Target::dn(self::UNPROXIED_DN),
                Control::OID_PROXY_AUTHORIZATION,
            ))
            ->append(ControlRule::allow(
                Subject::dn('cn=user,dc=foo,dc=bar'),
                Target::subtree('ou=people,dc=foo,dc=bar'),
                Control::OID_PROXY_AUTHORIZATION,
            ));
    }

    private function adjustEntryAccess(
        InputInterface $input,
        AclRules $rules,
    ): AclRules {
        if ($input->getOption('admin-only-subschema') === true) {
            $rules = $rules->with(RulePresets::subschemaAccess(Subject::administrators()));
        }
        if ($input->getOption('open-monitor') === true) {
            $rules = $rules->with(RulePresets::monitorAccess(Subject::authenticated()));
        }
        if ($input->getOption('hide-rootdse-vendor') !== true) {
            return $rules;
        }

        // Prepended rather than appended, since a deny only takes effect if it is matched first.
        return $rules->replaceAttributeRules(
            AttributeRule::deny(
                Subject::anyone(),
                Target::dn(''),
                'vendorName',
            )->forRead(),
            ...$rules->getAttributeRules(),
        );
    }
}
