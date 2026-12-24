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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Subject\SelfSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Subject\TokenDecidedSubjectInterface;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;
use FreeDSx\Ldap\Server\Token\BindToken;

/**
 * A replica whose administrators match any account under its sync base refuses every bind its policy judges.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AdministratorsRefuseEveryoneAdvisory implements AdvisoryInterface
{
    private const PROBE = 'credential-policy-probe';

    /**
     * @param list<SubjectMatcherInterface> $administrators
     */
    public function __construct(
        private array $administrators,
        private Dn $base,
        private AclRuleNames $names,
    ) {}

    public function warnings(): array
    {
        $probe = Dn::fromRdn(
            new Rdn(
                'cn',
                self::PROBE,
            ),
            $this->base,
        );

        foreach ($this->administrators as $administrators) {
            if (!$this->isProbed($administrators)) {
                continue;
            }

            $matches = $this->names->subject($administrators)->matches(
                BindToken::fromDn($probe->toString()),
                $probe,
            );

            if ($matches) {
                return [
                    InitializationWarning::refusesCredentials(
                        ConfigRefusesCredentialsReason::AdministratorsMatchEveryone,
                    ),
                ];
            }
        }

        return [];
    }

    /**
     * Only a subject the account alone decides is probed, as a group reads the directory and a callback is user code.
     */
    private function isProbed(SubjectMatcherInterface $administrators): bool
    {
        return $administrators instanceof TokenDecidedSubjectInterface
            || $administrators instanceof SelfSubjectMatcher;
    }
}
