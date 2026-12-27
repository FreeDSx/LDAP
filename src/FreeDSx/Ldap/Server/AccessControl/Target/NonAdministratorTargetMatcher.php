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

namespace FreeDSx\Ldap\Server\AccessControl\Target;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Token\BindToken;

/**
 * Matches the targets of another matcher that are not an administrator's own entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NonAdministratorTargetMatcher implements TargetMatcherInterface
{
    /**
     * @param ?list<SubjectMatcherInterface> $administrators Nothing matches while null.
     */
    public function __construct(
        private TargetMatcherInterface $target,
        private ?array $administrators = null,
    ) {}

    public function getTarget(): TargetMatcherInterface
    {
        return $this->target;
    }

    public function matches(Dn $dn): bool
    {
        return $this->administrators !== null
            && $this->target->matches($dn)
            && !$this->mayAdminister(
                $dn,
                $this->administrators,
            );
    }

    /**
     * @param list<SubjectMatcherInterface> $administrators
     */
    private function mayAdminister(
        Dn $dn,
        array $administrators,
    ): bool {
        $token = BindToken::fromDn($dn->toString());

        foreach ($administrators as $administrator) {
            try {
                if ($administrator->matches($token, $dn)) {
                    return true;
                }
            } catch (SubjectEvaluationException) {
                // An entry whose membership cannot be decided may be an administrator's.
                return true;
            }
        }

        return false;
    }
}
