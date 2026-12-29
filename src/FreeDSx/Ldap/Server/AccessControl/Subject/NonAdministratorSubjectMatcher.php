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

namespace FreeDSx\Ldap\Server\AccessControl\Subject;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Matches every identity that is not known to be an administrator.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NonAdministratorSubjectMatcher implements SubjectMatcherInterface
{
    /**
     * @param list<SubjectMatcherInterface> $administrators
     */
    public function __construct(private array $administrators) {}

    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        foreach ($this->administrators as $administrator) {
            try {
                if ($administrator->matches($token, $targetDn)) {
                    return false;
                }
            } catch (SubjectEvaluationException) {
                // Another administrator may still match.
            }
        }

        return true;
    }
}
