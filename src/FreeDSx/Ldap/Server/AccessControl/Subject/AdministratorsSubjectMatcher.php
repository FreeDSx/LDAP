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
 * Stands for the administrators the directory stores, and cannot be decided until they take its place in a rule.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AdministratorsSubjectMatcher implements TokenDecidedSubjectInterface
{
    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        throw new SubjectEvaluationException('The stored administrators have not been read into the rules.');
    }
}
