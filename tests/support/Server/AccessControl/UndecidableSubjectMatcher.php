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

namespace Tests\Support\FreeDSx\Ldap\Server\AccessControl;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Fails like a group that cannot be read.
 */
final class UndecidableSubjectMatcher implements SubjectMatcherInterface
{
    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        throw new SubjectEvaluationException('The subject cannot be decided.');
    }
}
