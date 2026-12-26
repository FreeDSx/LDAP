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
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Matches the administrators of the access policy in force, which can change while a connection is open.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class InstalledAdministratorsSubjectMatcher implements SubjectMatcherInterface
{
    public function __construct(private ReloadableAccessControl $accessControl) {}

    /**
     * @throws SubjectEvaluationException when a group that cannot be read is all that is left to match by
     */
    public function matches(
        TokenInterface $token,
        ?Dn $targetDn,
    ): bool {
        $unread = null;

        foreach ($this->accessControl->administrators() as $administrator) {
            try {
                if ($administrator->matches($token, $targetDn)) {
                    return true;
                }
            } catch (SubjectEvaluationException $e) {
                $unread = $e;
            }
        }

        if ($unread !== null) {
            throw $unread;
        }

        return false;
    }
}
