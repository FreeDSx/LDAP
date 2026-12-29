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
use FreeDSx\Ldap\Exception\MissingGroupException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Server\AccessControl\Subject\GroupSubjectInterface;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Token\BindToken;

/**
 * Matches the entries of the administrators and their groups, including the groups nested in those.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AdministratorTargetMatcher implements TargetMatcherInterface
{
    /**
     * @param list<SubjectMatcherInterface> $administrators
     */
    public function __construct(private array $administrators) {}

    public function matches(Dn $dn): bool
    {
        foreach ($this->administrators as $administrator) {
            if (self::isGroup($administrator, $dn) || self::mayAdminister($administrator, $dn)) {
                return true;
            }
        }

        return false;
    }

    private static function isGroup(
        SubjectMatcherInterface $administrator,
        Dn $dn,
    ): bool {
        return $administrator instanceof GroupSubjectInterface
            && $administrator->groupDn()->equals($dn);
    }

    private static function mayAdminister(
        SubjectMatcherInterface $administrator,
        Dn $dn,
    ): bool {
        try {
            return $administrator->matches(
                BindToken::fromDn($dn->toString()),
                $dn,
            );
        } catch (MissingGroupException) {
            // A group that does not exist has no members.
            return false;
        } catch (SubjectEvaluationException) {
            // An entry whose membership cannot be decided may be an administrator's.
            return true;
        }
    }
}
