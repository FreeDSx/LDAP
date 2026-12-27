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

namespace FreeDSx\Ldap\Server\AccessControl\Policy\Stored;

use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;

/**
 * Shares one matcher, and the group memberships it has read, between the rules for the same subject.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SubjectMatchers
{
    /**
     * @var array<string, SubjectMatcherInterface>
     */
    private array $made = [];

    public function for(AccessSubject $subject): SubjectMatcherInterface
    {
        $key = $subject->getKind()->value . ' ' . $subject->getMemberAttribute() . ' ' . $subject->getValue();

        return $this->made[$key] ??= self::make($subject);
    }

    private static function make(AccessSubject $subject): SubjectMatcherInterface
    {
        return match ($subject->getKind()) {
            AccessSubjectKind::Anyone => Subject::anyone(),
            AccessSubjectKind::Anonymous => Subject::anonymous(),
            AccessSubjectKind::Authenticated => Subject::authenticated(),
            AccessSubjectKind::Self => Subject::self(),
            AccessSubjectKind::Administrators => Subject::administrators(),
            AccessSubjectKind::Replicas => Subject::replicaNodes(),
            AccessSubjectKind::User => Subject::dn($subject->getValue()),
            AccessSubjectKind::UserSubtree => Subject::dnSubtree($subject->getValue()),
            AccessSubjectKind::Node => Subject::node($subject->getValue()),
            AccessSubjectKind::Group => Subject::group(
                $subject->getValue(),
                $subject->getMemberAttribute(),
            ),
        };
    }
}
