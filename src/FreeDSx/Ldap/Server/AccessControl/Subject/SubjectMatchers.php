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

use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjectKind;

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

    public function for(RuleSubject $subject): SubjectMatcherInterface
    {
        $key = $subject->getKind()->value . ' ' . $subject->getMemberAttribute() . ' ' . $subject->getValue();

        return $this->made[$key] ??= self::make($subject);
    }

    private static function make(RuleSubject $subject): SubjectMatcherInterface
    {
        return match ($subject->getKind()) {
            RuleSubjectKind::Anyone => Subject::anyone(),
            RuleSubjectKind::Anonymous => Subject::anonymous(),
            RuleSubjectKind::Authenticated => Subject::authenticated(),
            RuleSubjectKind::Self => Subject::self(),
            RuleSubjectKind::Administrators => Subject::administrators(),
            RuleSubjectKind::Replicas => Subject::replicaNodes(),
            RuleSubjectKind::User => Subject::dn($subject->getValue()),
            RuleSubjectKind::UserSubtree => Subject::dnSubtree($subject->getValue()),
            RuleSubjectKind::Node => Subject::node($subject->getValue()),
            RuleSubjectKind::Group => Subject::group(
                $subject->getValue(),
                $subject->getMemberAttribute(),
            ),
        };
    }
}
