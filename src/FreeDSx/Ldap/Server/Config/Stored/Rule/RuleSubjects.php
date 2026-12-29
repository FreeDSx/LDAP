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

namespace FreeDSx\Ldap\Server\Config\Stored\Rule;

use FreeDSx\Ldap\Exception\InvalidArgumentException;

use function strcasecmp;

/**
 * Checks everyone a stored rule is for together.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RuleSubjects
{
    /**
     * @param list<RuleSubject> $subjects
     *
     * @throws InvalidArgumentException when there is no one, or groups list their members in different attributes
     */
    public static function assertUsable(array $subjects): void
    {
        if ($subjects === []) {
            throw new InvalidArgumentException('A rule must say who it is for.');
        }

        // The entry of a rule holds one member attribute for all of its groups.
        $memberAttributes = self::memberAttributes($subjects);
        foreach ($memberAttributes as $memberAttribute) {
            if (strcasecmp($memberAttribute, $memberAttributes[0]) !== 0) {
                throw new InvalidArgumentException('The groups of a rule must list their members in one attribute.');
            }
        }
    }

    /**
     * @param list<RuleSubject> $subjects
     *
     * @return list<string> The attribute each group lists its members in.
     */
    public static function memberAttributes(array $subjects): array
    {
        $attributes = [];

        foreach ($subjects as $subject) {
            if ($subject->getKind() === RuleSubjectKind::Group) {
                $attributes[] = $subject->getMemberAttribute();
            }
        }

        return $attributes;
    }
}
