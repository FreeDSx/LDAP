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

namespace FreeDSx\Ldap\Server\Config\Stored\Limit;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleIdentity;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubjects;
use FreeDSx\Ldap\Server\SearchLimits;

use function strcmp;

/**
 * A search limit rule the server can hold to.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredSearchLimitRule
{
    /**
     * @param int $order The lowest is checked first.
     * @param list<RuleSubject> $subjects
     *
     * @throws InvalidArgumentException when it is for no one, names no limit, or could never apply
     */
    public function __construct(
        public string $name,
        public int $order,
        public array $subjects,
        public SearchLimits $limits,
        public ?string $description = null,
    ) {
        RuleIdentity::assertUsable(
            $name,
            $order,
        );
        RuleSubjects::assertUsable($subjects);
        $limits->assertNotNegative();

        if ($limits->caps() === []) {
            throw new InvalidArgumentException('A search limit rule must hold a limit.');
        }

        foreach ($subjects as $subject) {
            if ($subject->getKind() === RuleSubjectKind::Self) {
                throw new InvalidArgumentException('A search limit rule cannot be for "self".');
            }
        }
    }

    /**
     * Compares the rules by which is checked first.
     */
    public static function compare(
        self $a,
        self $b,
    ): int {
        // The same rules must end up in the same sequence however storage returns them.
        return $a->order === $b->order
            ? strcmp(
                $a->name,
                $b->name,
            )
            : $a->order <=> $b->order;
    }
}
