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

namespace FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;

use function sprintf;
use function str_starts_with;
use function strcmp;
use function strtolower;

/**
 * A stored rule of who may do what.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessRule
{
    /**
     * @param int $order The lowest is evaluated first, and a deny ahead of an allow of the same order.
     * @param list<AccessSubject> $subjects
     *
     * @throws InvalidArgumentException when it is for no one, could never apply, or has a name the server reserves
     */
    public function __construct(
        public string $name,
        public int $order,
        public Effect $effect,
        public array $subjects,
        public AccessScope $scope,
    ) {
        if ($subjects === []) {
            throw new InvalidArgumentException('A rule must say who it is for.');
        }
        if (str_starts_with(strtolower($name), BuiltInRule::PREFIX)) {
            throw new InvalidArgumentException(sprintf(
                'The name of a rule cannot start with "%s".',
                BuiltInRule::PREFIX,
            ));
        }

        foreach ($scope->rights as $right) {
            $this->assertCanApply($right);
        }
    }

    /**
     * Compares the rules by which is evaluated first.
     */
    public static function compare(
        self $a,
        self $b,
    ): int {
        $order = [$a->order, $a->isAllow()] <=> [$b->order, $b->isAllow()];

        // The same rules must end up in the same sequence however storage returns them.
        return $order === 0
            ? strcmp(
                $a->name,
                $b->name,
            )
            : $order;
    }

    public function isAllow(): bool
    {
        return $this->effect === Effect::Allow;
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertCanApply(AccessRight $right): void
    {
        $isAllow = $this->isAllow();

        if ($isAllow && $right->changesDn()) {
            $this->assertCoversTheNewDn($right);
        }

        foreach ($this->subjects as $subject) {
            $canApply = match ($subject->getKind()) {
                AccessSubjectKind::Self => $right->takesTarget()
                    && $right !== AccessRight::Add
                    && $right !== AccessRight::MoveIn
                    && !($isAllow && $right->changesDn()),
                AccessSubjectKind::Anonymous => !$isAllow
                    || ($right !== AccessRight::Extended && $right !== AccessRight::ReadConfidential),
                default => true,
            };

            if (!$canApply) {
                throw new InvalidArgumentException(sprintf(
                    'A rule for "%s" cannot hold the right "%s".',
                    $subject->getKind()->value,
                    $right->value,
                ));
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertCoversTheNewDn(AccessRight $right): void
    {
        foreach ($this->scope->targets as $target) {
            if (!$target->isEveryEntry() && !$target->isSubtree()) {
                throw new InvalidArgumentException(sprintf(
                    'An allow of the right "%s" needs a subtree or every entry.',
                    $right->value,
                ));
            }
        }
    }
}
