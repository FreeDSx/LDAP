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
use function strcasecmp;
use function strcmp;
use function strtolower;

/**
 * A rule of who may do what that the server can hold to.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredAccessRule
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
        public AccessScope|PresetScope $scope,
        public ?string $description = null,
    ) {
        if ($order < 0) {
            throw new InvalidArgumentException('The order of a rule must be zero or more.');
        }
        if ($scope instanceof PresetScope && !$this->isAllow()) {
            throw new InvalidArgumentException('A rule can only allow a preset.');
        }

        $this->assertName();
        $this->assertSubjects();

        foreach ($scope->grants() as $grant) {
            foreach ($grant->rights as $right) {
                $this->assertCanApply(
                    $right,
                    $grant,
                );
            }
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
    private function assertName(): void
    {
        if ($this->name === '') {
            throw new InvalidArgumentException('A rule must have a name.');
        }
        if (str_starts_with(strtolower($this->name), BuiltInRule::PREFIX)) {
            throw new InvalidArgumentException(sprintf(
                'The name of a rule cannot start with "%s".',
                BuiltInRule::PREFIX,
            ));
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertSubjects(): void
    {
        if ($this->subjects === []) {
            throw new InvalidArgumentException('A rule must say who it is for.');
        }

        // The entry of a rule holds one member attribute for all of its groups.
        $memberAttribute = null;
        foreach ($this->subjects as $subject) {
            if ($subject->getKind() !== AccessSubjectKind::Group) {
                continue;
            }

            $memberAttribute ??= $subject->getMemberAttribute();
            if (strcasecmp($memberAttribute, $subject->getMemberAttribute()) !== 0) {
                throw new InvalidArgumentException('The groups of a rule must list their members in one attribute.');
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertCanApply(
        AccessRight $right,
        AccessScope $grant,
    ): void {
        $isAllow = $this->isAllow();

        if ($isAllow && $right->changesDn()) {
            self::assertCoversTheNewDn(
                $right,
                $grant,
            );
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
    private static function assertCoversTheNewDn(
        AccessRight $right,
        AccessScope $grant,
    ): void {
        foreach ($grant->targets as $target) {
            if (!$target->isEveryEntry() && !$target->isSubtree()) {
                throw new InvalidArgumentException(sprintf(
                    'An allow of the right "%s" needs a subtree or every entry.',
                    $right->value,
                ));
            }
        }
    }
}
