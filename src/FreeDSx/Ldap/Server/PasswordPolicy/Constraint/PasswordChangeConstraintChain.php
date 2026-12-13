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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Constraint;

use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;

/**
 * Ordered {@see PasswordChangeConstraint}s in two stages around the old-password check; the first violation decides.
 */
final readonly class PasswordChangeConstraintChain
{
    /**
     * @param list<PasswordChangeConstraint> $beforeVerification
     * @param list<PasswordChangeConstraint> $afterVerification
     */
    public function __construct(
        private array $beforeVerification,
        private array $afterVerification,
    ) {}

    public function evaluateBeforeVerification(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return self::firstViolation(
            $this->beforeVerification,
            $attempt,
        );
    }

    public function evaluateAfterVerification(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return self::firstViolation(
            $this->afterVerification,
            $attempt,
        );
    }

    /**
     * @param list<PasswordChangeConstraint> $constraints
     */
    private static function firstViolation(
        array $constraints,
        PasswordChangeAttempt $attempt,
    ): PasswordPolicyOutcome {
        foreach ($constraints as $constraint) {
            $outcome = $constraint->check($attempt);
            if ($outcome !== null) {
                return $outcome;
            }
        }

        return PasswordPolicyOutcome::allow();
    }
}
