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

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;

/**
 * Denies a self change whose new value matches the current password or any retained pwdHistory entry.
 */
final readonly class HistoryConstraint implements PasswordChangeConstraint
{
    public function __construct(private PasswordStorageService $passwordStorage) {}

    /**
     * draft-behera-11 §8.2.6 checks the history and the current password attribute, since history holds only
     * superseded values.
     *
     * Comparison goes through {@see PasswordStorageService}; entries stored under a no-longer-supported
     * scheme silently fail to match and effectively drop out of the history set (draft-behera-10 §5.3.7).
     */
    public function check(PasswordChangeAttempt $attempt): ?PasswordPolicyOutcome
    {
        $depth = $attempt->policy->quality->inHistory;
        if ($depth === null || $depth === 0) {
            return null;
        }
        // Only the owner is held to history, as draft-behera-11 §3 lets administrators be exempt.
        if (!$attempt->isSelf) {
            return null;
        }
        // A password over the length limit matches nothing, and each comparison would spend a dummy hash.
        if (!$this->passwordStorage->isWithinMaxLength($attempt->newPassword)) {
            return null;
        }

        foreach ($attempt->currentPasswords as $current) {
            if ($this->passwordStorage->verify($attempt->newPassword, $current)) {
                return $this->reused();
            }
        }

        foreach ($attempt->state->change->history as $entry) {
            if ($this->passwordStorage->verify($attempt->newPassword, $entry->data)) {
                return $this->reused();
            }
        }

        return null;
    }

    private function reused(): PasswordPolicyOutcome
    {
        return PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_IN_HISTORY,
            ResultCode::CONSTRAINT_VIOLATION,
            'Password matches a recently used password.',
        );
    }
}
