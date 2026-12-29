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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use Throwable;

/**
 * Whether a credential policy admits an account, with the reason and the policy attribute it rests on, never a value.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CredentialPolicyDecision
{
    private function __construct(
        public CredentialPolicyReason $reason,
        public string $attribute,
        public ?Throwable $cause = null,
    ) {}

    public static function allow(): self
    {
        return new self(
            CredentialPolicyReason::Allowed,
            '',
        );
    }

    public static function refuse(
        CredentialPolicyReason $reason,
        string $attribute = '',
    ): self {
        return new self(
            $reason,
            $attribute,
        );
    }

    /**
     * Refuses because a failure kept the policy from deciding.
     */
    public static function undecided(
        CredentialPolicyReason $reason,
        ?Throwable $cause,
    ): self {
        return new self(
            $reason,
            '',
            $cause,
        );
    }

    public function isAllowed(): bool
    {
        return $this->reason === CredentialPolicyReason::Allowed;
    }

    /**
     * Whether a failure kept the policy from deciding, rather than the policy refusing.
     */
    public function isUndecided(): bool
    {
        return $this->reason === CredentialPolicyReason::Undecided
            || $this->reason === CredentialPolicyReason::AdministratorsUndecided;
    }
}
