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

namespace FreeDSx\Ldap\Server\PasswordPolicy\State;

use DateTimeImmutable;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;

/**
 * When an account's password was set, its grace logins since expiry, and when the account was last used.
 *
 * @internal
 */
readonly class ExpirationState
{
    /**
     * @param list<DateTimeImmutable> $graceUseTimes
     */
    public function __construct(
        public ?DateTimeImmutable $changedAt = null,
        public array $graceUseTimes = [],
        public ?DateTimeImmutable $lastSuccess = null,
        public ?DateTimeImmutable $createdAt = null,
    ) {}

    /**
     * An unparseable creation time counts as absent, as only an unvalidated write can store one.
     *
     * @throws PasswordPolicyException when a change, grace or last success time is not a GeneralizedTime.
     */
    public static function fromAttributes(StateAttributes $attributes): self
    {
        return new self(
            changedAt: $attributes->time(PasswordPolicyOid::NAME_PWD_CHANGED_TIME),
            graceUseTimes: $attributes->times(PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME),
            lastSuccess: $attributes->time(PasswordPolicyOid::NAME_PWD_LAST_SUCCESS),
            createdAt: $attributes->lenientTime(AttributeTypeOid::NAME_CREATE_TIMESTAMP),
        );
    }

    /**
     * Whether two password versions, the pwdChangedTime values a state was recorded against, name the same password.
     */
    public static function isSameVersion(
        ?DateTimeImmutable $version,
        ?DateTimeImmutable $other,
    ): bool {
        if ($version === null || $other === null) {
            return $version === $other;
        }

        return $version->format('U.u') === $other->format('U.u');
    }

    public function withLastSuccess(?DateTimeImmutable $lastSuccess): self
    {
        return new self(
            changedAt: $this->changedAt,
            graceUseTimes: $this->graceUseTimes,
            lastSuccess: $lastSuccess,
            createdAt: $this->createdAt,
        );
    }
}
