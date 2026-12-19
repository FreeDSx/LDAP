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
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;

/**
 * The window within which an account may bind.
 *
 * @internal
 */
readonly class ValidityWindow
{
    public function __construct(
        public ?DateTimeImmutable $startTime = null,
        public ?DateTimeImmutable $endTime = null,
    ) {}

    /**
     * @throws PasswordPolicyException when a start or end time is not a GeneralizedTime.
     */
    public static function fromAttributes(StateAttributes $attributes): self
    {
        return new self(
            startTime: $attributes->time(PasswordPolicyOid::NAME_PWD_START_TIME),
            endTime: $attributes->time(PasswordPolicyOid::NAME_PWD_END_TIME),
        );
    }
}
