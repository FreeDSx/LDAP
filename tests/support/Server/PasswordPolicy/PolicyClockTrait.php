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

namespace Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy;

use DateInterval;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

use function password_hash;

use const PASSWORD_BCRYPT;

/**
 * Builds stored password policy values relative to a clock the test holds still.
 */
trait PolicyClockTrait
{
    private FrozenClock $clock;

    protected function minutesAgo(int $minutes): string
    {
        return GeneralizedTime::format(
            $this->clock
                ->now()
                ->sub(new DateInterval("PT{$minutes}M")),
        );
    }

    protected function historyValue(string $plaintext): string
    {
        return HistoryEntry::forStoredPassword(
            $this->clock->now(),
            '{BCRYPT}' . password_hash(
                $plaintext,
                PASSWORD_BCRYPT,
                ['cost' => 4],
            ),
        )->encode();
    }
}
