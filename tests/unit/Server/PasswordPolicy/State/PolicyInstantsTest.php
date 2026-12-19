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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\State;

use DateTimeImmutable;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\PasswordPolicy\State\PolicyInstants;
use PHPUnit\Framework\TestCase;

final class PolicyInstantsTest extends TestCase
{
    public function test_union_times_keeps_one_of_each_instant(): void
    {
        self::assertEquals(
            [
                $this->at('20250105080000.250000Z'),
                $this->at('20250105080000.250001Z'),
                $this->at('20250105090000Z'),
            ],
            PolicyInstants::union(
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105080000.250001Z'),
                ],
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105090000Z'),
                ],
            ),
        );
    }

    public function test_times_without_keeps_the_instants_the_others_do_not_hold(): void
    {
        self::assertEquals(
            [
                $this->at('20250105080000.250001Z'),
            ],
            PolicyInstants::without(
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105080000.250001Z'),
                ],
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105090000Z'),
                ],
            ),
        );
    }

    private function at(string $generalizedTime): DateTimeImmutable
    {
        return GeneralizedTime::parse($generalizedTime);
    }
}
