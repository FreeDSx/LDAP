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

namespace Tests\Unit\FreeDSx\Ldap\Container;

use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use PHPUnit\Framework\TestCase;

final class CarriedServicesTest extends TestCase
{
    public function test_a_service_given_later_replaces_the_one_carried_so_far(): void
    {
        $resettable = new NonResettable();
        $first = new ServedSettings();
        $second = new ServedSettings();
        $subject = new CarriedServices([
            NonResettable::class => $resettable,
            ServedSettings::class => $first,
        ]);

        $extended = $subject->with([ServedSettings::class => $second])->instances();

        self::assertSame(
            [$resettable, $second, $first],
            [
                $extended[NonResettable::class] ?? null,
                $extended[ServedSettings::class] ?? null,
                $subject->instances()[ServedSettings::class] ?? null,
            ],
        );
    }
}
