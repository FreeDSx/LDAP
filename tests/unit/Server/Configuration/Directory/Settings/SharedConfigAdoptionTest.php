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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\SharedConfigAdoption;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;

final class SharedConfigAdoptionTest extends TestCase
{
    /**
     * @param list<ConfigDn> $unadopted
     */
    #[DataProvider('unadoptedProvider')]
    public function test_a_section_is_adopted_unless_it_or_an_entry_above_it_was_not(
        array $unadopted,
        bool $isAdopted,
    ): void {
        $subject = new SharedConfigAdoption(array_map(
            static fn(ConfigDn $dn): Dn => $dn->dn(),
            $unadopted,
        ));

        self::assertSame(
            $isAdopted,
            $subject->isAdopted(ConfigDn::Access->dn()),
        );
    }

    /**
     * @return iterable<string, array{list<ConfigDn>, bool}>
     */
    public static function unadoptedProvider(): iterable
    {
        yield 'nothing left out' => [
            [],
            true,
        ];
        yield 'another section' => [
            [ConfigDn::Limits],
            true,
        ];
        yield 'the section among others' => [
            [ConfigDn::Limits, ConfigDn::Access],
            false,
        ];
        yield 'the whole shared configuration' => [
            [ConfigDn::Shared],
            false,
        ];
    }
}
