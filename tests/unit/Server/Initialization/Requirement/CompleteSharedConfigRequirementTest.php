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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\SharedConfigAdoption;
use FreeDSx\Ldap\Server\Initialization\Requirement\CompleteSharedConfigRequirement;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CompleteSharedConfigRequirementTest extends TestCase
{
    public function test_a_partial_copy_is_refused(): void
    {
        $subject = new CompleteSharedConfigRequirement(new SharedConfigAdoption(
            [ConfigDn::Shared->dn()],
            isCopyPartial: true,
        ));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The copy of the shared configuration is incomplete');

        $subject->assertMet();
    }

    #[DataProvider('metProvider')]
    public function test_anything_but_a_partial_copy_is_met(?SharedConfigAdoption $adoption): void
    {
        $this->expectNotToPerformAssertions();

        (new CompleteSharedConfigRequirement($adoption))->assertMet();
    }

    /**
     * @return array<string, array{?SharedConfigAdoption}>
     */
    public static function metProvider(): array
    {
        return [
            'not a replica' => [null],
            'every section adopted' => [new SharedConfigAdoption()],
            'a section of a complete copy not adopted' => [new SharedConfigAdoption([ConfigDn::Limits->dn()])],
        ];
    }
}
