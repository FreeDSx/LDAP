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
use FreeDSx\Ldap\Server\Initialization\Requirement\RunnerExtensionsRequirement;
use PHPUnit\Framework\TestCase;

final class RunnerExtensionsRequirementTest extends TestCase
{
    public function test_it_is_refused_with_its_reason_when_any_extension_is_missing(): void
    {
        $subject = new RunnerExtensionsRequirement(
            ['json', 'no_such_extension'],
            'The runner needs both extensions.',
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The runner needs both extensions.');

        $subject->assertMet();
    }

    public function test_it_is_met_when_every_extension_is_loaded(): void
    {
        $subject = new RunnerExtensionsRequirement(
            ['json', 'pcre'],
            'The runner needs both extensions.',
        );

        $this->expectNotToPerformAssertions();

        $subject->assertMet();
    }
}
