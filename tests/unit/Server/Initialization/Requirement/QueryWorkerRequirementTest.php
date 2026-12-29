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
use FreeDSx\Ldap\Server\Initialization\Requirement\QueryWorkerRequirement;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PHPUnit\Framework\TestCase;

final class QueryWorkerRequirementTest extends TestCase
{
    public function test_it_is_refused_with_what_to_change_when_php_cannot_start_a_process(): void
    {
        $php = $this->createMock(PhpRuntime::class);
        $php
            ->method('hasFunction')
            ->willReturnMap([
                ['proc_open', false],
                ['proc_close', true],
                ['proc_get_status', true],
                ['proc_terminate', false],
            ]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Remove proc_open, proc_terminate from disable_functions in your php.ini.');

        (new QueryWorkerRequirement($php))->assertMet();
    }

    public function test_it_is_met_when_php_can_start_a_process(): void
    {
        $this->expectNotToPerformAssertions();

        (new QueryWorkerRequirement(new PhpRuntime()))->assertMet();
    }
}
