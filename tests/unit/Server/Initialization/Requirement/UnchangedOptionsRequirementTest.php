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
use FreeDSx\Ldap\Server\Initialization\Requirement\UnchangedOptionsRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class UnchangedOptionsRequirementTest extends TestCase
{
    private ServerOptions $options;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults();
        $this->options
            ->getPackedOptions()
            ->settle($this->options);
        $this->options->setDseVendorName('Example');
    }

    public function test_a_setting_changed_late_is_refused_by_name(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'set these before you create the server, or in the setup file if they are objects of your own: dseVendorName.',
        );

        $this->requirement(
            workers: 4,
            isWindows: true,
        )->assertMet();
    }

    #[DataProvider('metProvider')]
    public function test_it_is_met_where_every_process_has_the_changed_options(
        int $workers,
        bool $isWindows,
    ): void {
        $this->expectNotToPerformAssertions();

        $this->requirement(
            $workers,
            $isWindows,
        )->assertMet();
    }

    /**
     * @return array<string, array{int, bool}>
     */
    public static function metProvider(): array
    {
        return [
            'one process' => [1, true],
            'forked workers' => [4, false],
        ];
    }

    private function requirement(
        int $workers,
        bool $isWindows,
    ): UnchangedOptionsRequirement {
        $limit = $this->createStub(WorkerLimit::class);
        $limit
            ->method('workers')
            ->willReturn($workers);
        $php = $this->createStub(PhpRuntime::class);
        $php
            ->method('isWindows')
            ->willReturn($isWindows);

        return new UnchangedOptionsRequirement(
            $this->options,
            $limit,
            $php,
        );
    }
}
