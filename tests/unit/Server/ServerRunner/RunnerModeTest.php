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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner;

use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RunnerModeTest extends TestCase
{
    /**
     * @return array<string, array{RunnerMode, bool}>
     */
    public static function sharesProcessProvider(): array
    {
        return [
            'pcntl' => [RunnerMode::Pcntl, false],
            'swoole' => [RunnerMode::Swoole, true],
            'fiber' => [RunnerMode::Fiber, true],
        ];
    }

    #[DataProvider('sharesProcessProvider')]
    public function test_it_knows_whether_clients_share_a_process(
        RunnerMode $mode,
        bool $isShared,
    ): void {
        self::assertSame(
            $isShared,
            $mode->sharesProcess(),
        );
    }
}
