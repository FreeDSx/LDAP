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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Php;

use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PHPUnit\Framework\TestCase;

use function class_exists;

final class PhpRuntimeTest extends TestCase
{
    private PhpRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new PhpRuntime();
    }

    public function test_it_tells_which_extensions_are_loaded(): void
    {
        self::assertSame(
            [true, false],
            [
                $this->subject->hasExtension('standard'),
                $this->subject->hasExtension('no_such_extension'),
            ],
        );
    }

    public function test_it_tells_which_functions_exist(): void
    {
        self::assertSame(
            [true, false],
            [
                $this->subject->hasFunction('strlen'),
                $this->subject->hasFunction('no_such_function'),
            ],
        );
    }

    public function test_it_tells_windows_from_other_systems(): void
    {
        self::assertSame(
            DIRECTORY_SEPARATOR === '\\',
            $this->subject->isWindows(),
        );
    }

    public function test_only_windows_has_console_events_to_receive(): void
    {
        self::assertSame(
            DIRECTORY_SEPARATOR === '\\',
            $this->subject->receivesConsoleEvents(),
        );
    }

    public function test_it_tells_whether_pdo_has_a_class_for_each_driver(): void
    {
        self::assertSame(
            class_exists('Pdo\Sqlite'),
            $this->subject->hasPdoDriverClasses(),
        );
    }
}
