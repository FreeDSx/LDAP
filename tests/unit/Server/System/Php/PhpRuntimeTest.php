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
use function extension_loaded;

final class PhpRuntimeTest extends TestCase
{
    private PhpRuntime $subject;

    protected function setUp(): void
    {
        $this->subject = new PhpRuntime();
    }

    public function test_forks_and_signals_need_the_extensions_for_process_control(): void
    {
        self::assertSame(
            [
                extension_loaded('pcntl') && extension_loaded('posix'),
                extension_loaded('pcntl'),
            ],
            [
                $this->subject->supportsForking(),
                $this->subject->supportsSignals(),
            ],
        );
    }

    public function test_a_process_has_a_name_of_its_own_everywhere_but_on_windows(): void
    {
        self::assertSame(
            DIRECTORY_SEPARATOR !== '\\',
            $this->subject->supportsProcessTitles(),
        );
    }

    public function test_nothing_is_missing_when_the_configuration_disables_no_function(): void
    {
        self::assertSame(
            [[], true],
            [
                $this->subject->missingProcessFunctions(),
                $this->subject->supportsIniChanges(),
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
