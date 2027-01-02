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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process;

use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\ProcessTitle;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function cli_get_process_title;
use function cli_set_process_title;

final class ProcessTitleTest extends TestCase
{
    use RequiresExtensionsTrait;

    public function test_a_title_the_application_set_is_kept_for_the_main_process(): void
    {
        $this->requirePosix();
        cli_set_process_title('ldap:serve');

        try {
            (new ProcessTitle())->nameMain();

            self::assertSame(
                'ldap:serve',
                cli_get_process_title(),
            );
        } finally {
            cli_set_process_title('');
        }
    }

    public function test_the_main_process_stays_unnamed_when_php_has_the_title_functions_disabled(): void
    {
        $this->requirePosix();
        $php = $this->createStub(PhpRuntime::class);
        $php->method('supportsProcessTitles')
            ->willReturn(false);

        (new ProcessTitle($php))->nameMain();

        self::assertSame(
            '',
            cli_get_process_title(),
        );
    }
}
