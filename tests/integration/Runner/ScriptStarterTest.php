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

namespace Tests\Integration\FreeDSx\Ldap\Runner;

use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptNotStartedException;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptProcess;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use FreeDSx\Socket\Io\BlockingIo;
use PHPUnit\Framework\TestCase;

use function explode;
use function file_put_contents;
use function ini_get;
use function php_ini_loaded_file;
use function realpath;
use function restore_error_handler;
use function set_error_handler;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

final class ScriptStarterTest extends TestCase
{
    private const REPORT_AND_WAIT = <<<'PHP'
        <?php
        $socket = fopen('php://fd/0', 'r+b');
        fwrite($socket, implode('|', [php_ini_loaded_file(), ini_get('memory_limit'), ini_get('precision')]));
        fread($socket, 1);
        PHP;

    private const REPORT_TWICE = <<<'PHP'
        <?php
        $socket = fopen('php://fd/0', 'r+b');
        fwrite($socket, 'started');
        sleep(5);
        fwrite($socket, 'finished');
        PHP;

    private string $script;

    private ScriptStarter $subject;

    protected function setUp(): void
    {
        $this->script = sys_get_temp_dir() . '/' . uniqid('script-starter-') . '.php';
        $this->subject = new ScriptStarter(new BlockingIo());
    }

    protected function tearDown(): void
    {
        unlink($this->script);
    }

    public function test_a_script_runs_with_the_configuration_of_this_process(): void
    {
        [$configuration, $memoryLimit] = $this->reported();

        self::assertSame(
            [realpath((string) php_ini_loaded_file()), ini_get('memory_limit')],
            [realpath($configuration), $memoryLimit],
        );
    }

    public function test_a_script_runs_with_the_settings_given_for_it(): void
    {
        [, $memoryLimit, $precision] = $this->reported([
            'memory_limit' => '64M',
            'precision' => '7',
        ]);

        self::assertSame(
            ['64M', '7'],
            [$memoryLimit, $precision],
        );
    }

    public function test_a_script_runs_until_its_connection_is_closed(): void
    {
        $process = $this->start(self::REPORT_AND_WAIT);
        $process
            ->socket()
            ->read();
        $isRunning = $process->isRunning();
        $process->awaitEnd();

        self::assertTrue($isRunning);
        self::assertFalse($process->isRunning());
    }

    public function test_a_script_can_be_killed_before_it_is_done(): void
    {
        $process = $this->start(self::REPORT_TWICE);
        $socket = $process->socket();
        $reports = [$socket->read()];
        $process->kill();
        $reports[] = $socket->read();
        $process->awaitEnd();

        self::assertSame(
            ['started', false],
            $reports,
        );
    }

    public function test_the_reason_of_a_failed_start_is_kept_from_the_error_handler_of_the_application(): void
    {
        $php = $this->createStub(PhpRuntime::class);
        $php
            ->method('binary')
            ->willReturn($this->script . '-missing');
        $this->subject = new ScriptStarter(
            new BlockingIo(),
            $php,
        );
        $this->expectException(ScriptNotStartedException::class);
        $this->expectExceptionMessage('proc_open()');

        set_error_handler(static fn(): bool => true);
        try {
            $this->start(self::REPORT_AND_WAIT);
        } finally {
            restore_error_handler();
        }
    }

    /**
     * @param array<string, string> $settings
     * @return list<string>
     */
    private function reported(array $settings = []): array
    {
        $process = $this->start(
            self::REPORT_AND_WAIT,
            $settings,
        );
        $report = $process
            ->socket()
            ->read();
        $process->awaitEnd();

        return explode(
            '|',
            (string) $report,
        );
    }

    /**
     * @param array<string, string> $settings
     */
    private function start(
        string $code,
        array $settings = [],
    ): ScriptProcess {
        file_put_contents(
            $this->script,
            $code,
        );

        return $this->subject->start(
            $this->script,
            $settings,
        );
    }
}
