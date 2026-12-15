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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Swoole\Process;

use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\SwooleProcessControl;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;

use function fclose;
use function file_put_contents;
use function glob;
use function microtime;
use function mkdir;
use function proc_close;
use function proc_open;
use function rmdir;
use function stream_get_contents;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;
use function usleep;

use const PHP_BINARY;

final class SwooleProcessControlTest extends TestCase
{
    use RequiresOperatingSystemTrait;

    private const PID = 123;

    private string $procDirectory;

    protected function setUp(): void
    {
        $this->procDirectory = sys_get_temp_dir() . '/freedsx_proc_' . uniqid(
            '',
            true,
        );
    }

    protected function tearDown(): void
    {
        foreach (glob($this->procDirectory . '/*/stat') ?: [] as $file) {
            @unlink($file);
        }
        foreach (glob($this->procDirectory . '/*') ?: [] as $directory) {
            @rmdir($directory);
        }
        @rmdir($this->procDirectory);
    }

    public function test_a_process_in_the_zombie_state_is_a_zombie(): void
    {
        $this->writeStat('123 (php) Z 1 123 123');

        self::assertTrue($this->subject()->isZombie(self::PID));
    }

    public function test_a_sleeping_process_is_not_a_zombie(): void
    {
        $this->writeStat('123 (php) S 1 123 123');

        self::assertFalse($this->subject()->isZombie(self::PID));
    }

    public function test_the_state_is_read_after_a_command_name_holding_spaces_and_parentheses(): void
    {
        $this->writeStat('123 (a) Z (b) S 1 123 123');

        self::assertFalse($this->subject()->isZombie(self::PID));
    }

    public function test_a_process_with_no_state_to_read_is_not_a_zombie(): void
    {
        self::assertFalse($this->subject()->isZombie(self::PID));
    }

    public function test_a_child_that_exited_without_being_reaped_is_a_zombie(): void
    {
        $this->requireLinux('Only Linux publishes process states under /proc.');
        $child = proc_open(
            [PHP_BINARY, '-n', '-r','echo getmypid(); fclose(STDOUT); fgets(STDIN);'],
            [
                ['pipe', 'r'],
                ['pipe', 'w'],
            ],
            $pipes,
        );
        self::assertNotFalse($child);
        $pid = (int) stream_get_contents($pipes[1]);
        fclose($pipes[0]);
        fclose($pipes[1]);
        $subject = new SwooleProcessControl();
        $deadline = microtime(true) + 5.0;

        while (!$subject->isZombie($pid) && microtime(true) < $deadline) {
            usleep(10_000);
        }
        $isZombie = $subject->isZombie($pid);
        proc_close($child);

        self::assertTrue($isZombie);
    }

    private function writeStat(string $stat): void
    {
        mkdir(
            $this->procDirectory . '/' . self::PID,
            0777,
            true,
        );
        file_put_contents(
            $this->procDirectory . '/' . self::PID . '/stat',
            $stat,
        );
    }

    private function subject(): SwooleProcessControl
    {
        return new SwooleProcessControl($this->procDirectory);
    }
}
