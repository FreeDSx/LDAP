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

namespace Tests\Performance\FreeDSx\Ldap\Server;

use RuntimeException;
use Symfony\Component\Process\Process;
use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Performance\FreeDSx\Ldap\Config\ServerSettings;
use Tests\Performance\FreeDSx\Ldap\Config\SqliteTempStore;
use Tests\Support\FreeDSx\Ldap\Seed\SeedProfile;
use Tests\Support\FreeDSx\Ldap\Server\Command\JournalMode;
use Tests\Support\FreeDSx\Ldap\Server\Command\PasswordHash;
use Tests\Support\FreeDSx\Ldap\Server\Command\PasswordPolicyMode;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;

/**
 * Spawns ldap-backend-storage.php, waits for the readiness marker, and stops it on destruction.
 */
final class ServerManager
{
    private const POLL_INTERVAL_US = 15_000;

    private const BOOTSTRAP_PATH = __DIR__ . '/../../bin/ldap-backend-storage.php';

    /**
     * Limits the memory a worker is allowed to consume for the test.
     */
    private const MEMORY_LIMIT = '1G';

    private ?Process $process = null;

    public function __construct(
        private readonly Config $config,
        private readonly int $maxWaitSeconds = 10,
    ) {}

    public function __destruct()
    {
        $this->stop();
    }

    public function start(): void
    {
        if ($this->process !== null) {
            throw new RuntimeException('ServerManager::start() called twice.');
        }

        $server = $this->config->server;
        $seed = $this->config->seed;
        // The driver's own binary, so the opcache checks below describe the server too.
        $command = [
            PHP_BINARY,
            '-dpcov.enabled=0',
            '-dmemory_limit=' . self::MEMORY_LIMIT,
            ...$this->opcacheFlags(),
        ];
        $command[] = self::BOOTSTRAP_PATH;
        $command[] = '--transport=tcp';
        $command[] = '--storage=' . $server->backend->value;
        $command[] = '--runner=' . $server->runner->value;
        $command[] = '--workers=' . $server->swooleWorkers;
        $command[] = '--port=' . $server->port;
        $command[] = '--seed-entries=' . $seed->entries;
        $command[] = '--seed-attributes=' . $seed->attributes;
        $command[] = '--seed-profile=' . $seed->profile->value;
        $command[] = '--seed-groups=' . $seed->groups;
        $command[] = '--seed-group-size=' . $seed->groupSize;
        $command[] = '--max-search-lookthrough=' . $server->maxSearchLookthrough;

        if ($server->monitor) {
            $command[] = '--monitor';
        }

        $this->process = new Process([
            ...$command,
            ...$this->storageArguments($server),
            ...$this->featureArguments($server),
        ]);

        $this->process->start();

        $this->awaitReady($this->process);
    }

    /**
     * Whatever the server wrote after it signalled readiness, which the teardown would otherwise discard with it.
     */
    public function diagnostics(): string
    {
        if ($this->process === null) {
            return '';
        }

        return trim(
            $this->process->getErrorOutput()
            . PHP_EOL
            . $this->process->getOutput(),
        );
    }

    public function stop(): void
    {
        if ($this->process === null) {
            return;
        }

        $process = $this->process;
        $this->process = null;

        $pid = $process->getPid();

        if ($pid !== null && function_exists('posix_kill')) {
            $this->signalAndReap($pid);
        }

        try {
            $process->stop(0.0);
        } catch (\Throwable) {
            //possible race conditions; safe to ignore.
        }
    }

    /**
     * The production features a run turns on, with the hash scheme always named so the report's label holds for writes.
     *
     * @return list<string>
     */
    private function featureArguments(ServerSettings $server): array
    {
        $arguments = ['--hash-scheme=' . $server->passwordHash->value];

        if ($server->journal !== JournalMode::Off) {
            $arguments[] = '--journal=' . $server->journal->value;
        }
        if ($server->tls !== TlsMode::None) {
            $arguments[] = '--tls=' . $server->tls->value;
        }
        if ($server->passwordHash !== PasswordHash::Ssha) {
            $arguments[] = '--hash-seeded-passwords';
        }
        if ($server->passwordPolicy !== PasswordPolicyMode::None) {
            $arguments[] = '--password-policy=' . $server->passwordPolicy->value;
        }

        return $arguments;
    }

    /**
     * The storage options a run varies, passed only when they differ from the server's own defaults.
     *
     * @return list<string>
     */
    private function storageArguments(ServerSettings $server): array
    {
        $arguments = ['--substring-index=' . $server->substringIndex->value];

        if ($server->keepStorage) {
            $arguments[] = '--keep-db';
        }
        if ($server->sqliteHeapLimit > 0) {
            $arguments[] = '--sqlite-heap-limit=' . $server->sqliteHeapLimit;
        }
        if ($server->sqliteTempStore !== SqliteTempStore::Default) {
            $arguments[] = '--sqlite-temp-store=' . $server->sqliteTempStore->value;
        }

        return $arguments;
    }

    /**
     * Opcache whenever this PHP loads it, with the function JIT only when the run asks for it and the build has one.
     *
     * @return list<string>
     */
    private function opcacheFlags(): array
    {
        if (!extension_loaded('Zend OPcache')) {
            return [];
        }

        // The opcache.jit setting exists only in builds compiled with JIT support.
        if (!$this->config->run->jit || ini_get('opcache.jit') === false) {
            return [
                '-dopcache.enable_cli=1',
                '-dopcache.jit=disable',
            ];
        }

        return [
            '-dopcache.enable_cli=1',
            '-dopcache.jit_buffer_size=128M',
            '-dopcache.jit=function',
        ];
    }

    private function readyDeadlineSeconds(): int
    {
        // Validated person entries seed several times slower than minimal ones, slowest on MySQL with the journal on.
        $entriesPerSecond = match ($this->config->seed->profile) {
            SeedProfile::Minimal => 100,
            SeedProfile::Person => 40,
        };

        return $this->maxWaitSeconds + (int) ceil($this->config->seed->entries / $entriesPerSecond);
    }

    /**
     * Avoids Symfony Process::stop()'s SIGTERM/wait/SIGKILL dance, which has been observed to segfault a pcntl-runner
     * backend under tracing JIT (the JIT instability is load-related; stopping is just where it tended to surface).
     */
    private function signalAndReap(int $pid): void
    {
        @posix_kill($pid, SIGTERM);

        if (!function_exists('pcntl_waitpid')) {
            return;
        }

        $deadline = microtime(true) + 5.0;
        $status = 0;

        while (microtime(true) < $deadline) {
            $reaped = @pcntl_waitpid($pid, $status, WNOHANG);
            if ($reaped === $pid || $reaped === -1) {
                return;
            }
            usleep(self::POLL_INTERVAL_US);
        }

        @posix_kill($pid, SIGKILL);
        @pcntl_waitpid($pid, $status);
    }

    private function awaitReady(Process $process): void
    {
        $waitSeconds = $this->readyDeadlineSeconds();
        $deadline = microtime(true) + $waitSeconds;

        while ($process->isRunning()) {
            $output = $process->getOutput();

            if (str_contains($output, ServerLauncher::READY_MARKER)) {
                $process->clearOutput();

                return;
            }

            if (microtime(true) >= $deadline) {
                break;
            }

            usleep(self::POLL_INTERVAL_US);
        }

        $process->stop();
        throw new RuntimeException(sprintf(
            "Server did not emit '%s' within %d seconds. Stderr: %s",
            ServerLauncher::READY_MARKER,
            $waitSeconds,
            PHP_EOL . $process->getErrorOutput(),
        ));
    }
}
