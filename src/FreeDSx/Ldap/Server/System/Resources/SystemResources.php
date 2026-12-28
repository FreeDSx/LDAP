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

namespace FreeDSx\Ldap\Server\System\Resources;

use Exception;
use Fiber;
use FreeDSx\Ldap\Server\System\Php\PhpIni;

use function array_pop;
use function function_exists;
use function gc_collect_cycles;
use function memory_get_usage;
use function opcache_get_status;
use function str_repeat;

/**
 * The resources this process may use.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SystemResources
{
    /**
     * More bytes than PHP needs of its own memory to start a fiber.
     */
    private const FIBER_START = 65_536;

    /**
     * The bytes PHP uses when no size is configured (2 MiB).
     */
    private const UNSET_FIBER_STACK_SIZE = '2097152';

    /**
     * Freed while asking for more memory, when PHP may be unable to get any for itself.
     *
     * @var list<string>
     */
    private array $setAside = [];

    private ?int $cpuCount = null;

    private readonly OpenFileLimit $openFileLimit;

    private MemoryLimit $memoryLimit;

    private int $baseline = 0;

    private readonly bool $isCodeShared;

    public function __construct(
        private readonly CpuCount $cpus = new CpuCount(),
        ?OpenFileLimit $openFileLimit = null,
        ?MemoryLimit $memoryLimit = null,
        private readonly string $osFamily = PHP_OS_FAMILY,
        ?bool $isCodeShared = null,
        private readonly PhpIni $ini = new PhpIni(),
    ) {
        $this->openFileLimit = $openFileLimit ?? OpenFileLimit::ofThisProcess();
        $this->memoryLimit = $memoryLimit ?? MemoryLimit::ofThisProcess($ini);
        $this->isCodeShared = $isCodeShared ?? self::hasOpcache();
    }

    /**
     * The CPUs this process may run on, read the first time it is asked for.
     */
    public function cpuCount(): int
    {
        return $this->cpuCount ??= $this->cpus->available();
    }

    public function openFileLimit(): OpenFileLimit
    {
        return $this->openFileLimit;
    }

    public function memoryLimit(): MemoryLimit
    {
        return $this->memoryLimit;
    }

    /**
     * Sets the memory limit of this process in bytes, then reads back the one in effect.
     */
    public function limitMemory(int $bytes): void
    {
        $this->ini->set(
            'memory_limit',
            (string) $bytes,
        );
        $this->memoryLimit = MemoryLimit::ofThisProcess($this->ini);
    }

    /**
     * Sets the stack size in bytes of the fibers started from now on.
     */
    public function limitFiberStacks(int $bytes): void
    {
        $this->ini->set(
            'fiber.stack_size',
            (string) $bytes,
        );
    }

    /**
     * Whether the system would still give this process the given bytes.
     */
    public function canAllocate(int $bytes): bool
    {
        if (!$this->ini->canSet()) {
            return true;
        }

        $stackSize = $this->ini->get('fiber.stack_size');

        // A stack is the one large request that PHP survives being refused.
        $fiber = new Fiber(static function (): void {});
        array_pop($this->setAside);
        $this->limitFiberStacks($bytes);

        try {
            $fiber->start();
        } catch (Exception) {
            return false;
        } finally {
            $this->ini->set(
                'fiber.stack_size',
                $stackSize === ''
                    ? self::UNSET_FIBER_STACK_SIZE
                    : $stackSize,
            );
            $this->setAside[] = str_repeat(
                "\0",
                self::FIBER_START,
            );
        }

        return true;
    }

    /**
     * Stops exception traces from holding the arguments of calls, such as a request that failed.
     */
    public function omitTraceArguments(): void
    {
        $this->ini->enable('zend.exception_ignore_args');
    }

    /**
     * Whether exception traces hold the arguments of calls.
     */
    public function hasTraceArguments(): bool
    {
        return !$this->ini->isEnabled('zend.exception_ignore_args');
    }

    /**
     * Records the memory the process holds once ready to serve, or the given bytes.
     */
    public function recordBaseline(?int $bytes = null): void
    {
        $this->baseline = $bytes ?? memory_get_usage(true);
    }

    /**
     * The bytes the process held once ready to serve, or 0 before that is recorded.
     */
    public function baseline(): int
    {
        return $this->baseline;
    }

    /**
     * The memory limit less the baseline, or null without a memory limit.
     */
    public function memoryHeadroom(): ?int
    {
        $limit = $this->memoryLimit->getBytes();

        return $limit === null
            ? null
            : $limit - $this->baseline;
    }

    /**
     * Whether the memory limit still leaves this process the given bytes.
     */
    public function hasUnusedMemory(int $bytes): bool
    {
        $limit = $this->memoryLimit->getBytes();

        return $limit === null
            || $limit - memory_get_usage() >= $bytes;
    }

    /**
     * Whether the platform spreads new connections across the processes listening on one port.
     */
    public function spreadsSharedPortConnections(): bool
    {
        // Only Linux load-balances plain SO_REUSEPORT, the form Swoole sets; elsewhere one listener takes every connection.
        return $this->osFamily === 'Linux';
    }

    /**
     * Whether forked processes share the code they load through opcache, instead of each compiling its own copy.
     */
    public function isCodeShared(): bool
    {
        return $this->isCodeShared;
    }

    /**
     * Frees memory held only by reference cycles, returning how many cycles were collected.
     */
    public function reclaimMemory(): int
    {
        return gc_collect_cycles();
    }

    private static function hasOpcache(): bool
    {
        // Undefined without the extension, and warns when the configuration restricts its use.
        $status = function_exists('opcache_get_status')
            ? @opcache_get_status(false)
            : false;

        return $status !== false
            && $status['opcache_enabled'];
    }
}
