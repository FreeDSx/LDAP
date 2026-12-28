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

use FreeDSx\Ldap\Exception\RuntimeException;

use function intdiv;
use function memory_get_usage;
use function sprintf;

/**
 * The memory the server's processes may use together, as set when the server started.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerMemory
{
    /**
     * What a process serving one connection holds besides its requests, in bytes (12 MiB).
     */
    private const CONNECTION_OVERHEAD = 12_582_912;

    /**
     * The same when the processes share the code they load, in bytes (6 MiB).
     */
    private const CONNECTION_OVERHEAD_WITH_SHARED_CODE = 6_291_456;

    /**
     * @param int|null $bytes the bytes all processes may use together, or null for no limit.
     * @param int $processes the processes sharing it evenly, unless each connection has its own.
     * @param bool $isProcessPerConnection whether each connection is served by a process of its own.
     * @param int|null $fiberStackSize the bytes each connection takes for its stack, or null when none runs in a fiber.
     */
    public function __construct(
        private SystemResources $resources,
        private ?int $bytes = null,
        private int $processes = 1,
        private bool $isProcessPerConnection = false,
        private ?int $fiberStackSize = null,
    ) {}

    /**
     * Holds this process, and those forked from it, to an even share.
     *
     * @throws RuntimeException when the process already uses more than its share.
     */
    public function limitProcess(): void
    {
        $share = $this->processShare();
        if ($share === null) {
            return;
        }
        $used = memory_get_usage(true);

        if ($share < $used) {
            throw new RuntimeException(sprintf(
                'The server memory limit leaves each process %d bytes, less than the %d bytes it already uses.',
                $share,
                $used,
            ));
        }
        $this->resources->limitMemory($share);
    }

    /**
     * Holds the stack of each connection to its size, when connections run in fibers.
     */
    public function limitFiberStacks(): void
    {
        if ($this->fiberStackSize !== null) {
            $this->resources->limitFiberStacks($this->fiberStackSize);
        }
    }

    /**
     * Stops exception traces from holding failed requests in this process and those forked from it.
     *
     * @throws RuntimeException when PHP does not allow it.
     */
    public function omitTraceArguments(): void
    {
        $this->resources->omitTraceArguments();

        if ($this->resources->hasTraceArguments()) {
            throw new RuntimeException(
                'PHP must be configured to omit arguments from exception traces.'
                . ' Set zend.exception_ignore_args to On in php.ini.',
            );
        }
    }

    /**
     * Records the memory this process holds once ready to serve.
     */
    public function recordBaseline(): void
    {
        $this->resources->recordBaseline();
    }

    /**
     * The bytes each process may use, or null when the processes are not limited evenly.
     */
    public function processShare(): ?int
    {
        return $this->bytes === null || $this->isProcessPerConnection
            ? null
            : intdiv(
                $this->bytes,
                $this->processes,
            );
    }

    /**
     * Whether the memory limit in effect for this process is its share.
     */
    public function isProcessLimited(): bool
    {
        $share = $this->processShare();

        return $share !== null
            && $share === $this->resources->memoryLimit()->getBytes();
    }

    /**
     * The bytes left for connections once the server is ready, or null when they are not limited by it.
     */
    public function leftForConnections(): ?int
    {
        return $this->bytes === null || !$this->isProcessPerConnection
            ? null
            : $this->bytes - $this->resources->baseline();
    }

    /**
     * The bytes a process serving one connection holds besides its requests.
     */
    public function connectionOverhead(): int
    {
        return $this->resources->isCodeShared()
            ? self::CONNECTION_OVERHEAD_WITH_SHARED_CODE
            : self::CONNECTION_OVERHEAD;
    }

    public function bytes(): ?int
    {
        return $this->bytes;
    }

    public function processes(): int
    {
        return $this->processes;
    }
}
