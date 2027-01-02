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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use FreeDSx\Ldap\Exception\RuntimeException;

use function file_get_contents;
use function serialize;
use function unserialize;

/**
 * What a pool gives a process that it starts.
 *
 * @phpstan-import-type SharedPoolFiles from StartedPoolFiles
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkerTask
{
    /**
     * @param int $id The place in the pool that the process takes.
     * @param int $workers How many processes of the pool serve clients.
     * @param bool $replacesLost Whether the process it replaces ended unexpectedly.
     * @param string $options The options of the server as they were before its setup file ran.
     * @param SharedPoolFiles $files
     * @param string $listener What the process opens the shared listener with.
     * @param string $connection What the process opens its connection to the pool with.
     */
    public function __construct(
        public int $id,
        public int $workers,
        public bool $replacesLost,
        public string $options,
        public array $files,
        public string $listener,
        public string $connection,
    ) {}

    /**
     * Reads what this process was given on its standard input.
     *
     * @throws RuntimeException when the pool ended before it was complete.
     */
    public static function receive(): self
    {
        $task = @unserialize(
            (string) file_get_contents('php://stdin'),
            ['allowed_classes' => [self::class]],
        );

        return $task instanceof self
            ? $task
            : throw new RuntimeException('The pool ended before it gave this process its task.');
    }

    public function toBytes(): string
    {
        return serialize($this);
    }
}
