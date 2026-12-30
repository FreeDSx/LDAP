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

namespace FreeDSx\Ldap\Server\Logging;

/**
 * Why the configuration limits how many clients the server can serve at once.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ConcurrencyLimitReason: string
{
    /**
     * Several workers were configured, but the storage cannot be shared between processes, so one is used.
     */
    case StorageNotShareable = 'storage_not_shareable';

    /**
     * Several workers were configured for a unix socket that only one worker can bind.
     */
    case UnixSocket = 'unix_socket';

    /**
     * Several workers were configured where PHP cannot fork them, such as on Windows or without the pcntl extension.
     */
    case ForkUnavailable = 'fork_unavailable';

    /**
     * Several workers share a port on a platform that gives every new connection to one of them.
     */
    case ConnectionsNotSpread = 'connections_not_spread';

    /**
     * SQLite runs on a Swoole built without its SQLite hook, where a lock wait blocks the whole worker.
     */
    case StorageBlocksWorker = 'storage_blocks_worker';

    /**
     * A worker serving many clients in one process reaches its open-file limit before the connection limit.
     */
    case OpenFileLimit = 'open_file_limit';

    /**
     * PHP before 8.6 lets one process wait on fewer connections than are configured.
     */
    case WatchedStreamLimit = 'watched_stream_limit';

    /**
     * A worker serving many clients in one process can need more than its memory limit before the connection limit.
     */
    case MemoryLimit = 'memory_limit';

    /**
     * The largest request allowed, or any request when there is no size limit, can hold more than the held size.
     */
    case HeldRequestSize = 'held_request_size';

    /**
     * The process has no memory limit, leaving the held request size at a fixed size.
     */
    case NoMemoryLimit = 'no_memory_limit';

    /**
     * The memory limit is below the documented minimum.
     */
    case MemoryBelowMinimum = 'memory_below_minimum';

    /**
     * PHP did not apply the memory limit the server asked for, leaving another in effect.
     */
    case MemoryLimitNotApplied = 'memory_limit_not_applied';

    /**
     * The memory set for the server has room for fewer connections than are configured.
     */
    case ServerMemoryLimit = 'server_memory_limit';

    /**
     * The SQLite heap limit is smaller than what one connection needs, leaving its queries too little memory to work in.
     */
    case SqliteHeapLimit = 'sqlite_heap_limit';
}
