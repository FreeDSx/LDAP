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

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolFilesInterface;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Files\SharedFile;

use function array_fill;
use function sprintf;

/**
 * The files of a pool whose processes open them by their path.
 *
 * @phpstan-type SharedPoolFiles array{
 *     processes: positive-int,
 *     counters: string,
 *     metrics: string,
 *     acceptLock: string,
 *     poolLock: string,
 * }
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StartedPoolFiles implements PoolFilesInterface
{
    /**
     * @param positive-int $processes How many processes the pool has with itself.
     * @param SharedFile $acceptLock Held by a process while it accepts a client.
     * @param SharedFile $poolLock Held by the pool for as long as it lives.
     */
    private function __construct(
        private int $processes,
        private SharedFile $counters,
        private SharedFile $metrics,
        private SharedFile $acceptLock,
        private SharedFile $poolLock,
    ) {}

    /**
     * @param positive-int $processes
     * @throws FileException
     */
    public static function create(int $processes): self
    {
        $files = new self(
            $processes,
            SharedFile::create(),
            SharedFile::create(),
            SharedFile::create(),
            SharedFile::create(),
        );
        if (!$files->poolLock->tryLock()) {
            throw new FileException(sprintf(
                'Unable to lock "%s" to show the workers of the server that it still runs.',
                $files->poolLock->path(),
            ));
        }

        return $files;
    }

    /**
     * @param SharedPoolFiles $shared
     * @throws FileException
     */
    public static function open(array $shared): self
    {
        return new self(
            $shared['processes'],
            SharedFile::open($shared['counters']),
            SharedFile::open($shared['metrics']),
            SharedFile::open($shared['acceptLock']),
            SharedFile::open($shared['poolLock']),
        );
    }

    /**
     * What another process needs to open them.
     *
     * @return SharedPoolFiles
     */
    public function share(): array
    {
        return [
            'processes' => $this->processes,
            'counters' => $this->counters->path(),
            'metrics' => $this->metrics->path(),
            'acceptLock' => $this->acceptLock->path(),
            'poolLock' => $this->poolLock->path(),
        ];
    }

    public function counters(): array
    {
        return array_fill(
            0,
            $this->processes,
            $this->counters,
        );
    }

    public function metrics(): array
    {
        return array_fill(
            0,
            $this->processes,
            $this->metrics,
        );
    }

    public function acceptLock(): SharedFile
    {
        return $this->acceptLock;
    }

    public function poolLock(): SharedFile
    {
        return $this->poolLock;
    }
}
