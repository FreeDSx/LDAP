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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use Closure;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskSpawnerInterface;

/**
 * Has the server reload in a task of its own, one reload at a time.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ReloadRequester implements ReloadRequesterInterface
{
    /**
     * @var ?Closure(): void
     */
    private ?Closure $reload = null;

    private bool $isRequested = false;

    private bool $isReloading = false;

    public function __construct(private readonly TaskSpawnerInterface $tasks) {}

    /**
     * @param Closure(): void $reload
     */
    public function reloadWith(Closure $reload): void
    {
        $this->reload = $reload;
    }

    /**
     * A reload already running may have read its settings too early, and is followed by one more.
     */
    public function request(): void
    {
        $this->isRequested = true;
        if ($this->isReloading) {
            return;
        }

        $this->isReloading = true;
        $this->tasks->spawn($this->reloadWhileRequested(...));
    }

    private function reloadWhileRequested(): void
    {
        try {
            while ($this->isRequested) {
                $this->isRequested = false;
                $this->reload?->__invoke();
            }
        } finally {
            $this->isReloading = false;
        }
    }
}
