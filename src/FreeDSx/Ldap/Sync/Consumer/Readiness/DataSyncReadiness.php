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

namespace FreeDSx\Ldap\Sync\Consumer\Readiness;

/**
 * Whether a replica's data sync has completed a refresh under the scope it runs under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class DataSyncReadiness
{
    private bool $isReady = false;

    public function __construct(
        private readonly DataSyncMarker $marker,
        private readonly DataSyncScope $scope,
    ) {}

    /**
     * The scope the server started its data sync under, which a reload never moves.
     */
    public function scope(): DataSyncScope
    {
        return $this->scope;
    }

    /**
     * A match is kept for the process, as only a start under another scope or as another server moves the marker.
     */
    public function isReady(): bool
    {
        if (!$this->isReady) {
            $this->isReady = $this->marker->read()?->equals($this->scope) === true;
        }

        return $this->isReady;
    }

    public function record(): void
    {
        $stored = $this->marker->read();

        if ($stored === null || !$stored->equals($this->scope)) {
            $this->marker->write($this->scope);
        }
    }
}
