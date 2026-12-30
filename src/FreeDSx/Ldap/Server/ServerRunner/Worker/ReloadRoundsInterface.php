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

namespace FreeDSx\Ldap\Server\ServerRunner\Worker;

/**
 * The reload rounds that the workers of a server have asked for, begun and applied.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ReloadRoundsInterface
{
    /**
     * The newest round any worker has asked for.
     */
    public function requested(): int;

    /**
     * Joins the newest round while no worker has begun reading for it, and otherwise opens the next one.
     */
    public function request(): void;

    /**
     * Records that a worker is about to read the configuration for a round.
     */
    public function markBegun(int $round): void;

    /**
     * The newest round any worker has applied.
     */
    public function applied(): int;

    /**
     * Records a round as applied, keeping the newest when workers finish out of order.
     */
    public function markApplied(int $round): void;

    /**
     * The newest round whose configuration any worker has started with.
     */
    public function startedWith(): int;

    /**
     * Records a round as started with, keeping the newest when workers start out of order.
     */
    public function markStartedWith(int $round): void;
}
