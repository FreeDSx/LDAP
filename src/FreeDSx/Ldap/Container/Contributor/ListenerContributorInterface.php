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

namespace FreeDSx\Ldap\Container\Contributor;

use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * Server-type-specific pieces the shared listener provider cannot derive itself: a per-fork resettable and the live
 * services to carry across a reload; a proxy contributes neither.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ListenerContributorInterface
{
    /**
     * The service the forking runner resets in each child; a server type with nothing to reset answers with a no-op.
     */
    public function forkResettable(): ResettableInterface;

    /**
     * Whether this server keeps no state in the process that several workers would need to share.
     */
    public function supportsMultipleWorkers(): bool;

    /**
     * The open files a process holds for each client it serves, counting the client's own socket.
     */
    public function descriptorsPerClient(): int;

    /**
     * Live services to seed into the reloaded container so their state survives the reload.
     *
     * @return array<class-string, object>
     */
    public function reloadInstances(): array;

    /**
     * Applies the parts of a reloaded configuration that connections already open must follow too.
     */
    public function applyReload(ServerListenerOptionsInterface $reloaded): void;

    /**
     * The settings this server type's directory owns, served over the configured options at startup and on a reload.
     */
    public function directorySettings(): DirectorySettingsInterface;

    /**
     * What serving connections needs of this server type's configuration, at startup and on a reload.
     *
     * @return list<RequirementInterface>
     */
    public function requirements(): array;

    /**
     * What this server type should warn about its configuration when the server starts.
     *
     * @return list<AdvisoryInterface>
     */
    public function advisories(): array;

    /**
     * What this server type should warn about the configuration it serves, at startup and on each reload.
     *
     * @return list<AdvisoryInterface>
     */
    public function servedAdvisories(): array;
}
