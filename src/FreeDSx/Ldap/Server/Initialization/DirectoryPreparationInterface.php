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

namespace FreeDSx\Ldap\Server\Initialization;

use FreeDSx\Ldap\Exception\RuntimeException;

/**
 * Readies the directory for the work a process is about to do with it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface DirectoryPreparationInterface
{
    /**
     * Refuses a configuration a read or a rebuild of the directory cannot proceed with.
     *
     * @throws RuntimeException
     */
    public function prepareToRead(): void;

    /**
     * Refuses a configuration a write cannot proceed with, then readies the storage for writes, once.
     *
     * @throws RuntimeException
     */
    public function prepareToWrite(): void;

    /**
     * Readies the directory for writes, then builds the contents the server owns.
     *
     * @throws RuntimeException
     */
    public function prepareToServe(): void;

    /**
     * Refuses a configuration the directory could not be used with.
     *
     * @throws RuntimeException
     */
    public function assertRequirementsMet(): void;
}
