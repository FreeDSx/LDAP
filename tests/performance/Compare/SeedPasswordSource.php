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

namespace Tests\Performance\FreeDSx\Ldap\Compare;

/**
 * Where a side's seeded passwords get the hash they are stored under.
 */
enum SeedPasswordSource: string
{
    /**
     * Salted {SSHA} values every server accepts pre-encoded and verifies almost for free.
     */
    case Ssha = 'ssha';

    /**
     * Argon2id values hashed by FreeDSx's password storage under its default settings.
     */
    case Argon2 = 'argon2';

    /**
     * Values the server hashes itself as they are written, as it does the run identity's password.
     */
    case Server = 'server';
}
