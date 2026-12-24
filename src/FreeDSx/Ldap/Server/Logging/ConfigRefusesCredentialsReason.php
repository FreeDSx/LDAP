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
 * Why the configuration causes credentials to be refused.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ConfigRefusesCredentialsReason: string
{
    /**
     * Binds require a protected connection that the listener can never provide.
     */
    case ConfidentialityUnsatisfiable = 'confidentiality_unsatisfiable';

    /**
     * Replication requires a protected connection that the listener can never provide.
     */
    case ReplicationConfidentialityUnsatisfiable = 'replication_confidentiality_unsatisfiable';

    /**
     * The configured scheme hashes below the manager and node minimum cost.
     */
    case HashBelowFloor = 'hash_below_floor';

    /**
     * A node's administrators include every account, and its credential policy refuses administrators.
     */
    case AdministratorsMatchEveryone = 'administrators_match_everyone';
}
