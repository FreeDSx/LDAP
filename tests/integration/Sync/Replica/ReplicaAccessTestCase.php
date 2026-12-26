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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Replica;

use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaAccessTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaCredentialGroupTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaSharedConfigurationTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\SyncReplReplicaTestCase;

/**
 * The accounts a replica admits, and the shared configuration it serves from.
 */
abstract class ReplicaAccessTestCase extends SyncReplReplicaTestCase
{
    use ReplicaAccessTestsTrait;
    use ReplicaCredentialGroupTestsTrait;
    use ReplicaSharedConfigurationTestsTrait;
}
