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

use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaLinkedValueTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaPropagationTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaRefreshTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaWriteReferralTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\SyncReplReplicaTestCase;

/**
 * The entries a replica holds from its provider, and the writes to them it refers back.
 */
abstract class ReplicaDataTestCase extends SyncReplReplicaTestCase
{
    use ReplicaLinkedValueTestsTrait;
    use ReplicaPropagationTestsTrait;
    use ReplicaRefreshTestsTrait;
    use ReplicaWriteReferralTestsTrait;
}
