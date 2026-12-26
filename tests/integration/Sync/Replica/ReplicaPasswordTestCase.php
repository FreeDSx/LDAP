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

use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ProviderPasswordPolicyTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaPasswordPolicyTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaPasswordRotationTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\SyncReplReplicaTestCase;

/**
 * The password policy a replica enforces, and the password it binds to its provider with.
 */
abstract class ReplicaPasswordTestCase extends SyncReplReplicaTestCase
{
    use ProviderPasswordPolicyTrait;
    use ReplicaPasswordPolicyTestsTrait;
    use ReplicaPasswordRotationTestsTrait;
}
