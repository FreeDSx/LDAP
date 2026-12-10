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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

use FreeDSx\Ldap\LdapClient;

/**
 * An op with setup that runs before its timing starts, keeping each sample to the op's own requests.
 */
interface PreparedOperationInterface extends OperationInterface
{
    public function prepare(LdapClient $client): void;
}
